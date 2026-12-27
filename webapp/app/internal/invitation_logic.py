import datetime
from typing import Optional

import psycopg2
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, and_, or_, select, col

from ..dbmodels.tinypki import AdminRole, TinyInvitation, TinyBlueprint, InvitationStatus
from ..internal.admins import admin_certificates, invitation_identities, invitation_names, find_admin, add_admin, \
    forget_unused_admin, list_serials, sign_in_provisioners
from ..internal.reserved_names import is_reserved
from ..internal.duration import parse_duration
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.san_utils import canonical_san
from ..internal.step_ca_config import X509_DEFAULTS
from ..internal.redeem_helpers import make_redeem_code, hash_redeem_code
from ..internal.util import make_submit_nonce, utc_now
from ..stepapi.provisioner import get_provisioner_record


# Upper bound of a Common Name in RFC 5280 (ub-common-name). It means characters, but cryptography, which makes the CSRs, counts
# bytes, of which letters outside of ASCII have more than one
MAX_COMMON_NAME = 64


async def check_invitation_names(session: Session, cn: Optional[str], sans: list[str],
                                 grants_role: Optional[AdminRole]) -> list[str]:
    """
    Refuse reserved names, names of panel users in invitations that aren't to the panel, and invitations to the panel
    without a usable identity. Returns the invitation's identities.

    Refuses a CN without a SAN too: Step CA would make a SAN of it, and guess whether it's a host or an e-mail address.
    """
    if not sans:
        raise TinyPKIError(400, TinyPKIErrorReason.ALT_NAME_REQUIRED)

    if await is_reserved(cn, *[v.partition(":")[2] for v in sans]):
        raise TinyPKIError(400, TinyPKIErrorReason.NAME_RESERVED)

    identities = invitation_identities(sans)

    if grants_role:
        if not identities:
            raise TinyPKIError(400, TinyPKIErrorReason.ADMIN_INVITATION_WITHOUT_IDENTITY)
    elif find_admin(session, invitation_names(cn, sans)):
        raise TinyPKIError(400, TinyPKIErrorReason.NAME_IS_ADMIN)

    return identities


async def prepare_invitation(
        session: Session,
        blueprint: TinyBlueprint,
        cn: Optional[str],
        sans: list[str],
        *,
        not_after: Optional[str] = None,
        validity: Optional[str] = None,
) -> tuple[TinyInvitation, str]:
    """
    An invitation that these names can have, and its code. Nobody can redeem it before add_invitation(); until then the
    caller can fill in the rest. not_after (of the certificate) and validity (of the invitation) are the blueprint's by default.
    """
    if cn and len(cn.encode()) > MAX_COMMON_NAME:
        raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST,
                           f"The Common Name can't be longer than {MAX_COMMON_NAME} characters. "
                           "Letters outside of ASCII count as 2 or more.")

    not_after = not_after or blueprint.not_after
    # a CSR with the same name twice is refused
    sans = list(dict.fromkeys(canonical_san(san) for san in sans))
    identities = await check_invitation_names(session, cn, sans, blueprint.grants_role)

    if blueprint.grants_role:
        _check_panel_user(session, blueprint, identities[0])

    await _check_duration(blueprint.provisioner_name, not_after)

    redeem_code = make_redeem_code()
    seconds = parse_duration(validity or blueprint.invitation_validity)

    return TinyInvitation(
        blueprint_name=blueprint.name,
        submit_nonce=make_submit_nonce(),
        redeem_code_hash=hash_redeem_code(redeem_code),
        subject_common_name=cn,
        subject_alt_names=sans,
        not_after=not_after,
        expires_at=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds),
        status=InvitationStatus.CREATED,
        grants_role=blueprint.grants_role,
    ), redeem_code


def _check_panel_user(session: Session, blueprint: TinyBlueprint, identity: str) -> None:
    """Whether an invitation can make this identity a user of the panel."""
    if blueprint.provisioner_name not in sign_in_provisioners(session):
        raise TinyPKIError(400, TinyPKIErrorReason.PROVISIONER_WITHOUT_SIGN_IN)

    if user := find_admin(session, [identity]):
        if user.role is not blueprint.grants_role:
            raise TinyPKIError(409, TinyPKIErrorReason.PANEL_ROLE_DIFFERS)

        return

    # Certificates are administrators by their name alone. Ones issued before the name became an administrator's
    # (to someone else, or to an administrator removed since) must not turn into administrator certificates.
    now = utc_now()

    if existing := admin_certificates(session, identity, now):
        raise TinyPKIError(409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES,
                           f"{TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES.value} {list_serials(existing)}")

    # nobody by this name is an administrator now, so an older invitation is one of an administrator removed since
    cancel_admin_invitations(session, identity, now)


async def allowed_validity(provisioner_name: str) -> tuple[str, str]:
    """The shortest and the longest one of the provisioner's certificates."""
    provisioner = await get_provisioner_record(provisioner_name)

    if not provisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER)

    claims = provisioner.get("claims") or {}
    return claims.get("minTLSCertDuration") or X509_DEFAULTS["min"], claims.get("maxTLSCertDuration") or X509_DEFAULTS["max"]


async def _check_duration(provisioner_name: str, not_after: str) -> None:
    shortest, longest = await allowed_validity(provisioner_name)

    if not parse_duration(shortest) <= parse_duration(not_after) <= parse_duration(longest):
        raise TinyPKIError(400, TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION,
                           f"{TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION.value} It allows {shortest} to {longest}.")


def add_invitation(session: Session, invitation: TinyInvitation) -> None:
    """If it gives access to the panel, its identity (its first DNS or e-mail SAN) is registered as a panel user."""
    try:
        session.add(invitation)
        session.commit()
        session.refresh(invitation)
    except IntegrityError as e:
        if isinstance(e.orig, psycopg2.errors.UniqueViolation):
            raise TinyPKIError(400, TinyPKIErrorReason.INVITATION_ALREADY_CREATED)
        raise

    if invitation.grants_role:
        add_admin(session, invitation_identities(invitation.subject_alt_names)[0], invitation.grants_role, invitation.created_by)


def cancel_admin_invitations(session: Session, identity: str, now: datetime.datetime) -> list[int]:
    """
    Delete the invitations to the panel that could still be redeemed for a certificate with this name. Otherwise their
    codes would give access to whoever has them as soon as the name becomes an administrator's again. Returns their ids.
    """
    pending = session.exec(select(TinyInvitation).where(
        col(TinyInvitation.grants_role).is_not(None),
        col(TinyInvitation.status).in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
    )).all()
    names = {i.id: invitation_identities(i.subject_alt_names) for i in pending}
    matching = [id_ for id_, identities in names.items() if identity in identities]

    if not matching:
        return []

    cancelled = list(session.scalars(
        update(TinyInvitation)
        .where(and_(
            col(TinyInvitation.id).in_(matching),
            # not the ones redeemed in the meantime
            col(TinyInvitation.status).in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
        ))
        .values(status=InvitationStatus.DELETED)
        .returning(col(TinyInvitation.id))
    ))
    session.commit()

    # an invitation may name this identity only among its SANs and stand for another one
    for other in {names[id_][0] for id_ in cancelled} - {identity}:
        forget_unused_admin(session, other, now)

    return cancelled


def get_deletable_invitation(session: Session, invitation_id: int) -> TinyInvitation:
    invitation = session.get(TinyInvitation, invitation_id)

    if not invitation:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if invitation.status not in (InvitationStatus.CREATED, InvitationStatus.OPENED):
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)

    return invitation


def delete_invitation(session: Session, invitation_id: int) -> None:
    invitation = get_deletable_invitation(session, invitation_id)

    result = session.exec(
        update(TinyInvitation)
        .where(
            and_(
                TinyInvitation.id == invitation_id,
                or_(
                    TinyInvitation.status == InvitationStatus.CREATED,
                    TinyInvitation.status == InvitationStatus.OPENED,
                )
            )
        )
        .values(status=InvitationStatus.DELETED)
    )
    session.commit()

    if result.rowcount != 1:
        # redeemed in the meantime
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)

    if invitation.grants_role:
        # the name was registered as a panel user when the invitation was created
        identities = invitation_identities(invitation.subject_alt_names)
        now = utc_now()

        if identities:
            forget_unused_admin(session, identities[0], now)
