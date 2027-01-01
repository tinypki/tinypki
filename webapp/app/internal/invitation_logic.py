import datetime
from enum import Enum
from typing import Optional

import psycopg2
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, and_, or_, select, col

from ..dbmodels.tinypki import AdminRole, TinyAdmin, TinyInvitation, TinyBlueprint, InvitationStatus
from ..internal.admins import admin_certificates, being_issued, invitation_identities, invitation_names, find_admin, add_admin, \
    forget_unused_admin, list_serials, sign_in_provisioners
from ..internal.reserved_names import is_reserved
from ..internal.duration import parse_duration
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.san_utils import MAX_COMMON_NAME, canonical_san
from ..internal.step_ca_config import X509_DEFAULTS
from ..internal.redeem_helpers import make_redeem_code, hash_redeem_code
from ..internal.util import lock, make_submit_nonce, utc_now
from ..stepapi.provisioner import get_provisioner_record


class Names(Enum):
    """Where the names of an invitation are from, which decides whether they can be a panel user's."""
    BY_ADMINISTRATOR = "administrator"
    # could otherwise get a certificate with which services take them for an administrator
    BY_OPERATOR = "operator"
    # self-service: an e-mail address is always confirmed, and everything else is the account owner's choice
    OF_THE_ACCOUNT = "account"


def check_panel_names(session: Session, cn: Optional[str], sans: list[str], source: Names, provisioner: str) -> None:
    """
    For an invitation that gives no access to the panel. With a certificate of a provisioner that is allowed for signing in, a panel
    user's name alone would. From another one, panel users can have a certificate for services, like everybody else.
    """
    names = invitation_names(cn, sans)

    if provisioner in sign_in_provisioners(session):
        if find_admin(session, names):
            raise TinyPKIError(400, TinyPKIErrorReason.NAME_IS_ADMIN)
    elif source is Names.BY_OPERATOR:
        if find_admin(session, names):
            raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)
    elif source is Names.OF_THE_ACCOUNT:
        confirmed = invitation_identities([s for s in sans if s.startswith("email:")])

        if find_admin(session, [n for n in names if n not in confirmed]):
            raise TinyPKIError(400, TinyPKIErrorReason.NAME_IS_ADMIN)


def check_other_names(session: Session, identities: list[str]) -> None:
    """
    For an invitation to the panel, which makes its first identity a panel user. The certificate signs in as the first of its names
    that belongs to one, DNS names before e-mail addresses (cert_identities), so none of the others can be a panel user's.
    """
    if find_admin(session, [i for i in identities if i != identities[0]]):
        raise TinyPKIError(409, TinyPKIErrorReason.PANEL_NAME_OF_ANOTHER)


async def check_invitation_names(session: Session, cn: Optional[str], sans: list[str],
                                 grants_role: Optional[AdminRole], source: Names, provisioner: str) -> list[str]:
    """
    Refuse reserved names, names of panel users where they can't be used (check_panel_names, check_other_names), and invitations to
    the panel without a usable identity. Returns the invitation's identities.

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

        check_other_names(session, identities)
    else:
        check_panel_names(session, cn, sans, source, provisioner)

    return identities


def source_of(session: Session, invitation: TinyInvitation) -> Names:
    if invitation.self_service:
        return Names.OF_THE_ACCOUNT

    creator = session.get(TinyAdmin, invitation.created_by) if invitation.created_by else None
    return Names.BY_ADMINISTRATOR if creator and creator.role is AdminRole.ADMIN else Names.BY_OPERATOR


def check_not_panel_user(session: Session, invitation: TinyInvitation, provisioner: str) -> None:
    """
    The last check before a certificate is issued: whether one of its names has become a panel user's (other than the one that an
    invitation to the panel is for), or the provisioner has been allowed for signing in (admins.py's set_sign_in() does the same as
    the following).

    The invitation is LOCKED already. Whoever is making the name a panel user's at the same time holds the lock: either they are done
    when this gets it, and are found here, or they get it later, and find the invitation (_check_no_certificates).
    """
    lock(session, "names")

    try:
        if invitation.grants_role:
            check_other_names(session, invitation_identities(invitation.subject_alt_names))
        else:
            check_panel_names(session, invitation.subject_common_name, invitation.subject_alt_names, source_of(session, invitation),
                              provisioner)
    finally:
        # gives the lock back
        session.commit()


async def prepare_invitation(
        session: Session,
        blueprint: TinyBlueprint,
        cn: Optional[str],
        sans: list[str],
        source: Names,
        *,
        not_after: Optional[str] = None,
        validity: Optional[str] = None,
) -> tuple[TinyInvitation, str]:
    """
    An invitation that these names can have, and its code. Nobody can redeem it before add_invitation(); until then the
    caller can fill in the rest. not_after (of the certificate) and validity (of the invitation) are the blueprint's by default.
    """
    if blueprint.archived:
        raise TinyPKIError(409, TinyPKIErrorReason.BLUEPRINT_ARCHIVED)

    if cn and len(cn.encode()) > MAX_COMMON_NAME:
        raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST,
                           f"The Common Name can't be longer than {MAX_COMMON_NAME} characters. "
                           "Letters outside of ASCII count as 2 or more.")

    not_after = not_after or blueprint.not_after
    # a CSR with the same name twice is refused
    sans = list(dict.fromkeys(canonical_san(san) for san in sans))
    identities = await check_invitation_names(session, cn, sans, blueprint.grants_role, source, blueprint.provisioner_name)

    if blueprint.grants_role:
        if blueprint.provisioner_name not in sign_in_provisioners(session):
            raise TinyPKIError(400, TinyPKIErrorReason.PROVISIONER_WITHOUT_SIGN_IN)

        if _check_panel_user(session, blueprint.grants_role, identities[0]):
            # nobody by this name is an administrator now, so an older invitation is one of an administrator removed since
            cancel_admin_invitations(session, identities[0], utc_now())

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


def _check_panel_user(session: Session, role: AdminRole, identity: str) -> bool:
    """Refuses an identity that an invitation can't make a user of the panel. Returns whether it would be a new one."""
    if user := find_admin(session, [identity]):
        if user.role is not role:
            raise TinyPKIError(409, TinyPKIErrorReason.PANEL_ROLE_DIFFERS)

        return False

    _check_no_certificates(session, identity)
    return True


def _check_no_certificates(session: Session, identity: str) -> None:
    # Certificates are administrators by their name alone. Ones issued before the name became an administrator's
    # (to someone else, or to an administrator removed since) must not turn into administrator certificates.
    now = utc_now()

    # Also one that is being issued at this moment, or was a moment ago and isn't in the index yet. This has to be looked up first:
    # one that gets into the index in the meantime is found below
    if being_issued(session, [identity], now):
        raise TinyPKIError(409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES,
                           "A certificate with this name is being issued at the moment, and would become an administrator "
                           "certificate. Try again in a few seconds.")

    if existing := admin_certificates(session, identity, now):
        raise TinyPKIError(409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES,
                           f"{TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES.value} {list_serials(existing)}")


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
        if invitation.grants_role:
            identities = invitation_identities(invitation.subject_alt_names)
            # Again, and until the commit no certificate with this name can get past check_not_panel_user()
            lock(session, "names")
            session.expire_all()
            check_other_names(session, identities)
            _check_panel_user(session, invitation.grants_role, identities[0])
            add_admin(session, identities[0], invitation.grants_role, invitation.created_by)

        session.add(invitation)
        session.commit()
        session.refresh(invitation)
    except TinyPKIError:
        # gives the lock back at once: the panel's sessions are only closed later, and the next request could be waiting for it
        session.rollback()
        raise
    except IntegrityError as e:
        if isinstance(e.orig, psycopg2.errors.UniqueViolation):
            raise TinyPKIError(400, TinyPKIErrorReason.INVITATION_ALREADY_CREATED)
        raise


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
