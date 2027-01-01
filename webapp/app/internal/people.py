"""
Everything that somebody has access with, and ending all of it. There are no records of people: what belongs together are the
certificates with one name (an alternative one, as everywhere), the accounts that obtained them or have that e-mail address, and
the invitations that could still be redeemed.
"""
import asyncio
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from sqlmodel import Session, col, or_, select

from .account_revocation import prevent_new_certificates, revoke_all
from .admins import (ISSUING_TIME, certificates_by_identity, find_admin, get_removable_admin, invitation_identities,
                     is_panel_certificate, list_admins, normalize_identity, remove_admin)
from .exc import TinyPKIError, TinyPKIErrorReason
from .invitation_logic import delete_invitation
from .self_service import account_certificates
from .util import utc_now
from ..dbmodels.index import Certificate
from ..dbmodels.tinypki import Account, AdminRole, InvitationStatus, TinyAdmin, TinyInvitation
from ..stepapi.revoke import RevocationReason


@dataclass(frozen=True)
class Person:
    name: str
    panel_user: Optional[TinyAdmin]
    # valid ones: with the name, or obtained by one of the accounts
    certificates: list[Certificate]
    accounts: list[Account]
    # that could still be redeemed
    invitations: list[TinyInvitation]


def is_for(invitation: TinyInvitation, name: str) -> bool:
    """Whether the certificate would have the name, or the recipient has to have that address."""
    addresses = (invitation.verify_email, (invitation.sign_in or {}).get("email"))
    return name in invitation_identities(invitation.subject_alt_names) or name in [normalize_identity(a) for a in addresses if a]


def find_person(session: Session, name: str, now: datetime) -> Person:
    name = normalize_identity(name)
    named = certificates_by_identity(session, [name], now, any_provisioner=True)[name]
    accounts = list(session.exec(select(Account).where(or_(
        col(Account.email) == name,
        col(Account.id).in_(select(TinyInvitation.account_id).where(
            col(TinyInvitation.serial_no).in_([c.serial_no for c in named]))),
    )).order_by(col(Account.id))).all())
    obtained = [c for certs in account_certificates(session, [a.id for a in accounts], now).values() for c in certs]
    pending = session.exec(select(TinyInvitation).where(
        col(TinyInvitation.status).in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
        TinyInvitation.expires_at > now).order_by(col(TinyInvitation.id))).all()

    return Person(name=name, panel_user=find_admin(session, [name]), accounts=accounts,
                  certificates=list({c.serial_no: c for c in [*named, *obtained]}.values()),
                  invitations=[i for i in pending if is_for(i, name)])


def check_may_end_access(session: Session, person: Person) -> None:
    """For operators, who can't do anything to panel users."""
    if (person.panel_user or any(i.grants_role for i in person.invitations)
            or any(is_panel_certificate(session, c) for c in person.certificates)):
        raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)


def _is_being_issued(session: Session, person: Person, now: datetime) -> bool:
    """Something that the person is about to get, or got a moment ago and isn't in the index yet."""
    accounts = [a.id for a in person.accounts]
    under_way = session.exec(select(TinyInvitation).where(
        or_(col(TinyInvitation.status) == InvitationStatus.LOCKED,
            (col(TinyInvitation.status) == InvitationStatus.ISSUED)
            & col(TinyInvitation.serial_no).not_in(select(Certificate.serial_no))),
        TinyInvitation.expires_at > now - ISSUING_TIME)).all()
    return any(i.account_id in accounts or is_for(i, person.name) for i in under_way)


def _check_somebody_can_sign_in(session: Session, person: Person, now: datetime) -> None:
    """
    That the person doesn't have the only certificates of administrators. get_removable_admin() looks at one name, but an account may
    have obtained certificates with others.
    """
    administrators = [a.identity for a in list_admins(session) if a.role is AdminRole.ADMIN]
    valid = {c.serial_no for certs in certificates_by_identity(session, administrators, now).values() for c in certs}

    if valid and not valid - {c.serial_no for c in person.certificates}:
        raise TinyPKIError(400, TinyPKIErrorReason.LAST_ADMIN, "These are the last valid certificates of an administrator: nobody could "
                                                               "sign in to TinyPKI any more.")


@dataclass(frozen=True)
class Ended:
    revoked_certificates: list[str]
    blocked_accounts: list[int]
    deleted_invitations: list[int]


async def end_access(session: Session, name: str) -> Ended:
    """
    Blocks the accounts, deletes the invitations, revokes the certificates and removes the panel user, in this order, so that nothing
    new can be obtained in the meantime. Stops at the first error, and may be repeated then. Returns what was affected.
    """
    person = find_person(session, name, utc_now())

    if person.panel_user:
        # before anything is changed
        get_removable_admin(session, person.name, utc_now())

    _check_somebody_can_sign_in(session, person, utc_now())
    account_ids, invitation_ids = [a.id for a in person.accounts], [i.id for i in person.invitations]

    for account in person.accounts:
        await prevent_new_certificates(session, account)

    for invitation_id in invitation_ids:
        try:
            delete_invitation(session, invitation_id)
        except TinyPKIError as e:
            # redeemed in the meantime, or cancelled with its account
            if e.reason is not TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES:
                raise

    for _ in range(20):
        if not _is_being_issued(session, person, utc_now()):
            break
        session.rollback()
        await asyncio.sleep(0.5)

    serials = [c.serial_no for c in find_person(session, person.name, utc_now()).certificates]
    await revoke_all(session, serials, RevocationReason.affiliationChanged)

    # deleting an invitation to the panel may have removed the user already
    if find_admin(session, [person.name]):
        remove_admin(session, person.name, utc_now())

    return Ended(serials, account_ids, invitation_ids)
