"""Records of what was issued: invitations, and with them which blueprint and account a certificate is from."""
import asyncio
from datetime import datetime, timedelta

import structlog
from sqlalchemy import ColumnElement, and_, delete, or_
from sqlmodel import Session, col, func, select

from .admins import ISSUING_TIME
from .audit import PRUNE_SECONDS, RETRY_SECONDS, audit
from .exc import TinyPKIError, TinyPKIErrorReason
from .util import utc_now
from ..config import LOG_NAME, TINYPKI_RECORDS_DAYS
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import Account, Enrollment, InvitationStatus, TinyInvitation
from ..dependencies import engine

logger = structlog.stdlib.get_logger(LOG_NAME)


def _pending(now: datetime) -> ColumnElement[bool]:
    """Could still be redeemed, or is being redeemed."""
    return or_(
        and_(col(TinyInvitation.status).in_([InvitationStatus.CREATED, InvitationStatus.OPENED]), col(TinyInvitation.expires_at) > now),
        and_(col(TinyInvitation.status) == InvitationStatus.LOCKED, col(TinyInvitation.expires_at) > now - ISSUING_TIME))


def _has_valid_certificate(now: datetime) -> ColumnElement[bool]:
    """Also one that isn't in the index yet."""
    over = select(Certificate.serial_no).where(or_(
        col(Certificate.time_not_after) <= now, col(Certificate.serial_no).in_(select(Revocation.serial_no))))
    return and_(col(TinyInvitation.status) == InvitationStatus.ISSUED, col(TinyInvitation.serial_no).not_in(over))


def _count(session: Session, *conditions: ColumnElement[bool]) -> int:
    return session.exec(select(func.count()).select_from(TinyInvitation).where(*conditions)).one()


def delete_invitations(session: Session, *conditions: ColumnElement[bool]) -> int:
    """For good, and not only so that they can't be redeemed. Doesn't commit. Returns how many."""
    ids = select(col(TinyInvitation.id)).where(*conditions)
    session.execute(delete(Enrollment).where(col(Enrollment.invitation_id).in_(ids)))
    return session.execute(delete(TinyInvitation).where(*conditions)).rowcount  # type: ignore[attr-defined]


def delete_blueprint_records(session: Session, name: str, now: datetime) -> int:
    """
    Before deleting the blueprint, whose row has to be locked, so that no invitation can be added in the meantime. Refuses it while
    there is something that the records are needed for. Doesn't commit. Returns how many were deleted.
    """
    of_blueprint = col(TinyInvitation.blueprint_name) == name
    certificates, pending = (_count(session, of_blueprint, c) for c in (_has_valid_certificate(now), _pending(now)))
    used_by = [f"{count} {what}{'' if count == 1 else 's'}"
               for count, what in ((certificates, "valid certificate"), (pending, "pending invitation")) if count]

    if used_by:
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES,
                           f"The blueprint still has {' and '.join(used_by)}.")

    return delete_invitations(session, of_blueprint)


def delete_old_records(session: Session, before: datetime) -> tuple[int, int]:
    """
    Invitations whose certificate had expired by then, or that were never redeemed and had, and accounts that nobody has signed in to
    since and that no invitation is left of. Blocked accounts stay: without the record, the same person could get certificates again.
    Certificates are in Step CA's database, which isn't touched. Returns how many invitations and accounts were deleted.
    """
    expired = select(Certificate.serial_no).where(col(Certificate.time_not_after) < before)
    invitations = delete_invitations(session, or_(
        and_(col(TinyInvitation.status) == InvitationStatus.ISSUED, col(TinyInvitation.serial_no).in_(expired)),
        and_(col(TinyInvitation.status) != InvitationStatus.ISSUED, col(TinyInvitation.expires_at) < before)))
    accounts = session.execute(delete(Account).where(
        ~col(Account.blocked), col(Account.last_sign_in_at) < before,
        ~select(TinyInvitation.id).where(col(TinyInvitation.account_id) == Account.id).exists()))
    session.commit()
    return invitations, accounts.rowcount  # type: ignore[attr-defined]


def _prune() -> None:
    with Session(engine) as session:
        invitations, accounts = delete_old_records(session, utc_now() - timedelta(days=TINYPKI_RECORDS_DAYS))

    if invitations or accounts:
        audit("Old records deleted", invitations=invitations, accounts=accounts)


async def keep_records_short() -> None:
    while TINYPKI_RECORDS_DAYS > 0:
        try:
            await asyncio.to_thread(_prune)
            await asyncio.sleep(PRUNE_SECONDS)
        except Exception as e:
            logger.warning("Unable to delete old invitations and accounts, retrying", error=f"{e.__class__.__name__}: {e}")
            await asyncio.sleep(RETRY_SECONDS)
