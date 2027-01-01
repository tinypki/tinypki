"""Records of what was issued: invitations, and with them which blueprint and account a certificate is from."""
from datetime import datetime

from sqlalchemy import ColumnElement, and_, delete, or_
from sqlmodel import Session, col, func, select

from .admins import ISSUING_TIME
from .exc import TinyPKIError, TinyPKIErrorReason
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import Enrollment, InvitationStatus, TinyInvitation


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
