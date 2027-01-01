import re
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional

from sqlalchemy import ColumnElement, and_, func
from sqlalchemy.orm import selectinload
from sqlmodel import Session, select, or_, col

from .exc import TinyPKIError, TinyPKIErrorReason
from .util import utc_now
from ..config import CERTS_PER_PAGE
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import TinyInvitation

EXPIRING = timedelta(days=30)


class CertificateStatus(Enum):
    VALID = "VALID"
    # valid, but not for long
    EXPIRING = "EXPIRING"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


def _has_status(status: CertificateStatus, now: datetime) -> ColumnElement[bool]:
    """As the panel shows it: one that was revoked before it expired counts as revoked."""
    revoked = col(Certificate.serial_no).in_(select(Revocation.serial_no))

    match status:
        case CertificateStatus.VALID:
            return and_(~revoked, col(Certificate.time_not_before) <= now, col(Certificate.time_not_after) > now)
        case CertificateStatus.EXPIRING:
            return and_(~revoked, col(Certificate.time_not_before) <= now, col(Certificate.time_not_after) > now,
                        col(Certificate.time_not_after) <= now + EXPIRING)
        case CertificateStatus.EXPIRED:
            return and_(~revoked, col(Certificate.time_not_after) <= now)
        case CertificateStatus.REVOKED:
            return revoked


def common_list_x509_certificates(session: Session, search: Optional[str], page_no: Optional[int],
                                  cursor: Optional[str], statuses: Sequence[CertificateStatus] = (),
                                  blueprints: Sequence[str] = ()) -> tuple[Optional[str], int, Sequence[Certificate]]:
    """
    Returns (cursor, number of certificates on all pages, certificates of this page). The cursor of the first page leaves out
    certificates issued since from the next ones, so that these don't shift.
    """
    page_no = page_no or 1
    conditions = _search_conditions(search_term(search))

    if statuses:
        now = utc_now()
        conditions.append(or_(*(_has_status(s, now) for s in statuses)))

    if blueprints:
        conditions.append(col(Certificate.serial_no).in_(select(TinyInvitation.serial_no).where(
            col(TinyInvitation.blueprint_name).in_(blueprints), col(TinyInvitation.serial_no).is_not(None))))

    if page_no > 1 and cursor:
        conditions.append(Certificate.time_not_before <= _read_cursor(cursor))

    count = session.exec(select(func.count()).select_from(Certificate).where(*conditions)).one()
    certificates = session.exec(
        select(Certificate)
        .options(selectinload(Certificate.revocation))  # type: ignore[arg-type]  # SQLModel's relationships have the type of their value
        .where(*conditions)
        # serial numbers are stored as decimal strings without leading zeros: comparing the length first gives numeric order
        .order_by(col(Certificate.time_not_before).desc(), func.length(Certificate.serial_no).desc(), col(Certificate.serial_no).desc())
        .offset((page_no - 1) * CERTS_PER_PAGE).limit(CERTS_PER_PAGE)
    ).all()

    if page_no == 1:
        cursor = certificates[0].time_not_before.isoformat() if certificates else None

    return cursor, count, certificates


def _read_cursor(cursor: str) -> datetime:
    try:
        value = datetime.fromisoformat(cursor)
    except ValueError:
        raise TinyPKIError(422, TinyPKIErrorReason.INVALID_REQUEST, "cursor: expected an ISO date and time.")

    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def search_term(search: Optional[str]) -> str:
    """What to look for, or an empty string."""
    if search and "\0" in search:
        # PostgreSQL has no text with it
        raise TinyPKIError(422, TinyPKIErrorReason.INVALID_REQUEST, "search: can't contain a NUL character.")

    return (search or "").strip()


def serial_numbers(search: str) -> list[str]:
    """
    The serial numbers that somebody may mean: decimal, as the panel shows them, or hexadecimal. They have up to 40 hexadecimal digits,
    and Python refuses to convert thousands.
    """
    return [search, str(int(search, 16))] if re.fullmatch(r"[0-9a-fA-F]{1,64}", search) else [search]


def _search_conditions(search: str) -> list:
    if not search:
        return []

    found = [
        col(Certificate.subject_name).icontains(search, autoescape=True),
        func.array_to_string(Certificate.subject_alt_names, " ").icontains(search, autoescape=True),
        col(Certificate.serial_no).in_(serial_numbers(search)),
        col(Certificate.fingerprint_sha256) == search,
    ]

    return [or_(*found)]
