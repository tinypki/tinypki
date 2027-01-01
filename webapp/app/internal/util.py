import base64
import os
from datetime import datetime, timezone

from aiocache import cached
from sqlmodel import Session, func, select


def make_submit_nonce() -> str:
    return base64.urlsafe_b64encode(os.urandom(16)) \
        .decode("ascii") \
        .replace("=", "")


def utc_now() -> datetime:
    """Without a time zone, as times are stored in the databases."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def lock(session: Session, what: str) -> None:
    """
    Other requests that lock the same wait until this one's transaction ends. Needed where something is looked up first and
    then stored depending on what was found: requests are handled in several threads, also between the two.
    """
    session.exec(select(func.pg_advisory_xact_lock(func.hashtextextended(what, 0))))


def cached_for(seconds: int):
    """Decorator: cache results of a coroutine function. 0 disables it (for aiocache itself, 0 means forever)."""
    return cached(ttl=seconds) if seconds > 0 else lambda func: func
