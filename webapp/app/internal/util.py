import base64
import os
from datetime import datetime, timezone

from aiocache import cached


def make_submit_nonce() -> str:
    return base64.urlsafe_b64encode(os.urandom(16)) \
        .decode("ascii") \
        .replace("=", "")


def utc_now() -> datetime:
    """Without a time zone, as times are stored in the databases."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def cached_for(seconds: int):
    """Decorator: cache results of a coroutine function. 0 disables it (for aiocache itself, 0 means forever)."""
    return cached(ttl=seconds) if seconds > 0 else lambda func: func
