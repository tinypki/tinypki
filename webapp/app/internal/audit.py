"""
What has to be known later: who changed what in the panel, and who used which service. It's logged too, but the log is limited in
size, and much of it is about requests that anybody can send (log_budget.py). That's why it's also kept in the database, where
strangers can't add anything: only what is done with a certificate, an invitation or an account gets here.
"""
import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import structlog
from asgi_correlation_id import correlation_id
from sqlalchemy import delete
from sqlmodel import Session

from ..config import LOG_NAME, TINYPKI_AUDIT_DAYS
from ..dbmodels.tinypki import AuditEvent
from ..dependencies import engine

logger = structlog.stdlib.get_logger(LOG_NAME)

PRUNE_SECONDS = 24 * 3600
RETRY_SECONDS = 600


def _store(event: str, by: Optional[str], client: Optional[str], details: dict) -> None:
    try:
        with Session(engine) as session:
            session.add(AuditEvent(event=event, by=by, client=client, request_id=correlation_id.get(),
                                   details=json.loads(json.dumps(details, default=str))))
            session.commit()
    except Exception as e:  # noqa
        # it has happened already, and is in the log
        logger.exception("Unable to store an audit event", audit_event=event, exc_info=e)


def audit(event: str, *, by: Optional[str] = None, client: Optional[str] = None, **details) -> None:
    logger.info(event, **{k: v for k, v in (("by", by), ("client", client)) if v is not None}, **details)
    _store(event, by, client, details)


class _Hourly:
    """Which events have been stored in this hour. Only used in the event loop."""

    def __init__(self):
        self.hour, self.seen = 0, set()

    def is_first(self, key: tuple) -> bool:
        hour = int(time.time() // 3600)

        if hour != self.hour:
            self.hour, self.seen = hour, set()

        if key in self.seen:
            return False

        self.seen.add(key)
        return True


_hourly = _Hourly()


async def audit_hourly(key: tuple, event: str, *, by: Optional[str] = None, client: Optional[str] = None, **details) -> None:
    """
    For what happens again and again: only stored the first time in an hour, and not logged here. The key mustn't have anything
    that somebody could change at will.
    """
    if _hourly.is_first((event, *key)):
        await asyncio.to_thread(_store, event, by, client, details)


def _prune() -> None:
    with Session(engine) as session:
        session.execute(delete(AuditEvent).where(
            AuditEvent.time < datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=TINYPKI_AUDIT_DAYS)))
        session.commit()


async def keep_audit_short() -> None:
    while TINYPKI_AUDIT_DAYS > 0:
        try:
            await asyncio.to_thread(_prune)
            await asyncio.sleep(PRUNE_SECONDS)
        except Exception as e:  # noqa
            logger.warning("Unable to delete old audit events, retrying", error=f"{e.__class__.__name__}: {e}")
            await asyncio.sleep(RETRY_SECONDS)
