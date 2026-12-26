"""TinyPKI acting as its own Step CA admin (created by bootstrap in managed mode)."""
import asyncio
from datetime import datetime, timezone, timedelta
from typing import Optional

import structlog
from sqlmodel import Session

from .provisioner_store import load_provisioner
from .settings import SETTING_BOOTSTRAP, get_setting
from ..config import LOG_NAME, TINYPKI_MANAGED_PROVISIONER, TINYPKI_STEP_ADMIN_SUBJECT
from ..dependencies import engine
from ..stepapi.admin import AdminIdentity, StepAdminClient, StepAdminError, issue_admin_identity

logger = structlog.stdlib.get_logger(LOG_NAME)

IDENTITY_VALIDITY = "24h"
RETRY_SECONDS = 30

_identity: Optional[AdminIdentity] = None


async def issue_own_identity(validity: str = IDENTITY_VALIDITY) -> Optional[AdminIdentity]:
    with Session(engine) as session:
        provisioner = load_provisioner(session, TINYPKI_MANAGED_PROVISIONER)

    if not provisioner:
        return None

    return await issue_admin_identity(provisioner, TINYPKI_STEP_ADMIN_SUBJECT, validity=validity)


async def verify_own_access() -> None:
    """Raises unless TinyPKI can still obtain a new admin certificate and use it."""
    identity = await issue_own_identity()

    if not identity:
        raise StepAdminError(500, "TinyPKI doesn't have its own provisioner any more.")

    await StepAdminClient(identity).get_provisioner(TINYPKI_MANAGED_PROVISIONER)


async def tinypki_admin_client(*, validity: str = IDENTITY_VALIDITY) -> Optional[StepAdminClient]:
    """
    Admin API client authenticated as TinyPKI's own Step CA admin, or None when TinyPKI doesn't manage a
    provisioner (manual mode). The admin certificate is reused while it's valid for at least another hour.
    """
    global _identity

    if _identity and _identity.chain[0].not_valid_after_utc - datetime.now(timezone.utc) > timedelta(hours=1):
        return StepAdminClient(_identity)

    _identity = await issue_own_identity(validity)

    if not _identity:
        return None

    return StepAdminClient(_identity)


async def _turn_renewal_off() -> None:
    if (get_setting(SETTING_BOOTSTRAP) or {}).get("mode") != "managed":
        # not bootstrapped yet, or a provisioner that TinyPKI can't change; doctor warns about those
        return

    client = await tinypki_admin_client()

    if not client:
        return

    provisioner = await client.get_provisioner(TINYPKI_MANAGED_PROVISIONER)

    if not provisioner or (provisioner.get("claims") or {}).get("disableRenewal"):
        return

    provisioner["claims"] = {**(provisioner.get("claims") or {}), "disableRenewal": True}
    await client.update_provisioner(TINYPKI_MANAGED_PROVISIONER, provisioner)
    logger.info("Turned off the renewal of certificates in Step CA", provisioner=TINYPKI_MANAGED_PROVISIONER)


async def keep_renewal_off() -> None:
    """
    Once after the start: before version 4.1, bootstrap left renewal on for TinyPKI's own provisioner, and it isn't repeated
    with an update. New installations have it off from the beginning, and the panel doesn't turn it on.
    """
    while True:
        try:
            return await _turn_renewal_off()
        except Exception as e:
            logger.warning("Unable to check that certificates can't be renewed in Step CA, retrying",
                           error=f"{e.__class__.__name__}: {e}")
            await asyncio.sleep(RETRY_SECONDS)
