"""What the endpoints of Step CA's configuration share."""
import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Annotated, Literal

import httpx
from fastapi import Depends, Path, Request

from ...internal.audit import audit
from ...internal.exc import TinyPKIError, TinyPKIErrorReason
from ...internal.step_admin import tinypki_admin_client, verify_own_access
from ...middleware import app_logger
from ...stepapi.admin import ADMIN_TYPE_SUPER_ADMIN, StepAdminClient, StepAdminError
from ...stepapi.provisioner import list_public_provisioners
from ...stepapi.sign import StepSignError

# for the documentation of endpoints: see errors()
UNREACHABLE = (502, (TinyPKIErrorReason.STEPCA_ERROR, "Unable to reach Step CA (ConnectError)."))
NOT_FOUND = (404, TinyPKIErrorReason.OBJECT_NOT_FOUND)
NOT_MANAGED = (409, TinyPKIErrorReason.STEPCA_NOT_MANAGED)
UNSUPPORTED = (400, TinyPKIErrorReason.UNSUPPORTED_PROVISIONER)

ProvisionerPath = Annotated[str, Path(description="Name of the provisioner", examples=["office"])]

# one change at a time: provisioners are read, modified and written back as a whole
write_lock = asyncio.Lock()


@asynccontextmanager
async def step_errors() -> AsyncIterator[None]:
    """Pass on what Step CA says about a refused request."""
    try:
        yield
    except StepAdminError as e:
        # its 401 and 403 aren't about the user of the panel
        status = e.status_code if e.status_code in (400, 404, 409, 501) else 502
        raise TinyPKIError(status, TinyPKIErrorReason.STEPCA_ERROR, f"Step CA: {e.message}")
    except StepSignError as e:
        raise TinyPKIError(502, TinyPKIErrorReason.STEPCA_ERROR, f"Step CA: {e}")
    except httpx.HTTPError as e:
        raise TinyPKIError(502, TinyPKIErrorReason.STEPCA_ERROR, f"Unable to reach Step CA ({e.__class__.__name__}).")


async def get_client() -> AsyncIterator[StepAdminClient]:
    async with step_errors():
        client = await tinypki_admin_client()

        if not client:
            raise TinyPKIError(409, TinyPKIErrorReason.STEPCA_NOT_MANAGED)

        yield client


ClientDep = Annotated[StepAdminClient, Depends(get_client)]


def audit_change(request: Request, action: str, **details) -> None:
    audit(f"Step CA configuration: {action}", by=request.state.auth_client_cert["identity"], **details)


async def reverted_if_locked_out(revert: Callable[[], Awaitable[object]]) -> None:
    """Undo a change with which TinyPKI couldn't obtain its next admin certificate."""
    try:
        await verify_own_access()
    except (StepAdminError, StepSignError, httpx.HTTPError) as e:
        app_logger.warning("Reverting a change that locks TinyPKI out of Step CA", error=str(e))
        # with the admin certificate issued before the change
        await revert()
        raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_CHANGE_REVERTED,
                           f"{TinyPKIErrorReason.STEPCA_CHANGE_REVERTED.value} {e}")


def provisioner_id(admin: dict) -> str:
    return admin.get("provisionerId") or admin["provisioner_id"]


def admin_type(admin: dict) -> Literal["ADMIN", "SUPER_ADMIN"]:
    return "SUPER_ADMIN" if admin.get("type") in (ADMIN_TYPE_SUPER_ADMIN, "SUPER_ADMIN") else "ADMIN"


async def provisioner_names(client: StepAdminClient) -> dict[str, str]:
    """By id. Step CA's administrators refer to ids, which only the complete records contain."""
    records = await asyncio.gather(*(client.get_provisioner(p["name"]) for p in await list_public_provisioners()))
    return {r["id"]: r["name"] for r in records if r}


async def load_provisioner(client: StepAdminClient, name: str) -> dict:
    """The provisioner's complete record, including secrets."""
    record = await client.get_provisioner(name)

    if not record:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if record.get("type") not in ("JWK", "ACME"):
        raise TinyPKIError(400, TinyPKIErrorReason.UNSUPPORTED_PROVISIONER)

    return record
