"""Which names Step CA may issue certificates for."""
import asyncio
from typing import Literal, Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .common import NOT_MANAGED, ClientDep, audit_change, reverted_if_locked_out, write_lock
from ...config import TINYPKI_ADMIN_URL, TINYPKI_PUBLIC_URL
from ...internal.api_examples import errors
from ...internal.exc import TinyPKIError, TinyPKIErrorReason
from ...internal.gateway_config import issued_hostnames
from ...internal.step_ca_config import NO_POLICY, NamePolicy, policy_from_step, policy_to_step
from ...stepapi.admin import StepAdminClient

router = APIRouter()


class RequiredName(BaseModel):
    name: str = Field(examples=["tinypki-admin"])
    reason: Literal["STEP_ADMIN", "TINYPKI", "SERVICE"] = Field(examples=["STEP_ADMIN"])


class PolicyResponse(BaseModel):
    policy: Optional[NamePolicy] = Field(description="null: any name is allowed")
    required_names: list[RequiredName] = Field(
        examples=[[{"name": "step", "reason": "STEP_ADMIN"}, {"name": "tinypki-admin", "reason": "STEP_ADMIN"},
                   {"name": "pki.example.com", "reason": "TINYPKI"}]],
        description="DNS names an X.509 policy has to allow: Step CA's administrators (Step CA refuses a policy that "
                    "locks them out), and hostnames of TinyPKI and of services whose certificates it issues")


async def _policy_response(client: StepAdminClient) -> PolicyResponse:
    policy, admins = await client.get_policy(), await client.list_admins()
    names = [RequiredName(name=s, reason="STEP_ADMIN") for s in sorted({a["subject"] for a in admins})]

    own = {host for url in (TINYPKI_PUBLIC_URL, TINYPKI_ADMIN_URL) if (host := urlsplit(url or "").hostname)}
    names += [RequiredName(name=host, reason="TINYPKI") for host in sorted(own)]
    names += [RequiredName(name=host, reason="SERVICE") for host in await asyncio.to_thread(issued_hostnames)]

    return PolicyResponse(policy=policy_from_step(policy), required_names=names)


@router.get("/policy", summary="Names Step CA may issue certificates for", responses=errors(NOT_MANAGED))
async def route_get_policy(client: ClientDep) -> PolicyResponse:
    return await _policy_response(client)


@router.put("/policy", summary="Set the name policy", responses=errors(
    (400, (TinyPKIErrorReason.STEPCA_ERROR, "The policy has no rules. Delete it to allow any name.")),
    (400, TinyPKIErrorReason.STEPCA_CHANGE_REVERTED),
    NOT_MANAGED,
))
async def route_set_policy(body: NamePolicy, request: Request, client: ClientDep) -> PolicyResponse:
    """
    Applies to all provisioners, immediately. Open source Step CA has no policies of single provisioners. Refused if it
    would lock out a Step CA administrator or TinyPKI.
    """
    if body.is_empty():
        raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, "The policy has no rules. Delete it to allow any name.")

    async with write_lock:
        old = await client.get_policy()
        await (client.create_policy if old is None else client.update_policy)(policy_to_step(body))
        # Step CA itself doesn't check the Common Name rules
        await reverted_if_locked_out(lambda: client.update_policy(old or NO_POLICY))

    audit_change(request, "name policy set")
    return await _policy_response(client)


@router.delete("/policy", status_code=204, summary="Delete the name policy", responses=errors(NOT_MANAGED))
async def route_delete_policy(request: Request, client: ClientDep):
    """Replaces it with an empty one, because Step CA doesn't start any more after its own deletion of a policy."""
    async with write_lock:
        if await client.get_policy() is not None:
            await client.update_policy(NO_POLICY)

    audit_change(request, "name policy deleted")
