"""Webhooks of provisioners: services that Step CA asks when it issues a certificate."""
from typing import Annotated, Optional

from fastapi import APIRouter, Body, Path, Request
from pydantic import BaseModel, Field

from .common import NOT_FOUND, NOT_MANAGED, ClientDep, ProvisionerPath, audit_change, load_provisioner, write_lock
from ...config import TINYPKI_MANAGED_PROVISIONER
from ...internal.api_examples import errors, examples
from ...internal.exc import TinyPKIError, TinyPKIErrorReason
from ...internal.step_ca_config import WebhookAuth, WebhookName, WebhookSettings, webhook_to_step
from ...stepapi.admin import StepAdminClient

router = APIRouter()

WebhookPath = Annotated[str, Path(description="Name of the webhook", examples=["inventory"])]


class WebhookCreate(WebhookSettings):
    name: WebhookName = Field(examples=["inventory"])
    auth: WebhookAuth


class WebhookUpdate(WebhookSettings):
    auth: Optional[WebhookAuth] = Field(default=None, description="null keeps the current credentials")


_WEBHOOK = {"url": "https://hooks.example.com/step-ca?sub={{ .Token.sub | urlquery }}", "kind": "AUTHORIZING", "cert_type": "X509",
            "disable_tls_client_auth": False}
_WEBHOOK_AUTH = {"type": "basic", "username": "step-ca", "password": "the-password-your-service-expects"}
_WEBHOOK_CREATE_EXAMPLES = examples(
    authorizing=("Asks an external service whether to issue the certificate", {
        "name": "inventory", **_WEBHOOK, "auth": _WEBHOOK_AUTH}),
    enriching=("Adds data for the template (.Webhooks.people)", {
        "name": "people", "url": "https://hooks.example.com/people", "kind": "ENRICHING", "cert_type": "ALL",
        "auth": {"type": "bearer", "token": "the-token-your-service-expects"}}),
)
_WEBHOOK_UPDATE_EXAMPLES = examples(
    settings=("Keep the credentials", _WEBHOOK),
    credentials=("Change the credentials too", {**_WEBHOOK, "auth": _WEBHOOK_AUTH}),
)


class CreatedWebhook(BaseModel):
    secret: str = Field(examples=["c2hvd24tb25seS1vbmNlLWluLXRoaXMtcmVzcG9uc2U="],
                        description="Signs requests (X-Smallstep-Signature, HMAC-SHA256 with the Base64-decoded secret). "
                                    "Never returned again")


async def _load_for_webhooks(client: StepAdminClient, name: str) -> dict:
    record = await load_provisioner(client, name)

    if name == TINYPKI_MANAGED_PROVISIONER:
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                           "TinyPKI's own provisioner can't have webhooks: if one stopped responding, TinyPKI couldn't manage "
                           "Step CA any more, not even to remove it.")

    return record


def _find_webhook(record: dict, webhook_name: str) -> dict:
    for webhook in record.get("webhooks") or []:
        if webhook["name"] == webhook_name:
            return webhook

    raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)


@router.post("/provisioners/{name}/webhooks", status_code=201, summary="Add a webhook to a provisioner",
             responses=errors(NOT_FOUND, NOT_MANAGED, (409, TinyPKIErrorReason.PROVISIONER_IN_USE)))
async def route_create_webhook(name: ProvisionerPath, body: Annotated[WebhookCreate, Body(openapi_examples=_WEBHOOK_CREATE_EXAMPLES)],
                               request: Request, client: ClientDep) -> CreatedWebhook:
    async with write_lock:
        await _load_for_webhooks(client, name)
        created = await client.create_webhook(name, webhook_to_step(body.name, body, body.auth))

    audit_change(request, "webhook created", provisioner=name, name=body.name)
    return CreatedWebhook(secret=created["secret"])


@router.put("/provisioners/{name}/webhooks/{webhook_name}", status_code=204, summary="Update a webhook",
            responses=errors(NOT_FOUND, NOT_MANAGED))
async def route_update_webhook(name: ProvisionerPath, webhook_name: WebhookPath,
                               body: Annotated[WebhookUpdate, Body(openapi_examples=_WEBHOOK_UPDATE_EXAMPLES)],
                               request: Request, client: ClientDep):
    async with write_lock:
        old = _find_webhook(await _load_for_webhooks(client, name), webhook_name)
        await client.update_webhook(name, webhook_to_step(webhook_name, body, body.auth, old))

    audit_change(request, "webhook updated", provisioner=name, name=webhook_name)


@router.delete("/provisioners/{name}/webhooks/{webhook_name}", status_code=204, summary="Delete a webhook",
               responses=errors(NOT_FOUND, NOT_MANAGED))
async def route_delete_webhook(name: ProvisionerPath, webhook_name: WebhookPath, request: Request, client: ClientDep):
    async with write_lock:
        _find_webhook(await load_provisioner(client, name), webhook_name)
        await client.delete_webhook(name, webhook_name)

    audit_change(request, "webhook deleted", provisioner=name, name=webhook_name)
