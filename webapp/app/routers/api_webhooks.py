from typing import Optional

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ..internal.audit import audit
from ..internal.expiry_webhooks import ExpiryWebhook, WebhookURL, ca_webhook, send, signing_secret, test_payload
from ..internal.settings import SETTING_CA_EXPIRY_WEBHOOK, set_setting
from ..internal.util import utc_now

router = APIRouter()


class CAExpiryWebhook(BaseModel):
    webhook: Optional[ExpiryWebhook] = Field(description="null: nobody is told")

    model_config = {"extra": "forbid"}


class WebhookAddress(BaseModel):
    url: WebhookURL = Field(examples=["https://chat.example.com/hooks/abc"])


class WebhookTestResponse(BaseModel):
    delivered: bool = Field(examples=[False])
    error: Optional[str] = Field(examples=["the server answered HTTP 404"])


class WebhookSecretResponse(BaseModel):
    secret: str = Field(examples=["mJ0hZ7Yp3nq6R1vXc9sKd2fGb8uTe5wLa4iOxNzQjCk"])


@router.get("/api/webhooks/ca-expiry", summary="Who is told before Step CA's certificates expire")
def route_api_get_ca_expiry_webhook() -> CAExpiryWebhook:
    return CAExpiryWebhook(webhook=ca_webhook())


@router.put("/api/webhooks/ca-expiry", summary="Set who is told before Step CA's certificates expire")
def route_api_set_ca_expiry_webhook(body: CAExpiryWebhook, request: Request) -> CAExpiryWebhook:
    """
    About Step CA's root and intermediate certificates. The webhook gets a POST request with `event: "ca_certificates_expiring"`;
    blueprints have webhooks of their own (`expiry_webhook`).
    """
    set_setting(SETTING_CA_EXPIRY_WEBHOOK, body.model_dump())
    audit("Webhook about Step CA's certificates changed", by=request.state.auth_client_cert["identity"],
          before=body.webhook and body.webhook.before)
    return body


@router.post("/api/webhooks/test", summary="Send a test to a webhook")
async def route_api_test_webhook(body: WebhookAddress) -> WebhookTestResponse:
    """A request with `event: "test"`, signed like the real ones. The address doesn't have to be saved."""
    error = await send(body.url, test_payload(utc_now()))
    return WebhookTestResponse(delivered=error is None, error=error)


@router.post("/api/webhooks/secret", summary="Get the secret that a webhook's requests are signed with")
def route_api_webhook_secret(body: WebhookAddress) -> WebhookSecretResponse:
    """
    The header `X-TinyPKI-Signature` of each request is `sha256=` and the hexadecimal HMAC-SHA256 of its body, with this secret as
    the key. The secret belongs to the address, and changes only with it.
    """
    return WebhookSecretResponse(secret=signing_secret(body.url))
