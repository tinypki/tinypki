"""
Webhooks that are called before certificates expire: one for Step CA's own certificates, and one for each blueprint that has it set.

A certificate is reported once for each time before its end that is configured. What was delivered is remembered in the database
(ExpiryNotice), and what wasn't is sent again in the next round, so a receiver may get something twice, but doesn't miss it.
"""
import asyncio
import hashlib
import hmac
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Literal, Optional
from urllib.parse import urlsplit

import httpx
import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, field_validator
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlmodel import Session, col, select

from .audit import audit
from .cached_upstream import cached_upstream_request
from .duration import parse_duration
from .settings import SETTING_CA_EXPIRY_WEBHOOK, get_setting
from .tls_trust import outbound_tls_context
from .util import utc_now
from .validators import Duration
from ..config import LOG_NAME, TINYPKI_ADMIN_URL, TINYPKI_EXPIRY_CHECK_INTERVAL, derive_token
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import ExpiryNotice, TinyBlueprint, TinyInvitation
from ..dependencies import engine

logger = structlog.stdlib.get_logger(LOG_NAME)

TIMEOUT_SECONDS = 15
SIGNATURE_HEADER = "X-TinyPKI-Signature"
# in one request; everybody may have got their certificates on the same day
MAX_CERTIFICATES = 100
# in the text for people; the rest is only counted
MAX_LINES = 10

# ExpiryNotice.webhook
CA_WEBHOOK = "ca"


def blueprint_webhook(name: str) -> str:
    return f"blueprint:{name}"


# --- settings ---

def _check_url(value: str) -> str:
    try:
        url = httpx.URL(value)
    except (httpx.InvalidURL, ValueError):
        raise ValueError("invalid URL")

    if url.scheme not in ("http", "https") or not url.host:
        raise ValueError("expected an address that starts with https:// or http://")

    return value


WebhookURL = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000), AfterValidator(_check_url)]


class ExpiryWebhook(BaseModel):
    url: WebhookURL = Field(examples=["https://chat.example.com/hooks/abc"],
                            description="Gets a POST request with JSON. Redirects aren't followed")
    before: list[Duration] = Field(min_length=1, max_length=5, examples=[["30d", "7d"]],
                                   description="How long before the end of a certificate's validity it's reported; once for each")

    model_config = {"extra": "forbid"}

    @field_validator("before")
    @classmethod
    def longest_first(cls, value: list[str]) -> list[str]:
        return [duration for _, duration in sorted({parse_duration(d): d for d in value}.items(), reverse=True)]


def ca_webhook() -> Optional[ExpiryWebhook]:
    stored = get_setting(SETTING_CA_EXPIRY_WEBHOOK)
    return ExpiryWebhook(**stored["webhook"]) if stored and stored["webhook"] else None


def signing_secret(url: str) -> str:
    """What a receiver checks signatures with. Every address has its own, so that none can pretend to be TinyPKI at another."""
    return derive_token(f"expiry-webhook/v1:{url}")


# --- what to report ---

@dataclass(frozen=True)
class Expiring:
    fingerprint: str
    not_before: datetime
    not_after: datetime
    # for people. Not the Common Name: it may be of the owner's choice, and chat programs give some words a meaning
    label: str
    # for the receiver's program
    details: dict


@dataclass(frozen=True)
class Due:
    certificate: Expiring
    before_seconds: int


def find_due(certificates: Iterable[Expiring], before: list[str], delivered: dict[str, int], now: datetime) -> list[Due]:
    """
    Which certificates have come closer to their end than one of the times in `before` since they were last reported.
    `delivered` has the time they were reported for, in seconds, by fingerprint.
    """
    due = []

    for cert in certificates:
        remaining, validity = (cert.not_after - now).total_seconds(), (cert.not_after - cert.not_before).total_seconds()
        # one that never was valid for so long isn't reported as soon as it's issued
        reached = [int(seconds) for d in before if remaining <= (seconds := parse_duration(d)) < validity]

        # the shortest one that was reached: a webhook set up late doesn't report the same certificate several times in a row
        if remaining > 0 and reached and min(reached) < delivered.get(cert.fingerprint, float("inf")):
            due.append(Due(cert, min(reached)))

    return sorted(due, key=lambda d: d.certificate.not_after)


def _time(value: datetime) -> str:
    return value.isoformat(timespec="seconds") + "Z"


def _common_details(fingerprint: str, serial_no: str, subject: Optional[str], not_before: datetime, not_after: datetime) -> dict:
    return {"serial_no": serial_no, "fingerprint_sha256": fingerprint, "subject_name": subject,
            "time_not_before": _time(not_before), "time_not_after": _time(not_after)}


def _authority(cert: x509.Certificate, type_: Literal["ROOT", "INTERMEDIATE"]) -> Expiring:
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    not_before, not_after = (t.replace(tzinfo=None) for t in (cert.not_valid_before_utc, cert.not_valid_after_utc))
    subject = cert.subject.rfc4514_string()

    return Expiring(
        fingerprint, not_before, not_after, label=f"{type_.lower()} {subject}",
        details={"type": type_, **_common_details(fingerprint, str(cert.serial_number), subject, not_before, not_after)})


async def read_authorities() -> list[Expiring]:
    """Step CA's roots and intermediates."""
    roots = await cached_upstream_request("/roots.pem")
    intermediates = await cached_upstream_request("/intermediates.pem")

    return [_authority(cert, "ROOT") for cert in x509.load_pem_x509_certificates(roots.body)] \
        + [_authority(cert, "INTERMEDIATE") for cert in x509.load_pem_x509_certificates(intermediates.body)]


def _of_blueprint(session: Session, name: str, before: list[str], now: datetime) -> list[Expiring]:
    """Certificates that aren't revoked, issued with invitations of the blueprint or by its self-service."""
    until = now + timedelta(seconds=max(map(parse_duration, before)))
    found = session.exec(
        select(Certificate)
        .join(TinyInvitation, col(TinyInvitation.serial_no) == Certificate.serial_no)
        .outerjoin(Revocation, col(Revocation.serial_no) == Certificate.serial_no)
        .where(TinyInvitation.blueprint_name == name, col(Revocation.serial_no).is_(None),
               Certificate.time_not_after > now, Certificate.time_not_after <= until)
        .order_by(col(Certificate.time_not_after))).all()

    return [Expiring(
        c.fingerprint_sha256, c.time_not_before, c.time_not_after,
        label=(c.subject_alt_names or [c.serial_no])[0].partition(":")[2] or c.serial_no,
        details={**_common_details(c.fingerprint_sha256, c.serial_no, c.subject_name, c.time_not_before, c.time_not_after),
                 "subject_alt_names": c.subject_alt_names or [],
                 "url": TINYPKI_ADMIN_URL and f"{TINYPKI_ADMIN_URL}/certificates/{c.serial_no}"}) for c in found]


@dataclass(frozen=True)
class Pending:
    """What one webhook has to be told."""
    key: str
    webhook: ExpiryWebhook
    # None: Step CA's own certificates
    blueprint: Optional[str]
    due: list[Due]


async def read_pending() -> list[Pending]:
    def of_blueprints() -> list[Pending]:
        with Session(engine) as session:
            blueprints = session.exec(select(TinyBlueprint).where(col(TinyBlueprint.expiry_webhook).is_not(None))
                                      .order_by(TinyBlueprint.name)).all()
            pending = []

            for blueprint in blueprints:
                key, webhook = blueprint_webhook(blueprint.name), ExpiryWebhook.model_validate(blueprint.expiry_webhook)
                found = _of_blueprint(session, blueprint.name, webhook.before, now)
                pending.append(Pending(key, webhook, blueprint.name, find_due(found, webhook.before, _delivered(session, key), now)))

            return pending

    def of_the_ca(webhook: ExpiryWebhook, authorities: list[Expiring]) -> Pending:
        with Session(engine) as session:
            return Pending(CA_WEBHOOK, webhook, None, find_due(authorities, webhook.before, _delivered(session, CA_WEBHOOK), now))

    now = utc_now()
    pending = await asyncio.to_thread(of_blueprints)

    if webhook := await asyncio.to_thread(ca_webhook):
        try:
            pending.append(await asyncio.to_thread(of_the_ca, webhook, await read_authorities()))
        except Exception as e:  # the others can be told nevertheless
            logger.warning("Unable to read when Step CA's certificates expire", error=f"{e.__class__.__name__}: {e}")

    return pending


def _delivered(session: Session, key: str) -> dict[str, int]:
    return {n.fingerprint_sha256: n.before_seconds for n in session.exec(select(ExpiryNotice).where(ExpiryNotice.webhook == key)).all()}


def _remember(key: str, due: list[Due]) -> None:
    with Session(engine) as session:
        for d in due:
            session.exec(pg_insert(ExpiryNotice).values(
                webhook=key, fingerprint_sha256=d.certificate.fingerprint, before_seconds=d.before_seconds,
                expires_at=d.certificate.not_after,
            ).on_conflict_do_update(index_elements=["webhook", "fingerprint_sha256"], set_={"before_seconds": d.before_seconds}))

        session.commit()


def _forget_expired() -> None:
    with Session(engine) as session:
        session.execute(delete(ExpiryNotice).where(col(ExpiryNotice.expires_at) < utc_now()))
        session.commit()


# --- sending ---

def _in(not_after: datetime, now: datetime) -> str:
    hours = int((not_after - now).total_seconds() // 3600)
    return f"in {hours // 24} days" if hours >= 48 else f"in {hours} hours"


def make_payload(pending: Pending, due: list[Due], now: datetime) -> dict:
    count = len(due)

    if pending.blueprint is None:
        title = "A certificate of the CA itself expires" if count == 1 else f"{count} certificates of the CA itself expire"
        subject = {"event": "ca_certificates_expiring"}
    else:
        title = f"{count} certificate{'' if count == 1 else 's'} of the blueprint \"{pending.blueprint}\" expire{'s' if count == 1 else ''}"
        subject = {"event": "certificates_expiring", "blueprint": pending.blueprint}

    lines = [f"- {d.certificate.label}: {d.certificate.not_after:%Y-%m-%d %H:%M} UTC ({_in(d.certificate.not_after, now)})"
             for d in due[:MAX_LINES]]

    if count > MAX_LINES:
        lines.append(f"- and {count - MAX_LINES} more")

    return {**subject, "time": _time(now), "text": "\n".join([f"TinyPKI: {title} soon.", *lines]),
            "certificates": [d.certificate.details for d in due]}


def test_payload(now: datetime) -> dict:
    return {"event": "test", "time": _time(now), "text": "TinyPKI: this is a test. The webhook works.", "certificates": []}


async def send(url: str, payload: dict) -> Optional[str]:
    """Returns what went wrong, without the address, which may contain a secret; None: the receiver has it."""
    body = json.dumps(payload).encode()
    signature = hmac.new(signing_secret(url).encode(), body, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "User-Agent": "TinyPKI", SIGNATURE_HEADER: f"sha256={signature}"}

    try:
        async with asyncio.timeout(TIMEOUT_SECONDS), httpx.AsyncClient(verify=await outbound_tls_context()) as client, \
                client.stream("POST", url, content=body, headers=headers) as response:
            # what it says is of no use, and may be endless
            return None if response.is_success else f"the server answered HTTP {response.status_code}"
    except TimeoutError:
        return f"no answer within {TIMEOUT_SECONDS} seconds"
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as e:
        return f"unable to connect ({e.__class__.__name__})"


async def _deliver(pending: Pending) -> None:
    for i in range(0, len(pending.due), MAX_CERTIFICATES):
        due = pending.due[i:i + MAX_CERTIFICATES]

        if error := await send(pending.webhook.url, make_payload(pending, due, utc_now())):
            logger.warning("Unable to call the webhook about expiring certificates, retrying", webhook=pending.key,
                           host=urlsplit(pending.webhook.url).hostname, certificates=len(pending.due) - i, error=error)
            return

        await asyncio.to_thread(_remember, pending.key, due)
        await asyncio.to_thread(audit, "Expiring certificates reported", webhook=pending.key,
                                serial_no=[d.certificate.details["serial_no"] for d in due])


async def report_expiring() -> None:
    """One round."""
    # one slow receiver doesn't hold up the others
    await asyncio.gather(*(_deliver(p) for p in await read_pending()))
    await asyncio.to_thread(_forget_expired)


async def keep_reporting_expiring() -> None:
    while True:
        try:
            await report_expiring()
        except Exception as e:
            logger.warning("Unable to check which certificates expire soon, retrying", error=f"{e.__class__.__name__}: {e}")

        await asyncio.sleep(TINYPKI_EXPIRY_CHECK_INTERVAL)
