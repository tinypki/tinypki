import hashlib
import hmac
import json
from datetime import datetime, timedelta

import httpx
import pytest
from pydantic import ValidationError

from app.internal import expiry_webhooks
from app.internal.duration import is_spread, parse_duration, spread_validity, to_go_duration
from app.internal.expiry_webhooks import ExpiryWebhook, Expiring, Pending, find_due, make_payload, send, signing_secret
from app.routers.api_blueprints import BlueprintUpdateRequest

NOW = datetime(2026, 6, 1)
DAY = 24 * 3600


def expiring(days: float, validity: float = 365, fingerprint: str = "f") -> Expiring:
    end = NOW + timedelta(days=days)
    return Expiring(fingerprint, end - timedelta(days=validity), end, "janusz@example.com", {"serial_no": "1"})


@pytest.mark.parametrize("validity", ["30d", "1y", "720h", "2y", "31d5h7m"])
def test_spread_is_at_most_a_tenth(validity):
    seconds = parse_duration(validity)
    found = [parse_duration(to_go_duration(spread_validity(validity, "5m"))) for _ in range(2000)]
    assert is_spread(validity)
    assert all(seconds * 0.9 <= f <= seconds and f % 60 == 0 for f in found)
    # both ends are reached, more or less
    assert min(found) < seconds * 0.905 and max(found) > seconds * 0.995


def test_spread_stays_within_what_the_provisioner_allows():
    assert {spread_validity("30d", "720h") for _ in range(50)} == {"43200m"}
    assert all(parse_duration(spread_validity("30d", "29d")) >= 29 * DAY for _ in range(500))


def test_short_ones_are_not_spread():
    assert [is_spread(v) for v in ("12h", "29d", "719h59m", "30d")] == [False, False, False, True]


@pytest.mark.parametrize("remaining, delivered, expected", [
    (40, None, None), (30, None, 30), (12, None, 30), (7, None, 7), (1, None, 7), (0, None, None), (-1, None, None),
    # once for each time
    (29, 30, None), (7, 30, 7), (3, 7, None),
    # other times were set in the meantime
    (20, 60, 30), (20, 14, None)])
def test_when_a_certificate_is_reported(remaining, delivered, expected):
    due = find_due([expiring(remaining)], ["30d", "7d"], {"f": delivered * DAY} if delivered else {}, NOW)
    assert [d.before_seconds for d in due] == ([expected * DAY] if expected else [])


def test_short_certificates_are_not_reported_when_they_are_issued():
    assert find_due([expiring(0.5, validity=0.5)], ["30d", "7d"], {}, NOW) == []
    assert [d.before_seconds for d in find_due([expiring(6, validity=20)], ["30d", "7d"], {}, NOW)] == [7 * DAY]


def test_settings():
    assert ExpiryWebhook(url=" https://a.test/x ", before=["7d", "30d", "168h"]).before == ["30d", "168h"]

    for wrong in ({"url": "ftp://a.test"}, {"url": "https://"}, {"url": "a.test"}, {"before": []}, {"before": ["0d"]}, {"before": ["x"]},
                  {"before": [f"{i}d" for i in range(1, 7)]}, {"other": 1}):
        with pytest.raises(ValidationError):
            ExpiryWebhook(**{"url": "https://a.test", "before": ["7d"], **wrong})


@pytest.mark.parametrize("validity, before, spread, fits", [
    ("90d", "30d", True, True), ("30d", "28d", True, False), ("30d", "28d", False, True), ("12h", "1d", True, False),
    ("7d", "7d", True, False)])
def test_blueprints_whose_certificates_are_reported_at_once(validity, before, spread, fits):
    def request():
        return BlueprintUpdateRequest(provisioner_name="tinypki", not_after=validity, spread_expiry=spread,
                                      expiry_webhook={"url": "https://a.test", "before": [before]})

    if fits:
        assert request().expiry_webhook
    else:
        with pytest.raises(ValidationError, match="shorter than"):
            request()


def test_payload():
    webhook = ExpiryWebhook(url="https://a.test", before=["30d"])
    due = find_due([expiring(3 + i, fingerprint=str(i)) for i in range(12)], webhook.before, {}, NOW)
    payload = make_payload(Pending("blueprint:x", webhook, "x", due), due, NOW)
    assert payload["event"] == "certificates_expiring" and len(payload["certificates"]) == 12
    lines = payload["text"].split("\n")
    assert lines[0] == 'TinyPKI: 12 certificates of the blueprint "x" expire soon.'
    assert lines[1] == "- janusz@example.com: 2026-06-04 00:00 UTC (in 3 days)"
    assert lines[-1] == "- and 2 more" and len(lines) == 12


@pytest.mark.anyio
@pytest.mark.parametrize("answer, problem", [
    (200, None), (204, None), (302, "HTTP 302"), (500, "HTTP 500"), (httpx.ConnectError("https://a.test/secret"), "ConnectError")])
async def test_sending(monkeypatch, answer, problem):
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)

        if isinstance(answer, Exception):
            raise answer

        return httpx.Response(answer, headers={"Location": "https://b.test"})

    async def no_tls_context():
        return True

    client = httpx.AsyncClient
    monkeypatch.setattr(expiry_webhooks, "outbound_tls_context", no_tls_context)
    monkeypatch.setattr(expiry_webhooks.httpx, "AsyncClient", lambda **_: client(transport=httpx.MockTransport(handle)))
    error = await send("https://a.test/secret", {"event": "test"})
    # redirects aren't followed, and the address isn't in the error
    assert len(requests) == 1 and "secret" not in str(error)
    assert error is None if problem is None else problem in error
    body = requests[0].content
    expected = hmac.new(signing_secret("https://a.test/secret").encode(), body, hashlib.sha256).hexdigest()
    assert json.loads(body) == {"event": "test"} and requests[0].headers["X-TinyPKI-Signature"] == f"sha256={expected}"


def test_every_address_has_its_own_secret():
    assert signing_secret("https://a.test/1") != signing_secret("https://a.test/2")


@pytest.fixture
def anyio_backend():
    return "asyncio"
