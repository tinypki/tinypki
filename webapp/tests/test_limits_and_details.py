from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

from app.internal import log_budget
from app.internal.log_budget import LogBudget
from app.internal.rate_limit import RateLimit, client_bucket
from app.internal.x509_list_query import _read_cursor
from app.internal.x509_text import describe_certificate
from .certificates import make_certificate


@pytest.mark.parametrize("address, bucket", [
    ("10.0.0.1", "10.0.0.1"), ("::ffff:10.0.0.1", "10.0.0.1"), ("2001:db8:1:2:3::4", "2001:db8:1:2::"), ("nonsense", "nonsense")])
def test_client_bucket(address, bucket):
    assert client_bucket(address) == bucket


def test_rate_limit():
    limit = RateLimit(2, window=60)
    assert [limit.allow("a", now) for now in (0, 1, 2)] == [True, True, False]
    assert limit.allow("b", 2)
    assert limit.allow("a", 61.5)


def test_log_budget(monkeypatch):
    monkeypatch.setattr(log_budget, "is_open_to_anybody", lambda request: request.scope["path"].startswith("/public/"))
    monkeypatch.setattr(log_budget, "client_address", lambda request: request.address)
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(log_budget.time, "monotonic", lambda: clock.now)

    def request(address: str, path: str = "/public/x") -> SimpleNamespace:
        return SimpleNamespace(address=address, scope={"path": path})

    budget = LogBudget(per_address=2, altogether=3)
    assert [budget.allows(request("a")) for _ in range(3)] == [True, True, False]
    assert [budget.allows(request("b")), budget.allows(request("c"))] == [True, False]
    # what the panel does is always logged, the health check never
    assert budget.allows(request("a", "/api/x")) and not budget.allows(request("d", log_budget.HEALTH_PATH))

    budget.count(request("a"), 404)
    budget.count(request("c"), 200)
    budget.count(request("a"), 404)
    budget.count(request("a", log_budget.HEALTH_PATH), 200)
    assert budget.summary() is None
    clock.now += log_budget.SUMMARY_SECONDS
    assert budget.summary() == {"requests": 3, "statuses": {"200": 1, "404": 2}, "most_from": {"a": 2, "c": 1}}
    clock.now += log_budget.SUMMARY_SECONDS
    assert budget.summary() is None


def test_cursor_in_any_time_zone():
    assert _read_cursor("2026-01-01T12:00:00+02:00") == _read_cursor("2026-01-01T10:00:00Z") == _read_cursor("2026-01-01T10:00:00")


def test_certificate_details():
    unknown = x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4"), b"\x05\x00")
    details = describe_certificate(make_certificate(
        "Test", ("dns:example.com", "ip:10.0.0.1"),
        (x509.BasicConstraints(ca=True, path_length=0), True),
        (x509.KeyUsage(True, False, False, False, False, True, True, False, False), True),
        (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False),
        (unknown, False)))
    found = {e.oid: (e.critical, e.value) for e in details.extensions}
    assert found["2.5.29.17"] == (False, ["DNS:example.com", "IP Address:10.0.0.1"])
    assert found["2.5.29.19"] == (True, ["CA:TRUE, pathlen:0"])
    assert found["2.5.29.15"] == (True, ["Digital Signature, Certificate Sign, CRL Sign"])
    assert found["2.5.29.37"] == (False, ["TLS Web Client Authentication"])
    # one that TinyPKI doesn't know is shown as it is
    assert found["1.2.3.4"] == (False, ["05:00"])
