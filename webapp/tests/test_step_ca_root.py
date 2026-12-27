"""What counts as another CA than the pinned one, for which the webapp doesn't start."""
import ssl

import httpx
import pytest

from app import app as application
from app.stepapi import ca_fingerprint
from app.stepapi.ca_fingerprint import StepCARootMismatch, is_root_mismatch


def tls_error(code: int) -> httpx.ConnectError:
    """As httpx reports it: with the reason one or more levels below."""
    reason = ssl.SSLCertVerificationError(1, "certificate verify failed")
    reason.verify_code = code
    inner, error = RuntimeError(), httpx.ConnectError("certificate verify failed")
    inner.__cause__, error.__cause__ = reason, inner
    return error


@pytest.mark.parametrize("error, mismatch", [
    (tls_error(20), True), (tls_error(19), True), (StepCARootMismatch(), True),
    # expired; another hostname
    (tls_error(10), False), (tls_error(62), False),
    (httpx.ConnectError("refused"), False), (httpx.ReadTimeout("slow"), False), (OSError(), False), (None, False)])
def test_only_another_root_is_a_mismatch(error, mismatch):
    assert is_root_mismatch(error) == mismatch


@pytest.mark.anyio
@pytest.mark.parametrize("answer, expected", [
    (httpx.Response(404, json={"status": 404, "message": "The requested resource could not be found."}), StepCARootMismatch),
    # of a reverse proxy
    (httpx.Response(404, text="404 page not found"), httpx.HTTPStatusError), (httpx.Response(404, json=[]), httpx.HTTPStatusError),
    (httpx.Response(503, json={"status": 503}), httpx.HTTPStatusError)])
async def test_a_root_that_step_ca_does_not_have(monkeypatch, answer, expected):
    client = httpx.AsyncClient
    monkeypatch.setattr(ca_fingerprint.httpx, "AsyncClient", lambda **_: client(transport=httpx.MockTransport(lambda _: answer)))

    with pytest.raises(expected):
        await ca_fingerprint._fetch_root("ab" * 32)


@pytest.mark.anyio
async def test_the_webapp_does_not_start_with_another_root(monkeypatch):
    attempts = []

    async def write(_directory: str) -> None:
        attempts.append(1)
        # not reachable at first, which is waited for
        raise httpx.ConnectError("refused") if len(attempts) < 3 else tls_error(20)

    async def no_sleep(_seconds: float) -> None:
        pass

    monkeypatch.setattr(application, "TINYPKI_ADMIN_DIR", "/nowhere")
    monkeypatch.setattr(application, "write_ca_bundle", write)
    monkeypatch.setattr(application.asyncio, "sleep", no_sleep)

    with pytest.raises(StepCARootMismatch, match="STEPCA_FINGERPRINT"):
        async with application.app_lifespan(application.app):
            pass

    assert len(attempts) == 3


@pytest.fixture
def anyio_backend():
    return "asyncio"
