from types import SimpleNamespace

import pytest

from app.dbmodels.tinypki import KeygenFlow
from app.internal import redeem_logic
from app.internal.exc import InvalidCSR, TinyPKIError, TinyPKIErrorReason
from app.internal.redeem_logic import RedeemRequest, create_api_redeem_token, read_api_redeem_token, redeeming

CLIENT, SERVER = KeygenFlow.CLIENT_SIDE, KeygenFlow.SERVER_SIDE
ACCOUNTS = {7: SimpleNamespace(blocked=False), 8: SimpleNamespace(blocked=True)}
SESSION = SimpleNamespace(get=lambda _model, key: ACCOUNTS.get(key))


# --- tokens ---

@pytest.mark.parametrize("request_, flow", [
    (RedeemRequest("hash"), CLIENT),
    (RedeemRequest("hash", account_id=7, code_confirmed=True), CLIENT),
    (RedeemRequest("hash", pkcs12_password="secret"), SERVER)])
def test_token(request_, flow):
    token = create_api_redeem_token(request_, flow)
    assert "secret" not in token
    assert read_api_redeem_token(SESSION, token, flow) == request_


def refused(token: str, flow: KeygenFlow) -> tuple[int, TinyPKIErrorReason]:
    with pytest.raises(TinyPKIError) as e:
        read_api_redeem_token(SESSION, token, flow)

    return e.value.status_code, e.value.reason


def test_token_of_the_other_flow():
    assert refused(create_api_redeem_token(RedeemRequest("hash"), CLIENT), SERVER) == (401, TinyPKIErrorReason.INVALID_TOKEN)


@pytest.mark.parametrize("token", ["", "nonsense", "a.b.c.d.e", "ä"])
def test_token_that_is_not_one(token):
    assert refused(token, CLIENT) == (401, TinyPKIErrorReason.INVALID_TOKEN)


def test_token_that_was_changed():
    header, key, iv, text, tag = create_api_redeem_token(RedeemRequest("hash"), CLIENT).split(".")
    text = ("A" if text[0] != "A" else "B") + text[1:]
    assert refused(".".join((header, key, iv, text, tag)), CLIENT) == (401, TinyPKIErrorReason.INVALID_TOKEN)


def test_expired_token(monkeypatch):
    now = redeem_logic.time.time()
    monkeypatch.setattr(redeem_logic, "time", SimpleNamespace(time=lambda: now - redeem_logic.TOKEN_VALIDITY - 3600))
    token = create_api_redeem_token(RedeemRequest("hash"), CLIENT)
    assert refused(token, CLIENT) == (401, TinyPKIErrorReason.TOKEN_EXPIRED)


def test_token_of_a_blocked_account():
    token = create_api_redeem_token(RedeemRequest("hash", account_id=8), CLIENT)
    assert refused(token, CLIENT) == (403, TinyPKIErrorReason.ACCOUNT_BLOCKED)


# --- what becomes of the invitation ---

@pytest.fixture
def outcome(monkeypatch):
    """What was done with the invitation, in place of the database."""
    events: list[str] = []
    invitation = SimpleNamespace(blueprint=SimpleNamespace(keygen_flow=CLIENT))
    monkeypatch.setattr(redeem_logic, "lock_invitation", lambda _s, _r: events.append("locked") or invitation)
    monkeypatch.setattr(redeem_logic, "unlock_invitation", lambda _s, _i: events.append("unlocked"))
    monkeypatch.setattr(redeem_logic, "fail_invitation", lambda _s, _i, error: events.append(f"failed: {error.splitlines()[-1]}"))
    return events


def redeem(error: Exception | None = None, flow: KeygenFlow = CLIENT) -> None:
    with redeeming(SESSION, RedeemRequest("hash"), flow):
        if error:
            raise error


def test_redeemed(outcome):
    redeem()
    assert outcome == ["locked"]


@pytest.mark.parametrize("kwargs, status", [
    (dict(flow=SERVER), 400),
    (dict(error=InvalidCSR("another key")), 400),
    (dict(error=TinyPKIError(503, TinyPKIErrorReason.STEPCA_ERROR)), 503)])
def test_can_be_tried_again(outcome, kwargs, status):
    with pytest.raises(TinyPKIError) as e:
        redeem(**kwargs)

    assert e.value.status_code == status
    assert outcome == ["locked", "unlocked"]


@pytest.mark.parametrize("error, recorded", [
    (TinyPKIError(400, TinyPKIErrorReason.NAME_TAKEN, "taken"), "failed: NAME_TAKEN: taken"),
    (RuntimeError("Step CA said no"), "failed: RuntimeError: Step CA said no")])
def test_fails_for_good(outcome, error, recorded):
    with pytest.raises(TinyPKIError) as e:
        redeem(error)

    # the recipient isn't told why
    assert (e.value.status_code, e.value.reason) == (500, TinyPKIErrorReason.CERT_ISSUANCE_ERROR)
    assert "said no" not in e.value.message and "taken" not in e.value.message
    assert outcome == ["locked", recorded]
