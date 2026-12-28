"""All errors of the API look the same, whoever finds them."""
import pytest
from fastapi.testclient import TestClient

from app.app import app
from app.config import PORTAL_DMZ_AUTH_TOKEN
from app.internal.exc import TinyPKIError, TinyPKIErrorReason, describe_validation_errors

# as the DMZ sends requests; without the application's background tasks
client = TestClient(app, headers={"X-TinyPKI-Proxy": f"{PORTAL_DMZ_AUTH_TOKEN} "}, raise_server_exceptions=False)


def error_of(response) -> dict:
    body = response.json()
    assert list(body) == ["error"] and set(body["error"]) == {"code", "message"}, body
    return body["error"]


def test_no_such_address():
    response = client.get("/public/api/nothing")
    assert response.status_code == 404
    assert error_of(response)["code"] == "NOT_FOUND"


def test_another_method():
    response = client.delete("/public/api/redeem/init")
    assert response.status_code == 405
    assert error_of(response)["code"] == "METHOD_NOT_ALLOWED"
    assert response.headers["allow"] == "POST"


@pytest.mark.parametrize("request_", [dict(json={}), dict(json=[]), dict(content="{", headers={"Content-Type": "application/json"})])
def test_request_that_makes_no_sense(request_):
    response = client.post("/public/api/redeem/init", **request_)
    assert response.status_code == 422
    assert error_of(response)["code"] == "INVALID_REQUEST"
    # says what is wrong
    assert len(error_of(response)["message"]) > 5


def test_without_a_certificate():
    response = client.get("/api/invitations")
    assert response.status_code in (401, 403)
    error_of(response)


def test_message_can_be_replaced():
    error = TinyPKIError(400, TinyPKIErrorReason.NAME_TAKEN, "Taken.", headers={"X-Test": "1"})
    response = error.to_response()
    assert response.body == b'{"error":{"code":"NAME_TAKEN","message":"Taken."}}'
    assert response.headers["x-test"] == "1"
    assert TinyPKIError(400, TinyPKIErrorReason.NAME_TAKEN).message == TinyPKIErrorReason.NAME_TAKEN.value


def test_describe_validation_errors():
    assert describe_validation_errors([
        {"loc": ("body", "names", 0), "msg": "Value error, too long"}, {"loc": ("body",), "msg": "Field required"},
    ]) == "names.0: too long; Field required"


def test_description_has_no_other_errors():
    description = app.openapi()
    assert "HTTPValidationError" not in description["components"]["schemas"]

    for path, operations in description["paths"].items():
        for method, operation in operations.items():
            for status, response in operation["responses"].items():
                json_ = response.get("content", {}).get("application/json", {})
                examples = [e["value"] for e in json_.get("examples", {}).values()]

                # the health check describes the problem itself
                if status.startswith(("4", "5")) and path != "/public/healthz":
                    assert all(set(e) == {"error"} for e in examples), (method, path, status)
