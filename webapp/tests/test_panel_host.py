"""With the panel's token, the webapp answers only requests for the panel's hostname."""
import pytest
from fastapi.testclient import TestClient

from app.app import app
from app.config import PORTAL_DMZ_AUTH_TOKEN, PROXY_AUTH_TOKEN

# without the application's background tasks
client = TestClient(app, raise_server_exceptions=False)


def ask(token: str | None, host: str, path: str = "/api/me") -> tuple[int, str]:
    headers = {"Host": host} | ({"X-TinyPKI-Proxy": f"{token} "} if token else {})
    response = client.get(path, headers=headers, follow_redirects=False)
    return response.status_code, response.json()["error"]["code"]


# conftest.py: the panel is https://panel.example.com
@pytest.mark.parametrize("host", ["panel.example.com", "PANEL.Example.com", "panel.example.com:443"])
def test_the_panels_address(host):
    # it gets as far as the question about the certificate
    assert ask(PROXY_AUTH_TOKEN, host) == (401, "AUTH_NO_CLIENT_CERT")


@pytest.mark.parametrize("host", [
    "pki.example.com", "evil.example", "panel.example.com.", "panel.example.com.evil.example", "xpanel.example.com",
    "panel.example.com:", "panel.example.com:14443", "panel.example.com:80", "panel.example.com:0443",
    "panel.example.com:443/public/", "panel.example.com:evil.example", "panel.example.com:443:443",
    "panel.example.com@evil.example", "[panel.example.com]", " panel.example.com", "",
])
@pytest.mark.parametrize("path", ["/api/me", "/api/me/", "/public/healthz"])
def test_another_address(host, path):
    assert ask(PROXY_AUTH_TOKEN, host, path) == (421, "INVALID_REQUEST")


def test_only_the_panels_reverse_proxy_passes_the_header_on():
    # portal-dmz makes its requests anew, and without a token nothing but /public/ answers anyway
    assert ask(PORTAL_DMZ_AUTH_TOKEN, "webapp:8080") == (403, "NOT_ON_EXTRANET")
    assert ask(None, "evil.example") == (401, "PROXY_AUTH_INVALID")
    assert client.get("/public/healthz", headers={"Host": "127.0.0.1:8080"}).status_code != 421


@pytest.mark.parametrize("address, hosts", [
    ("https://panel.example.com:14443", {"panel.example.com:14443"}),
    ("https://Panel.example.com", {"panel.example.com", "panel.example.com:443"}),
    ("http://panel.localhost", {"panel.localhost", "panel.localhost:80"}),
    ("https://[2001:db8::1]:14443", {"[2001:db8::1]:14443"}),
    (None, set()),
])
def test_hosts_of_an_address(monkeypatch, address, hosts):
    from app.internal import proxy

    monkeypatch.setattr(proxy, "TINYPKI_ADMIN_URL", address)
    assert proxy._panel_hosts() == hosts
