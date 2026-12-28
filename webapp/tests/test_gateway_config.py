"""What administrators enter becomes a part of the reverse proxy's configuration, so it must not be able to say anything there."""
import asyncio
from contextlib import suppress
from types import SimpleNamespace

import jinja2
import pytest
from pydantic import TypeAdapter

from app.internal import gateway_config
from .certificates import make_certificate, pem

INJECTIONS = ["a b", "a\n}\nevil.com {", "a\u00a0b", "a\u0085b", "a\u2028b", "{$PROXY_AUTH_TOKEN}", "{env.PROXY_AUTH_TOKEN}",
              "{file./etc/passwd}", "`", '"', "<<X", "a#", "a\\", "a,b", "@x", "(x)", "\x00", "{args[0]}"]


@pytest.fixture(autouse=True)
def public_ca(monkeypatch):
    """The certificates for services are from a public CA."""
    monkeypatch.setattr(gateway_config, "is_issued_here", lambda _hostname: False)
    monkeypatch.setattr(gateway_config, "WILDCARD_DOMAIN", None)


def service(**fields) -> SimpleNamespace:
    return SimpleNamespace(**{
        "name": "test", "hostname": "s.example.com", "upstream": "http://app:3000", "upstream_ca": None, "upstream_host": None,
        "foreign_requests": False, "extra_headers": [], "enabled": True, **fields})


def read(type_, value):
    return TypeAdapter(type_).validate_python(value)


# --- what the API takes ---

@pytest.mark.parametrize("value, stored", [
    ("http://app:3000", "http://app:3000"), ("HTTPS://Wiki.LAN/", "https://wiki.lan"), ("http://10.0.0.5:0080", "http://10.0.0.5:80"),
    ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"), ("http://grafana_1", "http://grafana_1")])
def test_upstream(value, stored):
    assert read(gateway_config.Upstream, value) == stored


@pytest.mark.parametrize("value", [
    "app:3000", "ftp://app", "h2c://app", "http://app/path", "http://app?x", "http://u:p@app", "http://app:0", "http://app:65536",
    # Caddy refuses these, with the configuration of all services
    "http://app:443", "https://app:80", "http://[1.2.3.4]", "http://1.2.3", "http://127.1", "http://0x7f.1",
    # the reverse proxy itself, and parts of TinyPKI
    "http://localhost", "http://127.0.0.1", "http://[::1]", "http://[::ffff:127.0.0.1]", "http://169.254.169.254", "http://0.0.0.0",
    "http://webapp:8080", "http://db", "https://stepca.invalid:9000", "https://panel.example.com"])
def test_upstream_refuses(value):
    with pytest.raises(ValueError):
        read(gateway_config.Upstream, value)


@pytest.mark.parametrize("value", ["grafana", "*.example.com", "1.2.3.4", "a..example.com", "-a.example.com", "a_b.example.com",
                                   "pki.example.com", "PANEL.example.com.", "a.example.com, b.example.com", "\u212a.example.com\n{"])
def test_hostname_refuses(value):
    with pytest.raises(ValueError):
        read(gateway_config.ServiceHostname, value)


def test_hostname_that_the_wildcard_is_not_for(monkeypatch):
    monkeypatch.setattr(gateway_config, "WILDCARD_DOMAIN", "example.com")
    assert read(gateway_config.ServiceHostname, "Grafana.example.com.") == "grafana.example.com"

    for value in ("a.b.example.com", "grafana.example.org"):
        with pytest.raises(ValueError):
            read(gateway_config.ServiceHostname, value)


@pytest.mark.parametrize("type_, prefix", [
    (gateway_config.Upstream, "http://"), (gateway_config.ServiceHostname, ""), (gateway_config.HostHeader, ""),
    (gateway_config.HeaderName, "")])
@pytest.mark.parametrize("value", INJECTIONS)
def test_nothing_can_be_injected_through_the_api(type_, prefix, value):
    with pytest.raises(ValueError):
        read(type_, prefix + value)


@pytest.mark.parametrize("value", ["", "X_Token", "X-*", "-X", "X-", "X:", "X.Token", "\u212aey", "x" * 65,
                                   # what only the reverse proxy says, or what is about its connection with the client
                                   "Remote-User", "REMOTE-ADDR", "remote", "X-Remote-User", "Http-Remote-User", "X-TinyPKI-Proxy",
                                   "Forwarded",
                                   "X-Forwarded-Host", "X-Forwarded-User", "X-Real-IP", "Host", "Content-Length", "Transfer-Encoding",
                                   "Proxy", "Proxy-Authorization"])
def test_header_refuses(value):
    with pytest.raises(ValueError):
        read(gateway_config.HeaderName, value)


def test_header_is_written_as_caddy_does():
    assert [read(gateway_config.HeaderName, v) for v in (" depth ", "X-OC-MTime", "OCS-APIRequest", "If")] \
        == ["Depth", "X-Oc-Mtime", "Ocs-Apirequest", "If"]
    # otherwise one that a service adds could be there twice, which Caddy refuses
    assert [read(gateway_config.HeaderName, v) for v in gateway_config.CLIENT_HEADERS] == list(gateway_config.CLIENT_HEADERS)
    assert len(set(gateway_config.CLIENT_HEADERS)) == len(gateway_config.CLIENT_HEADERS)


# --- what is written ---

@pytest.mark.parametrize("field, prefix", [("hostname", ""), ("upstream", "http://"), ("upstream_host", "")])
@pytest.mark.parametrize("value", INJECTIONS)
def test_nothing_can_be_injected_through_the_database(field, prefix, value):
    with pytest.raises((ValueError, TypeError)):
        gateway_config.render_service(service(**{field: prefix + value}), "/run/tinypki/gateway")


@pytest.mark.parametrize("value", [*INJECTIONS, "Remote-User", "X-Forwarded-Host", "x_a"])
def test_headers_from_the_database_are_checked_again(value):
    with pytest.raises(ValueError):
        gateway_config.render_service(service(extra_headers=[value]), "/run/tinypki/gateway")


def test_only_harmless_characters_are_written():
    taken = set()

    for code in range(0x110000):
        with suppress(ValueError):
            taken.add(gateway_config._value(f"a{chr(code)}b")[1])

    assert "".join(sorted(taken)) == "+-./0123456789:=ABCDEFGHIJKLMNOPQRSTUVWXYZ[]_abcdefghijklmnopqrstuvwxyz"


@pytest.mark.parametrize("value", ["", "a\n", None, 5, True, ["a"]])
def test_only_text_is_written(value):
    with pytest.raises((ValueError, TypeError)):
        gateway_config._value(value)


VALUES = dict(hostname="h", address="h", headers=["Accept"], certificate=None, hsts=False, foreign_requests=False, upstream="http://a",
              upstream_host=None, upstream_ca=[])


@pytest.mark.parametrize("missing", VALUES)
def test_template_misses_nothing_silently(missing):
    gateway_config._TEMPLATE.render(**VALUES)

    with pytest.raises(jinja2.UndefinedError):
        gateway_config._TEMPLATE.render(**{k: v for k, v in VALUES.items() if k != missing})


def test_settings_have_an_effect(monkeypatch):
    plain = gateway_config.render_service(service(), "/dir")
    assert "s.example.com" in plain and "http://app:3000" in plain and "/dir" not in plain
    assert "wiki.lan" in gateway_config.render_service(service(upstream_host="wiki.lan"), "/dir")
    assert gateway_config.render_service(service(foreign_requests=True), "/dir") != plain
    assert gateway_config.render_service(service(extra_headers=["accept"]), "/dir") == plain
    more = gateway_config.render_service(service(extra_headers=["depth", "Depth"]), "/dir")
    assert "Depth" not in plain and more.count("@Depth not vars") == 1

    ca = pem(make_certificate("CA"))
    trusted = "".join(ca.splitlines()[1:-1])
    assert trusted in gateway_config.render_service(service(upstream="https://app", upstream_ca=ca), "/dir")
    # http:// has no certificates
    assert gateway_config.render_service(service(upstream_ca=ca), "/dir") == plain

    monkeypatch.setattr(gateway_config, "WILDCARD_DOMAIN", "example.com")
    assert gateway_config.WILDCARD_FILE in gateway_config.render_service(service(), "/dir")
    monkeypatch.setattr(gateway_config, "is_issued_here", lambda _hostname: True)
    assert "/dir/service-" in gateway_config.render_service(service(), "/dir")


def test_one_service_does_not_stop_the_others(monkeypatch, tmp_path):
    broken = {
        "port.example.com": dict(upstream="http://a:443"), "ip.example.com": dict(upstream="http://[1.2.3.4]"),
        "injection.example.com": dict(upstream="http://a {\n}"), "ca.example.com": dict(upstream="https://a", upstream_ca="junk")}
    services = [service(hostname="first.example.com"), *(service(hostname=h, **fields) for h, fields in broken.items()),
                service(hostname="last.example.com")]
    monkeypatch.setattr(gateway_config, "TINYPKI_GATEWAY_DIR", str(tmp_path))
    monkeypatch.setattr(gateway_config, "_enabled_services", lambda: services)
    monkeypatch.setattr(gateway_config, "problems", {})
    asyncio.run(gateway_config.publish_services())

    written = (tmp_path / gateway_config.FILE_NAME).read_text()
    assert "first.example.com" in written and "last.example.com" in written
    assert not any(h in written for h in broken)
    assert set(gateway_config.problems) == set(broken)
