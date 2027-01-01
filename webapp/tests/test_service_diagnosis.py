"""What the check of a service finds, with real connections to this machine, which the real one refuses to make."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.dbmodels.tinypki import Service
from app.internal import gateway, service_diagnosis
from app.internal.service_diagnosis import Result, _check_upstream, is_own_address


class Handler(BaseHTTPRequestHandler):
    hosts: list = []

    def do_GET(self) -> None:
        self.hosts.append(self.headers["Host"])
        self.send_response({"down.test": 500, "other.test": 404, "moved.test": 302}.get(self.headers["Host"], 200))
        # not followed
        self.send_header("Location", "http://169.254.169.254/")
        self.end_headers()

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def port():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def service(upstream: str, **kw) -> Service:
    return Service(name="x", hostname="x.test", upstream=upstream, **kw)


def test_addresses_of_the_container_itself():
    assert all(map(is_own_address, ("127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "fe80::1%eth0", "::ffff:127.0.0.1")))
    assert not any(map(is_own_address, ("10.0.0.5", "192.168.1.2", "fd00::1", "1.1.1.1")))


def test_refuses_to_connect_to_itself(port):
    Handler.hosts.clear()
    check = _check_upstream(service(f"http://127.0.0.1:{port}"))
    assert check.result is Result.FAILED and "can't be the address" in check.message and not Handler.hosts


@pytest.mark.parametrize("host, result, text", [
    (None, Result.OK, "status 200"), ("moved.test", Result.OK, "status 302"), ("down.test", Result.FAILED, "status 500"),
    ("other.test", Result.UNKNOWN, "Host header")])
def test_answers(port, monkeypatch, host, result, text):
    monkeypatch.setattr(service_diagnosis, "is_own_address", lambda _: False)
    Handler.hosts.clear()
    check = _check_upstream(service(f"http://127.0.0.1:{port}", upstream_host=host))
    assert (check.result, text in check.message, Handler.hosts) == (result, True, [host or "x.test"]), check


@pytest.mark.parametrize("services_port, host, sent", [
    (443, None, "x.test"), (8444, None, "x.test:8444"), (8444, "wiki.lan", "wiki.lan")])
def test_sends_the_same_host_as_the_gateway(port, monkeypatch, services_port, host, sent):
    monkeypatch.setattr(service_diagnosis, "is_own_address", lambda _: False)
    monkeypatch.setattr(gateway, "TINYPKI_SERVICES_PORT", services_port)
    Handler.hosts.clear()
    _check_upstream(service(f"http://127.0.0.1:{port}", upstream_host=host))
    assert Handler.hosts == [sent]


def test_no_answer(port, monkeypatch):
    monkeypatch.setattr(service_diagnosis, "is_own_address", lambda _: False)
    assert "HTTPS" in _check_upstream(service(f"https://127.0.0.1:{port}")).message
    assert "refused" in _check_upstream(service("http://127.0.0.1:1")).message
    unknown = _check_upstream(service("http://nowhere.invalid"))
    assert unknown.result is Result.UNKNOWN and "gateway" in unknown.message
