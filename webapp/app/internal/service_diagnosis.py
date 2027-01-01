"""
Why a service can't be used: tried once, when an administrator asks for it, and never by itself.

TinyPKI does this from its own container, webapp. The gateway's container is another one, which may have networks of its own
(docs/services.md), so a failure here is a hint and not a proof, which the messages say. Nothing that the service answers is passed on
but the status code.
"""
import http.client
import ipaddress
import os
import socket
import ssl
from dataclasses import dataclass
from enum import Enum
from typing import Optional
from urllib.parse import urlsplit

from .gateway import service_address
from .gateway_config import problem_of
from ..config import TINYPKI_GATEWAY_DIR, TINYPKI_SERVICES_PORT
from ..dbmodels.tinypki import Service

TIMEOUT = 5
ELSEWHERE = "This was tried from the container webapp; gateway may have other networks."


class Result(Enum):
    OK = "OK"
    FAILED = "FAILED"
    # can't be told from here
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Check:
    name: str
    result: Result
    message: str


class _Stopped(Exception):
    """What comes after this can't be tried."""

    def __init__(self, result: Result, message: str):
        super().__init__(message)
        self.result, self.message = result, message


def _resolve(host: str, port: int) -> list[str]:
    try:
        return list(dict.fromkeys(str(a[4][0]) for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    except (OSError, UnicodeError):
        return []


def is_own_address(value: str) -> bool:
    """Addresses that mean the container itself or the machine's surroundings, and that a name may turn out to have."""
    address = ipaddress.ip_address(value.partition("%")[0])
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast


def _tls_context(authorities: Optional[str] = None) -> ssl.SSLContext:
    """Accepts what Caddy does: Python would also refuse CAs that aren't made strictly by the book, which private ones often aren't."""
    context = ssl.create_default_context(cadata=authorities)
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


def _connect(addresses: list[str], port: int) -> socket.socket:
    """To an address that has been checked, and not to the name, which could have another one by now."""
    problem: Optional[OSError] = None

    for address in addresses[:3]:
        try:
            return socket.create_connection((address, port), timeout=TIMEOUT)
        except OSError as e:
            problem = e

    raise problem or OSError("no address")


def _why(e: Exception) -> str:
    if isinstance(e, ssl.SSLCertVerificationError):
        return f"its certificate isn't accepted: {e.verify_message}"
    if isinstance(e, TimeoutError):
        return f"no answer within {TIMEOUT} seconds"
    if isinstance(e, ConnectionRefusedError):
        return "the connection was refused, so nothing listens on this port"

    return getattr(e, "strerror", None) or e.__class__.__name__


def _check_dns(service: Service) -> tuple[Check, list[str]]:
    addresses = _resolve(service.hostname, TINYPKI_SERVICES_PORT)

    if not addresses:
        return Check("DNS", Result.FAILED,
                     f"{service.hostname} has no address. Add it to DNS, with the address that services are published on. If only your "
                     "own DNS server knows it, TinyPKI's machine may not use that one."), []
    if any(map(is_own_address, addresses)):
        return Check("DNS", Result.UNKNOWN,
                     f"{service.hostname} leads to {', '.join(addresses)}, which only works on the machine itself."), []

    return Check("DNS", Result.OK, f"{service.hostname} leads to {', '.join(addresses)}. Is this where services are published?"), addresses


def _check_public(service: Service, addresses: list[str]) -> Check:
    name = "Public address"
    context = _tls_context()
    roots = os.path.join(TINYPKI_GATEWAY_DIR or "", "roots.pem")

    if TINYPKI_GATEWAY_DIR and os.path.exists(roots):
        # of hostnames that TinyPKI issues the certificates for
        context.load_verify_locations(cafile=roots)

    try:
        # The gateway only says no to the missing client certificate after this
        with _connect(addresses, TINYPKI_SERVICES_PORT) as sock, context.wrap_socket(sock, server_hostname=service.hostname):
            return Check(name, Result.OK, f"Port {TINYPKI_SERVICES_PORT} answers with a valid certificate for {service.hostname}.")
    except ssl.SSLError as e:
        return Check(name, Result.FAILED, f"Port {TINYPKI_SERVICES_PORT} answers, but {_why(e)}. Right after publishing a service, its "
                                          "certificate may take a minute.")
    except OSError as e:
        return Check(name, Result.UNKNOWN, f"Port {TINYPKI_SERVICES_PORT} can't be reached: {_why(e)}. Some networks don't let a machine "
                                           "connect to its own public address, so try it from elsewhere, too.")


def _upstream_socket(service: Service, scheme: str, host: str, port: int) -> socket.socket:
    addresses = _resolve(host, port)

    if not addresses:
        raise _Stopped(Result.UNKNOWN, f"{host} isn't known here. {ELSEWHERE}")
    if any(map(is_own_address, addresses)):
        raise _Stopped(Result.FAILED, f"{host} leads to {', '.join(addresses)}, which can't be the address of a service.")

    try:
        sock = _connect(addresses, port)
    except OSError as e:
        raise _Stopped(Result.FAILED, f"{host}, port {port}, can't be reached: {_why(e)}. {ELSEWHERE}")

    if scheme == "http":
        return sock

    try:
        # as Caddy does it: with upstream_ca, no other CA counts
        return _tls_context(service.upstream_ca or None).wrap_socket(sock, server_hostname=host)
    except (OSError, ValueError) as e:
        sock.close()
        raise _Stopped(Result.FAILED, f"{host}, port {port}, answers, but not with HTTPS that can be trusted: {_why(e)}.")


def _check_upstream(service: Service) -> Check:
    name, upstream = "Internal address", urlsplit(service.upstream)
    host, port = upstream.hostname or "", upstream.port or (443 if upstream.scheme == "https" else 80)

    try:
        with _upstream_socket(service, upstream.scheme, host, port) as sock:
            connection = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
            connection.sock = sock
            # the same Host as in service.caddy.j2
            connection.request("GET", "/", headers={"Host": service.upstream_host or service_address(service), "User-Agent": "TinyPKI"})
            status = connection.getresponse().status
    except _Stopped as e:
        return Check(name, e.result, e.message)
    except (OSError, http.client.HTTPException) as e:
        return Check(name, Result.FAILED, f"{host}, port {port}, accepts connections, but doesn't answer a request: {_why(e)}. "
                                          "Does it expect HTTPS instead of HTTP, or the other way round?")

    answer = f"The service answers with the status {status}"

    if status >= 500:
        return Check(name, Result.FAILED, f"{answer}, so it has a problem of its own.")
    if status in (400, 404, 421):
        return Check(name, Result.UNKNOWN, f"{answer}. It may not know the hostname: see \"Host header\" in the service's settings.")

    return Check(name, Result.OK, f"{answer}.")


def diagnose(service: Service) -> list[Check]:
    """Takes up to half a minute if nothing answers."""
    if not service.enabled:
        published = Check("Settings", Result.FAILED, "The service is turned off.")
    elif problem := problem_of(service):
        published = Check("Settings", Result.FAILED, problem)
    else:
        published = Check("Settings", Result.OK, "The reverse proxy has the service in its configuration.")

    dns, addresses = _check_dns(service)
    public = [_check_public(service, addresses)] if addresses and published.result is Result.OK else []
    return [published, dns, *public, _check_upstream(service)]
