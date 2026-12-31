"""
The part of the gateway's configuration that publishes services (see gateway.py for who can use them). The gateway is a Caddy
of its own, which nobody gets a word out of without a certificate of the CA, whatever hostname they ask for. The portal and
the panel have other ones, whose configuration never changes.

TinyPKI writes it to TINYPKI_GATEWAY_DIR, next to Step CA's certificates, and Caddy imports it and reloads it when it
changes (see compose.yml). What it does for each service is in service.caddy.j2. Everything that comes from an administrator
is validated so strictly that it can't be anything but a value in this file, and checked again when it's written. Every
request first goes to gateway-dmz; if that doesn't answer, nobody gets through.

The certificates for the services' hostnames are from the public CA that Caddy is configured with, or there is a wildcard one
for all of them. Without a public CA, TinyPKI issues them itself (server_cert.py).
"""
import asyncio
import base64
import hashlib
import ipaddress
import os
import re
from pathlib import Path
from typing import Annotated, Optional
from urllib.parse import urlsplit

import structlog
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from pydantic import AfterValidator, StringConstraints
from sqlmodel import Session, select

from .exc import NoDefaultProvisioner
from .features import DISABLED, Feature
from .gateway import service_address
from .server_cert import ensure_server_cert, is_issued_here
from ..config import LOG_NAME, SERVICES_HSTS, STEPCA_URL, TINYPKI_ADMIN_URL, TINYPKI_GATEWAY_DIR, TINYPKI_PUBLIC_URL, \
    WILDCARD_DOMAIN
from ..dbmodels.tinypki import Service
from ..dependencies import engine

logger = structlog.stdlib.get_logger(LOG_NAME)

FILE_NAME = "gateway.caddy"
CHECK_SECONDS = 3600
RETRY_SECONDS = 30
# the wildcard certificate and its key, in the reverse proxy's container (see compose.yml); TinyPKI can't read them
WILDCARD_FILE = "/run/tinypki/wildcard/server.pem"

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(\.{_LABEL})+")
# names of containers may have underscores
_UPSTREAM_HOST = re.compile(r"[a-z0-9]([a-z0-9_.-]{0,251}[a-z0-9])?")
# services of the bundle itself. The reverse proxy is trusted by some of them
_OWN_HOSTS = {"webapp", "frontend", "ca", "db", "caddy-admin", "caddy-portal", "caddy-http", "sni-router", "wildcard", "portal-dmz",
              "gateway-dmz", "gateway", "secrets", "bootstrap"}

# What services get of the headers that a client sends. None of them says who the user is or where a request came from, which only
# the reverse proxy may say; a service can have more of them (extra_headers)
CLIENT_HEADERS = (
    # what browsers and other programs send to any website
    "Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language", "Access-Control-Request-Headers", "Access-Control-Request-Method",
    "Authorization", "Cache-Control", "Content-Digest", "Content-Disposition", "Content-Encoding", "Content-Language", "Content-Md5",
    "Content-Range", "Content-Type", "Cookie", "Date", "Dnt", "If-Match", "If-Modified-Since", "If-None-Match", "If-Range",
    "If-Unmodified-Since", "Last-Event-Id", "Origin", "Pragma", "Prefer", "Priority", "Range", "Referer", "Save-Data", "Sec-Ch-Ua",
    "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User", "Sec-Gpc",
    "Sec-Purpose", "Upgrade-Insecure-Requests", "User-Agent",
    # WebSocket. The first two only have the value for it, see service.caddy.j2
    "Connection", "Upgrade", "Sec-Websocket-Extensions", "Sec-Websocket-Key", "Sec-Websocket-Protocol", "Sec-Websocket-Version",
    # what many applications have in common: against requests from other websites, tokens for programs, htmx and Turbo, Git
    "X-Requested-With", "X-Csrf-Token", "X-Csrftoken", "X-Xsrf-Token", "X-Api-Key", "X-Auth-Token", "Idempotency-Key",
    "Hx-Boosted", "Hx-Current-Url", "Hx-History-Restore-Request", "Hx-Prompt", "Hx-Request", "Hx-Target", "Hx-Trigger",
    "Hx-Trigger-Name", "Turbo-Frame", "Git-Protocol",
)
_HEADER = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?")
# What only the reverse proxy tells a service, and what belongs to the connection with the client
_NOT_FROM_CLIENTS = re.compile(
    r"(http-|x-)?remote(-.*)?|x-tinypki(-.*)?|(x-)?forwarded(-.*)?|x-real-ip|via|host|proxy(-.*)?|content-length|transfer-encoding|te|"
    r"trailer|keep-alive|expect", re.IGNORECASE)


# --- validation ---

def _own_hostnames() -> set[str]:
    return {(urlsplit(url or "").hostname or "").lower() for url in (TINYPKI_PUBLIC_URL, TINYPKI_ADMIN_URL)}


def _fits_wildcard(hostname: str) -> bool:
    """A wildcard is for one label: *.example.com is for a.example.com, but not for a.b.example.com or example.com."""
    return not WILDCARD_DOMAIN or is_issued_here(hostname) or hostname.partition(".")[2] == WILDCARD_DOMAIN.lower()


def _hostname(value: str) -> str:
    value = value.lower().removesuffix(".")

    if len(value) > 253 or not _HOSTNAME.fullmatch(value) or value.rpartition(".")[2].isdigit():
        raise ValueError("expected a complete hostname, e.g. grafana.example.com")
    if value in _own_hostnames():
        raise ValueError("this is TinyPKI's own hostname")
    if not _fits_wildcard(value):
        raise ValueError(f"the wildcard certificate is only for names directly under {WILDCARD_DOMAIN}")

    return value


def _check_host(host: str) -> None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _UPSTREAM_HOST.fullmatch(host) or ".." in host:
            raise ValueError(f"\"{host}\" isn't a hostname or an IP address")
        # other ways to write IPv4 addresses, e.g. 127.1
        if re.fullmatch(r"(0x[0-9a-f]*|\d+)", host.rpartition(".")[2]):
            raise ValueError(f"\"{host}\" isn't a complete IP address")
        if host == "localhost" or host.endswith(".localhost"):
            raise ValueError("localhost is the reverse proxy's own container; use the host's address or the container's name")
    else:
        address = getattr(address, "ipv4_mapped", None) or address

        if address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast:
            raise ValueError(f"{host} can't be the address of a service")

    if host in _OWN_HOSTS | _own_hostnames() or host == (urlsplit(STEPCA_URL).hostname or "").lower():
        raise ValueError(f"\"{host}\" is a part of TinyPKI, which must not be published")


def _check_address(upstream: str) -> None:
    """
    What Caddy refuses, together with the configuration of all other services. It takes the port for a mistake in the scheme;
    urlsplit() refuses an IPv4 address in brackets.
    """
    address = urlsplit(upstream)

    if (address.scheme, address.port) in (("http", 443), ("https", 80)):
        raise ValueError("port 443 is for https:// and port 80 for http://")


def _upstream(value: str) -> str:
    match = re.fullmatch(r"(https?)://(\[[0-9a-f:.]+]|[^/:\[\]]+)(:(\d{1,5}))?/?", value.lower())

    if not match:
        raise ValueError("expected http:// or https://, a host and optionally a port, without a path")

    scheme, host, _, port = match.groups()
    _check_host(host.strip("[]"))

    if port and not 0 < int(port) < 65536:
        raise ValueError("incorrect port")

    upstream = f"{scheme}://{host}" + (f":{int(port)}" if port else "")
    _check_address(upstream)
    return upstream


def _host_header(value: str) -> str:
    host, _, port = value.lower().partition(":")

    if not _UPSTREAM_HOST.fullmatch(host) or not re.fullmatch(r"[0-9]{0,5}", port):
        raise ValueError("expected a hostname, optionally with a port")

    return host + (f":{port}" if port else "")


def _header_name(value: str) -> str:
    if not _HEADER.fullmatch(value):
        raise ValueError("expected the complete name of a header: letters, digits and \"-\"")
    if _NOT_FROM_CLIENTS.fullmatch(value):
        raise ValueError(f"only the reverse proxy may tell a service what is in {value}")

    # HTTP doesn't tell upper and lower case apart. This is how Go, and so Caddy, writes them
    return "-".join(part.capitalize() for part in value.split("-"))


def _certificates(value: str) -> str:
    try:
        certificates = x509.load_pem_x509_certificates(value.encode("ascii"))
    except ValueError:
        raise ValueError("expected certificates in the PEM format")

    return "".join(c.public_bytes(Encoding.PEM).decode("ascii") for c in certificates)


_STRIP = StringConstraints(strip_whitespace=True, min_length=1)
ServiceHostname = Annotated[str, _STRIP, AfterValidator(_hostname)]
Upstream = Annotated[str, _STRIP, AfterValidator(_upstream)]
HostHeader = Annotated[str, _STRIP, AfterValidator(_host_header)]
HeaderName = Annotated[str, _STRIP, AfterValidator(_header_name)]
Certificates = Annotated[str, _STRIP, AfterValidator(_certificates)]


# --- Caddy's configuration ---

def certificate_file(hostname: str) -> str:
    return f"service-{hashlib.sha256(hostname.encode('ascii')).hexdigest()[:16]}.pem"


def _value(value: object) -> str:
    """
    Everything that service.caddy.j2 inserts goes through here. Caddy splits its configuration at any whitespace of Unicode, and
    quotes, braces, "#", "\\", "@", "," and "<" can mean something else than themselves, so none of them may be in a value,
    wherever it comes from. Nothing is escaped: there is no way that works in every place.
    """
    if not isinstance(value, str):
        # says which one it is if the template has a value that nobody gave it
        raise TypeError(f"expected text, got {value!s} ({type(value).__name__})")
    if not re.fullmatch(r"[A-Za-z0-9._:/\[\]+=-]+", value):
        raise ValueError(f"{value!r} can't be written to the reverse proxy's configuration")

    return value


_TEMPLATE = Environment(
    loader=FileSystemLoader(Path(__file__).parent), undefined=StrictUndefined, finalize=_value,
    trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True,
).get_template("service.caddy.j2")


def _certificate_path(hostname: str, directory: str) -> Optional[str]:
    """Of the certificate with its key, in one file. None: Caddy gets one from the public CA."""
    if is_issued_here(hostname):
        return os.path.join(directory, certificate_file(hostname))

    return WILDCARD_FILE if WILDCARD_DOMAIN else None


def _base64_der(pem: str) -> list[str]:
    return [base64.b64encode(c.public_bytes(Encoding.DER)).decode("ascii")
            for c in x509.load_pem_x509_certificates(pem.encode("ascii"))]


def render_service(service: Service, directory: str) -> str:
    # again, for services from before this was checked
    _check_address(service.upstream)

    return _TEMPLATE.render(
        hostname=service.hostname,
        address=service_address(service),
        # each only once, or Caddy refuses the configuration
        headers=list(dict.fromkeys((*CLIENT_HEADERS, *map(_header_name, service.extra_headers)))),
        certificate=_certificate_path(service.hostname, directory),
        hsts=SERVICES_HSTS,
        foreign_requests=service.foreign_requests,
        upstream=service.upstream,
        upstream_host=service.upstream_host,
        upstream_ca=_base64_der(service.upstream_ca) if service.upstream_ca and service.upstream.startswith("https://") else [],
    )


def _write(directory: str, content: str) -> bool:
    path = os.path.join(directory, FILE_NAME)

    try:
        with open(path) as f:
            if f.read() == content:
                return False
    except FileNotFoundError:
        pass

    tmp = os.path.join(directory, f".{FILE_NAME}.tmp")

    with open(tmp, "w") as f:
        f.write(content)

    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True


def _enabled_services() -> list[Service]:
    if Feature.GATEWAY in DISABLED:
        return []

    with Session(engine) as session:
        return list(session.exec(select(Service).where(Service.enabled).order_by(Service.hostname)).all())


def issued_hostnames() -> list[str]:
    """Hostnames of services for which TinyPKI issues the certificates."""
    return [s.hostname for s in _enabled_services() if is_issued_here(s.hostname)] if TINYPKI_GATEWAY_DIR else []


_lock = asyncio.Lock()
# hostname -> why it isn't published
problems: dict[str, str] = {}


class _NotPublished(Exception):
    """Why a service is left out, for administrators."""


async def _prepare(service: Service, directory: str) -> str:
    """The service's part of the configuration, after issuing the certificate it needs."""
    if not _fits_wildcard(service.hostname):
        raise _NotPublished(f"The wildcard certificate is only for names directly under {WILDCARD_DOMAIN}.")

    try:
        rendered = render_service(service, directory)
    except Exception as e:  # a service mustn't stop the others from being published
        raise _NotPublished(f"The reverse proxy can't use these settings: {e}") from e

    try:
        if is_issued_here(service.hostname):
            await ensure_server_cert(directory, service.hostname, certificate_file(service.hostname))
    except NoDefaultProvisioner as e:
        raise _NotPublished("TinyPKI has no provisioner to issue the certificate for this hostname with.") from e
    except Exception as e:  # as above
        raise _NotPublished(f"Unable to issue the certificate for this hostname: {e}") from e

    return rendered


async def publish_services() -> None:
    """Write the configuration, after issuing the certificates it needs. Services without one are left out."""

    if not TINYPKI_GATEWAY_DIR:
        return

    async with _lock:
        services = await asyncio.to_thread(_enabled_services)
        found, published = {}, []

        for service in services:
            try:
                published.append(await _prepare(service, TINYPKI_GATEWAY_DIR))
            except _NotPublished as e:
                found[service.hostname] = reason = str(e)

                # it's retried all the time
                if problems.get(service.hostname) != reason:
                    logger.warning("Unable to publish a service, retrying", service=service.name, reason=reason,
                                   error=repr(e.__cause__) if e.__cause__ else None)

        problems.clear()
        problems.update(found)

        if await asyncio.to_thread(_write, TINYPKI_GATEWAY_DIR, "\n".join(published)):
            logger.info("Wrote the reverse proxy's configuration of services", services=len(published))

        needed = {certificate_file(s.hostname) for s in services}

        for name in os.listdir(TINYPKI_GATEWAY_DIR):
            if re.fullmatch(r"service-[0-9a-f]{16}\.pem", name) and name not in needed:
                os.remove(os.path.join(TINYPKI_GATEWAY_DIR, name))


async def keep_services_published() -> None:
    """Renews certificates before they expire, and retries what failed."""
    while True:
        try:
            await publish_services()
            failed = bool(problems)
        except Exception as e:
            logger.exception("Unable to write the reverse proxy's configuration of services", exc_info=e)
            failed = True

        await asyncio.sleep(RETRY_SECONDS if failed else CHECK_SECONDS)


def problem_of(service: Service) -> Optional[str]:
    if Feature.GATEWAY in DISABLED or not service.enabled:
        return None

    if not TINYPKI_GATEWAY_DIR:
        return "TINYPKI_GATEWAY_DIR isn't set: only the bundled reverse proxy can publish services."

    return problems.get(service.hostname)


def unpublished() -> tuple[int, list[str]]:
    """How many services are enabled, and names of those missing from the written configuration; also in another process."""
    services = _enabled_services()

    try:
        with open(os.path.join(TINYPKI_GATEWAY_DIR or "", FILE_NAME)) as f:
            lines = set(f.read().splitlines())
    except FileNotFoundError:
        lines = set()

    return len(services), [s.name for s in services if f"{s.hostname} {{" not in lines]
