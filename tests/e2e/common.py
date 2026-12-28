"""
What the scenarios have in common: addresses, helpers, and how a scenario runs.
"""
import json
import os
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

HOST = "tinypki.localhost"  # the default hostnames
ADMIN_HOST = HOST  # by default. "access" has another one for the panel
HTTPS_PORT = 19443
ADMIN_PORT = 19449
HTTP_PORT = 19080
STEPCA_PORT = 19000
SERVICES_PORT = 19452

BUNDLE_PROJECT = "tinypki-e2e"
ATTACH_PROJECT = "tinypki-e2e-attach"
ATTACH_HOST = "pki.e2e.test"
ATTACH_HTTPS_PORT = 19445
ATTACH_ADMIN_PORT = 19450  # the panel at the same hostname
ATTACH_HTTP_PORT = 19082
ATTACH_SERVICES_PORT = 19453
ATTACH_NETWORK = "tinypki-e2e-ext"
EXT_DB = "tinypki-e2e-ext-db"
EXT_CA = "tinypki-e2e-ext-ca"
ACCESS_PROJECT = "tinypki-e2e-access"
ACCESS_HOST = "access.e2e.test"
ACCESS_ADMIN_HOST = "panel.e2e.test"
ACCESS_STEPCA_HOST = "ca.e2e.test"
ACCESS_STEPCA_PORT = 19001
ACCESS_HTTPS_PORT = 19447
ACCESS_ADMIN_PORT = 19451
ACCESS_HTTP_PORT = 19084
ACCESS_SERVICES_PORT = 19454
WILDCARD_PROJECT = "tinypki-e2e-wildcard"
WILDCARD_DOMAIN = "wild.test"
WILDCARD_HOST, WILDCARD_SERVICE_HOST = f"pki.{WILDCARD_DOMAIN}", f"app.{WILDCARD_DOMAIN}"
WILDCARD_HTTPS_PORT = 19455
WILDCARD_ADMIN_PORT = 19456
WILDCARD_HTTP_PORT = 19086
WILDCARD_SERVICES_PORT = 19457
ROTATION_PROJECT = "tinypki-e2e-rotation"
ROTATION_HTTPS_PORT = 19458
ROTATION_ADMIN_PORT = 19459
ROTATION_HTTP_PORT = 19087
ROTATION_SERVICES_PORT = 19460
ACME_CLIENT = "tinypki-e2e-acme-client"
ACME_CLIENT_HOST = "server.e2e.test"
ACME_CLIENT_PORT = 19448
MOCK = "tinypki-e2e-mock"
MOCK_HOST = "mock.e2e.test"
MOCK_PORT = 19446
ECHO = "tinypki-e2e-echo"
# of the images; the compose files have the same default
VERSION = os.environ.get("TINYPKI_VERSION", "5")

# files with a client certificate and with its key
Certificate = tuple[str, str]


def pinned_image(name: str, file: str) -> str:
    """The same image, with its digest, that is used in this file of the repository."""
    return re.search(rf"({name}:\S+@sha256:\w+)", open(os.path.join(ROOT, file)).read()).group(1)


POSTGRES_IMAGE, CADDY_IMAGE = pinned_image("postgres", "compose.yml"), pinned_image("caddy", "caddy/Dockerfile")
# services behind Caddy: with a certificate from the "public" CA, and with ones that TinyPKI issues
SERVICE_HOST = "grafana.e2e.test"
SERVICE_TLS_HOST = "wiki.access.localhost"
ATTACH_SERVICE_HOST = "service.e2e.test"

# resolve the test hostnames to localhost without touching /etc/hosts
TEST_HOSTS = (HOST, ADMIN_HOST, ATTACH_HOST, ACCESS_HOST, ACCESS_ADMIN_HOST, ACCESS_STEPCA_HOST, ACME_CLIENT_HOST, MOCK_HOST,
              SERVICE_HOST, SERVICE_TLS_HOST, ATTACH_SERVICE_HOST, WILDCARD_HOST, WILDCARD_SERVICE_HOST)
_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _getaddrinfo("127.0.0.1" if host in TEST_HOSTS else host, *a, **k)


class TestFailure(AssertionError):
    pass


# --- helpers ---

def log(msg: str) -> None:
    print(msg, flush=True)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise TestFailure(message)


def run(cmd: list[str], *, env: dict | None = None, check_rc: bool = True, input: str | None = None,
        timeout: float = 900) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=ROOT, env={**os.environ, **(env or {})}, input=input, text=True,
                         capture_output=True, timeout=timeout)
    if check_rc and res.returncode != 0:
        raise TestFailure(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res


class Compose:
    def __init__(self, project: str, files: list[str], env: dict):
        self.project, self.files, self.env = project, files, env

    def __call__(self, *args: str, **kw) -> subprocess.CompletedProcess:
        cmd = ["docker", "compose", "-p", self.project]
        for f in self.files:
            cmd += ["-f", f]
        return run(cmd + list(args), env=self.env, **kw)

    def logs(self, service: str) -> str:
        return self("logs", "--no-log-prefix", service, check_rc=False).stdout


def wait_until(fn, what: str, timeout: float = 180, interval: float = 2):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except Exception as e:
            last = e
        time.sleep(interval)
    raise TestFailure(f"Timed out waiting for {what}" + (f": {last}" if last else ""))


class Http:
    def __init__(self, base: str, cafile: str | None):
        self.base, self.cafile = base, cafile

    def request(self, method: str, path: str, *, cert: Certificate | None = None, body: dict | None = None,
                headers: dict | None = None):
        if self.base.startswith("https"):
            ctx = ssl.create_default_context(cafile=self.cafile) if self.cafile else ssl._create_unverified_context()
            if cert:
                ctx.load_cert_chain(*cert)
        else:
            ctx = None

        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={**({"Content-Type": "application/json"} if data else {}),
                                              **(headers or {})})
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                             _NoRedirect()) if ctx else urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=30) as res:
                return res.status, res.read(), dict(res.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def json(self, method: str, path: str, *, expect: int = 200, **kw):
        status, content, _ = self.request(method, path, **kw)

        if status == 429 and expect != 429:
            # the tests redeem more codes per minute than one address may; which is tested on its own
            def retried() -> bool:
                nonlocal status, content
                status, content, _ = self.request(method, path, **kw)
                return status != 429

            wait_until(retried, "the rate limit to pass", timeout=90)

        check(status == expect, f"{method} {path}: expected HTTP {expect}, got {status}: {content[:300]!r}")
        return json.loads(content) if content else None


class TinyPKI(Http):
    """Sends requests for the API to the panel's address, and what users without a certificate use to the extranet."""

    def __init__(self, extranet: str, panel: str):
        self.panel = Http(panel, None)
        super().__init__(extranet, None)

    @property
    def cafile(self) -> str | None:
        return self.panel.cafile

    @cafile.setter
    def cafile(self, value: str | None) -> None:
        self.panel.cafile = self._cafile = value

    def site(self, path: str) -> Http:
        """The extranet as an object of its own: this one would send the request on to the panel again."""
        for_panel = path.startswith(("/api/", "/public/docs", "/openapi.json"))
        return self.panel if for_panel else Http(self.base, self.cafile)

    def request(self, method: str, path: str, **kw):
        return self.site(path).request(method, path, **kw)

    def wait_ready(self, what: str) -> None:
        """Both addresses: each has a reverse proxy of its own, which starts once it has a certificate."""
        wait_until(lambda: self.request("GET", "/public/healthz")[0] == 200, f"{what} (the portal)")
        # it says nothing without a certificate, but shows its own
        wait_until(lambda: shows_certificate(self.panel), f"{what} (the panel)")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def shows_certificate(http: Http) -> bool:
    """Whether a reverse proxy is there, and has a certificate for its hostname: of the right CA, once that is known."""
    host, port = http.base.removeprefix("https://").split(":")
    ctx = ssl.create_default_context(cafile=http.cafile) if http.cafile else ssl._create_unverified_context()

    with (socket.create_connection(("127.0.0.1", int(port)), timeout=10) as sock,
          ctx.wrap_socket(sock, server_hostname=host) as tls):
        return bool(tls.getpeercert(binary_form=True))


def no_answer(http: Http, path: str = "/", hostname: str | None = None) -> bool:
    """Whether the server closes the connection of somebody without a certificate, and sends nothing over HTTP."""
    host, port = http.base.removeprefix("https://").split(":")
    ctx = ssl._create_unverified_context()

    with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as sock:
        try:
            # with TLS 1.3, the client only learns it when it reads
            with ctx.wrap_socket(sock, server_hostname=hostname or host) as tls:
                tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/html\r\n\r\n".encode())
                return tls.recv(1) == b""
        except (ConnectionResetError, ssl.SSLError) as e:
            return isinstance(e, ConnectionResetError) or "alert" in str(e).lower() or isinstance(e, ssl.SSLEOFError)


def redirected(http: Http, path: str, port: int, host: str) -> bool:
    """Whether plain HTTP says nothing but that the same address is at the services' port."""
    status, content, headers = http.request("GET", path, headers={"Host": host})
    return (status, content, headers.get("Location")) == (302, b"", f"https://{host}:{port}{path}")


def check_gateway(dc: Compose) -> None:
    """Every TLS connection to the services' reverse proxy needs a certificate, in the configuration that is really in use."""
    config = json.loads(dc("exec", "-T", "gateway", "cat", "/config/caddy/autosave.json").stdout)
    servers = config["apps"]["http"]["servers"].values()
    check([s["listen"] for s in servers] == [[":443"]], f"the gateway listens at: {servers}")
    policies = [p for s in servers for p in s["tls_connection_policies"]]
    check(policies and all(p["client_authentication"]["mode"] == "require_and_verify" for p in policies)
          and "match" not in policies[-1], f"the gateway's TLS: {policies}")


def openssl(*args: str, input: str | None = None) -> str:
    return run(["openssl", *args], input=input).stdout


def new_csr(workdir: str, name: str, subject: str, san: str) -> tuple[str, str]:
    """For the default key algorithm of blueprints, ECDSA/P-384/SHA-384."""
    key = os.path.join(workdir, f"{name}.key")
    csr = os.path.join(workdir, f"{name}.csr")
    openssl("ecparam", "-genkey", "-name", "secp384r1", "-noout", "-out", key)
    openssl("req", "-new", "-utf8", "-sha384", "-key", key, "-subj", subject, "-addext", f"subjectAltName={san}", "-out", csr)
    return key, csr


def redeem_client_side(http: Http, workdir: str, code: str, name: str, subject: str, san: str) -> Certificate:
    key, csr = new_csr(workdir, name, subject, san)
    init = http.json("POST", "/public/api/redeem/init", body={"redeem_code": code})
    check(init["requirements"]["keygen_flow"] == "CLIENT_SIDE", f"unexpected flow: {init['requirements']}")
    res = http.json("POST", "/public/api/redeem/client-side",
                    body={"token": init["token"], "csr": open(csr).read()})
    cert = os.path.join(workdir, f"{name}.pem")
    open(cert, "w").write(res["certChain"])
    return cert, key


def crl_path(cert: str) -> str:
    """Where a certificate says that the CRL is, without the host. The name of the file is the issuer's key identifier."""
    issuer = openssl("x509", "-in", cert, "-noout", "-ext", "authorityKeyIdentifier").splitlines()[1].strip().removeprefix("keyid:")
    path = f"/public/api/crl/{issuer.replace(':', '').lower()}.crl"
    where = openssl("x509", "-in", cert, "-noout", "-ext", "crlDistributionPoints")
    check(re.search(r"URI:http://[^/\s]+(\S+)", where).group(1) == path, f"the CRL's address: {where}")
    return path


def serial_of(cert: str) -> str:
    out = openssl("x509", "-in", cert, "-noout", "-serial")
    return str(int(out.strip().split("=")[1], 16))


def invitation_code(output: str) -> str:
    m = re.findall(r"Enter the code: ([A-Z0-9-]+)", output)
    check(bool(m), f"no invitation code in the bootstrap output:\n{output[-2000:]}")
    return m[-1]


def server_cert(port: int, host: str) -> str:
    ctx = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True))


def server_serial(port: int, host: str) -> int:
    return int(openssl("x509", "-noout", "-serial", input=server_cert(port, host)).strip().split("=")[1], 16)


def check_server_key(port: int, host: str) -> None:
    text = openssl("x509", "-noout", "-text", input=server_cert(port, host))
    check("P-384" in text, f"key of Caddy's certificate: {text}")


# As many requests at once as portal-dmz sends, from many addresses or from the given one: 18 look for a session that doesn't exist, 4 try
# codes, and 10 send tokens that aren't any. Runs in the webapp's container; prints how many got which status.
FLOOD = """
import collections, http.client, json, multiprocessing, random, sys, time
from app.config import PORTAL_DMZ_AUTH_TOKEN

POSTS = {"init": {"redeem_code": "AAAA-AAAA-AAAA-AAAA-AAAA"}, "server-side": {"token": "aaaa.bbbb.cccc.dddd.eeee"}}

def flood(path, until, results):
    counts = collections.Counter()
    while time.time() < until:
        connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=40)
        headers = {"X-TinyPKI-Proxy": PORTAL_DMZ_AUTH_TOKEN, "X-Forwarded-For": sys.argv[2] if len(sys.argv) > 2 else "10." + ".".join(str(random.randrange(256)) for _ in range(3)),
                   "Cookie": "__Host-tinypki-enrollment=" + "x" * 43, "Content-Type": "application/json"}
        try:
            if path in POSTS:
                connection.request("POST", f"/public/api/redeem/{path}", json.dumps(POSTS[path]), headers)
            else:
                connection.request("GET", "/public/api/redeem/session", headers=headers)
            counts[str(connection.getresponse().status)] += 1
        except OSError as e:
            counts[type(e).__name__] += 1
        connection.close()
    results.put(counts)

processes = multiprocessing.get_context("fork")
results, until = processes.Queue(), time.time() + float(sys.argv[1])
senders = [processes.Process(target=flood, args=(path, until, results)) for path in ["session"] * 18 + ["init"] * 4 + ["server-side"] * 10]
for sender in senders: sender.start()
print(json.dumps(sum((results.get() for _ in senders), collections.Counter())))
"""


# --- scenarios ---

def step(title: str):
    """Marks a method of a Scenario as one of its steps."""
    def mark(method):
        method.step_title = title
        return method

    return mark


class Scenario:
    """
    One installation of TinyPKI and what is tested on it. The methods marked with @step run one after another, in the order in which
    they are written: each finds TinyPKI as the ones before left it. What they leave for later ones besides that (certificates, for
    example) are attributes, which are listed at the top of the class.
    """
    https: TinyPKI

    def __init__(self, args, workdir: str, project: str, env: dict, *, override: str | None = None, attach: bool = False):
        self.workdir, self.keep = workdir, args.keep
        name = "compose.attach" if attach else "compose"
        files = [f"{name}.yml"]

        if override:
            files.append(os.path.join(workdir, f"{project}.override.yml"))
            open(files[-1], "w").write(override)

        self.dc = Compose(project, files, env)

    def run(self) -> None:
        name = type(self).__name__.lower()

        try:
            for method in vars(type(self)).values():
                if title := getattr(method, "step_title", None):
                    log(f"--- {name}: {title}")
                    started = time.monotonic()
                    method(self)
                    log(f"    ok ({time.monotonic() - started:.1f}s)")
        except Exception:
            if not self.keep:
                self.show_logs()
            raise
        finally:
            if not self.keep:
                self.clean_up()

    def show_logs(self) -> None:
        """What may explain a failure, before the containers are removed."""
        raise NotImplementedError

    def clean_up(self) -> None:
        self.dc("--profile", "tools", "down", "-v", check_rc=False)
