"""
Fresh install with automatic bootstrap; first administrator onboarded through the printed invitation; renewal of Caddy's
certificate; sign-in through Caddy with and without a certificate; the panel apart from the extranet, whose reverse proxies
reach nothing but portal-dmz and gateway-dmz, which can't use the API even with an administrator's certificate; frontend and API routing; API used
by the frontend; cross-site requests refused; Step CA's configuration (provisioners, webhooks, name policy, administrators),
also after a restart of Step CA; regular user denied; immediate revocation of an administrator certificate; CRL verified with
openssl; reserved names refused; provisioners with RSA, P-521 and Ed25519 keys; examples in the API's documentation; doctor;
backup, `down -v`, restore, and the same administrator certificate working again.
"""
import base64
import json
import os
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from common import (ADMIN_HOST, ADMIN_PORT, BUNDLE_PROJECT, Certificate, FLOOD, HOST, HTTP_PORT, Http, ROOT,
                    SERVICES_PORT, STEPCA_PORT, Scenario, TinyPKI, check, check_gateway, check_server_key, crl_path,
                    invitation_code, log, new_csr, no_answer, openssl, redeem_client_side, redirected, run, serial_of, server_serial,
                    shows_certificate, step, wait_until)

ISSUE_WITH_DEVICES = ("umask 077; printf %s \"$1\" > /tmp/e2e-pw; step ca certificate x.lan /tmp/x.crt /tmp/x.key --force "
                      "--provisioner devices --provisioner-password-file /tmp/e2e-pw --not-after 1h "
                      "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt")
ISSUE_WITH_ADMIN = ("step ca certificate \"$1\" /tmp/x.crt /tmp/x.key --force --provisioner admin "
                    "--provisioner-password-file /run/secrets/ca/password --not-after 1h "
                    "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt")
PROVISIONER_PASSWORD = "e2e-password"
# user and group
PROXY_USERS = {"caddy-admin": "10003:10001", "caddy-portal": "10004:10001", "gateway": "10005:10001", "caddy-http": "10006:10006",
               "sni-router": "10008:10008"}


class Bundle(Scenario):
    # what steps leave for later ones
    root: str  # the file with Step CA's root certificate
    crl_path: str  # where certificates say that the CRL is
    admin_code: str  # of the invitation that bootstrap prints
    adm: Certificate  # tinyadmin, the first administrator
    adm2: Certificate  # another certificate of tinyadmin, revoked
    alice: Certificate  # not an administrator
    bob: Certificate  # was an administrator
    fixed: Certificate  # of a provisioner that sets the organization itself
    ca_password: str  # of Step CA's provisioner "admin"
    admin_jwk: dict  # that provisioner, for registering it in TinyPKI
    step_ca_login: dict  # as Step CA's first administrator
    scripts: dict  # the files of the panel's and the portal's pages
    flood_answers: dict  # how many requests got which status

    def __init__(self, args, workdir: str):
        self.backups = os.path.join(workdir, "backups")
        os.makedirs(self.backups)
        super().__init__(args, workdir, BUNDLE_PROJECT, {
            "TINYPKI_HOSTNAME": "", "TINYPKI_HTTP_PORT": str(HTTP_PORT),
            "TINYPKI_ADMIN_PORT": str(ADMIN_PORT), "TINYPKI_SERVICES_PORT": str(SERVICES_PORT), "STEPCA_PORT": str(STEPCA_PORT),
            "TINYPKI_BACKUP_DIR": self.backups})
        self.https = TinyPKI(f"https://{HOST}:{SERVICES_PORT}", f"https://{ADMIN_HOST}:{ADMIN_PORT}")
        self.http = Http(f"http://{HOST}:{HTTP_PORT}", None)
        self.panel, self.portal = self.https.panel, Http(self.https.base, None)

    def show_logs(self) -> None:
        log(self.dc.logs("bootstrap")[-3000:])
        log(self.dc.logs("webapp")[-3000:])

    @step("start from scratch")
    def start(self) -> None:
        self.dc("up", "-d", "--wait", timeout=1800)
        ps = self.dc("ps", "-a", "--format", "json").stdout
        states = {json.loads(line)["Service"]: json.loads(line)["State"] for line in ps.splitlines() if line}
        check(states.get("bootstrap") == "exited" and
              {states.get(s) for s in ("caddy-admin", "sni-router", "caddy-portal", "caddy-http", "gateway", "portal-dmz", "gateway-dmz")} == {"running"} and "wildcard" not in states,
              f"services: {states}")

    @step("bootstrap output, Caddy certificate")
    def bootstrap_output(self) -> None:
        boot = self.dc.logs("bootstrap")
        check("Created provisioner 'tinypki'" in boot and "WARNING" not in boot, boot[-2000:])
        check("Replaced the P-256 key of provisioner 'admin'" in boot, boot[-2000:])
        check("Created blueprint 'admin' for administrators" in boot, boot[-2000:])
        check("Created provisioner 'collaborators'" in boot and "Created blueprint 'collaborators'" in boot, boot[-2000:])
        self.admin_code = invitation_code(boot)
        fingerprint = re.search(r"root fingerprint \(SHA-256\): ([0-9a-f]{64})", boot).group(1)
        self.https.wait_ready("Caddy to serve TinyPKI")

        status, roots, _ = self.https.request("GET", "/public/api/roots.pem")
        self.root = os.path.join(self.workdir, "root.pem")
        open(self.root, "wb").write(roots)
        got = openssl("x509", "-in", self.root, "-noout", "-fingerprint", "-sha256").split("=")[1].strip()
        check(got.replace(":", "").lower() == fingerprint, "served root doesn't match the bootstrap fingerprint")
        self.https.cafile = self.portal.cafile = self.root
        self.https.request("GET", "/public/healthz")  # Caddy's certificate now verified against the root
        check_server_key(SERVICES_PORT, HOST)
        check(shows_certificate(self.panel), "the panel's certificate")
        check_server_key(ADMIN_PORT, ADMIN_HOST)
        check(f"panel at {self.panel.base}" in boot, boot[-2000:])

    @step("Caddy reloads a renewed certificate")
    def renewed_certificate(self) -> None:
        sites = ((SERVICES_PORT, HOST), (ADMIN_PORT, ADMIN_HOST))
        old = [server_serial(*site) for site in sites]
        self.dc("exec", "-T", "webapp", "rm", "/run/tinypki/admin/server.pem", "/run/tinypki/portal/server.pem")
        self.dc("restart", "webapp")
        for site, serial in zip(sites, old):
            wait_until(lambda: server_serial(*site) != serial, f"the new certificate at {site}", timeout=120)
        self.https.wait_ready("TinyPKI after the restart")

    @step("first administrator signs in")
    def first_administrator(self) -> None:
        self.adm = redeem_client_side(self.https, self.workdir, self.admin_code, "adm", "/CN=tinyadmin", "DNS:tinyadmin")
        crl_dp = openssl("x509", "-in", self.adm[0], "-noout", "-ext", "crlDistributionPoints")
        self.crl_path = crl_path(self.adm[0])
        check(f"URI:http://{HOST}{self.crl_path}" in crl_dp, f"unexpected CRL DP: {crl_dp}")
        admins = self.https.json("GET", "/api/admins", cert=self.adm)["admins"]
        check([a["identity"] for a in admins] == ["tinyadmin"], f"admins: {admins}")
        check(no_answer(self.panel, "/api/admins"), "no certificate must be rejected")
        status, _, _ = self.https.request("POST", "/public/api/redeem/init", body={"redeem_code": self.admin_code})
        check(status == 403, f"reused invitation code must be rejected, got {status}")

    @step("frontend and API are separate")
    def frontend_and_api_are_separate(self) -> None:
        self.scripts = {}
        for site, paths, kw in ((self.portal, ("/", "/access", "/certificates/123"), {}),
                                (self.panel, ("/", "/certificates/123", "/ui/x509/certificates"), {"cert": self.adm})):
            for path in paths:
                status, content, headers = site.request("GET", path, **kw)
                check(status == 200 and b'<div id="root">' in content, f"{path}: {status} {content[:200]!r}")
                check("script-src 'self'" in headers.get("Content-Security-Policy", ""), f"{path}: no CSP")
            script = self.scripts[site] = re.search(r'src="(/assets/[^"]+[.]js)"', content.decode()).group(1)
            check(site.request("GET", script, **kw)[0] == 200, f"{script} must be served")
            check(site.request("GET", "/assets/missing.js", **kw)[0] == 404, "missing assets must not fall back to the page")
        # the API documentation comes with the image and loads nothing from other hosts
        status, content, headers = self.panel.request("GET", "/public/docs", cert=self.adm)
        check(status == 200 and not re.search(rb"(https?:)?//[a-z]", content), f"docs: {status} {content[:300]!r}")
        check("script-src 'self'" in headers.get("Content-Security-Policy", ""), "docs: no CSP")
        for asset in re.findall(r'(?:src|href)="(/public/docs/[^"]+)"', content.decode()):
            check(self.panel.request("GET", asset, cert=self.adm)[0] == 200, f"{asset} must be served")
        for site, path in ((self.portal, "/"), (self.portal, "/public/healthz"), (self.panel, "/"), (self.panel, "/public/docs")):
            # it would keep users from downloading the root, unless it's turned on
            check("Strict-Transport-Security" not in site.request("GET", path, cert=self.adm)[2], f"{path}: HSTS by default")

    @step("the portal's files are compressed when the image is built")
    def compressed_files(self) -> None:
        script = self.scripts[self.portal]
        original = self.portal.request("GET", script)[1]
        for accept, encoding in (("gzip, deflate, br, zstd", "br"), ("br", "br"), ("gzip, zstd", None), ("br;q=0", None)):
            status, content, headers = self.portal.request("GET", script, headers={"Accept-Encoding": accept})
            check((status, headers.get("Content-Encoding"), headers["Vary"]) == (200, encoding, "Accept-Encoding"), f"{accept}: {headers}")
            check(len(content) < len(original) / 2 if encoding else content == original, f"{accept}: {len(content)} of {len(original)}")

    @step("a flood from outside has limits")
    def flood_limits(self) -> None:
        for service, memory in {"sni-router": 512, "caddy-portal": 512, "gateway": 512, "caddy-http": 512, "caddy-admin": 512, "portal-dmz": 512, "gateway-dmz": 512, "webapp": 1024,
                                "db": 0}.items():
            host = json.loads(run(["docker", "inspect", self.dc("ps", "-q", service).stdout.strip()]).stdout)[0]["HostConfig"]
            check(host["Memory"] == memory << 20 and host["LogConfig"]["Config"].get("max-size") == ("100m" if service == "gateway" else "20m"),
                  f"{service}: {host}")

    def connect(self) -> ssl.SSLSocket:
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.settimeout(30)
        sock.connect(("127.0.0.1", SERVICES_PORT))
        return ssl.create_default_context(cafile=self.root).wrap_socket(sock, server_hostname=HOST)

    def ask(self, path: str, *headers: str) -> ssl.SSLSocket:
        conn = self.connect()
        conn.sendall("\r\n".join([f"GET {path} HTTP/1.1", f"Host: {HOST}:{SERVICES_PORT}", *headers, "", ""]).encode())
        return conn

    @step("unfinished requests don't hold the portal")
    def unfinished_requests(self) -> None:
        # more than portal-dmz has connections to the webapp; the announced content never comes
        held = [self.ask(path, "Content-Length: 10") for path in ("/public/api/roots.pem", "/public/api/intermediates.pem", self.crl_path) for _ in range(20)]
        time.sleep(1)
        for path in ("/public/api/redeem/providers", "/public/api/roots.pem", self.crl_path):
            started_at = time.monotonic()
            check(self.portal.request("GET", path)[0] == 200, path)
            check(time.monotonic() - started_at < 5, f"{path} took {time.monotonic() - started_at:.1f} s")
        for conn in held:
            conn.close()

    @step("the reverse proxies' tokens aren't in their logs")
    def no_tokens_in_logs(self) -> None:
        def interrupted() -> bool:
            conn = self.ask(self.scripts[self.portal])
            conn.recv(100)
            # RST instead of a regular end
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()
            return "aborting with incomplete response" in self.dc.logs("caddy-portal")

        wait_until(interrupted, "Caddy to log an interrupted request", timeout=30, interval=0.5)
        for service in ("caddy-portal", "caddy-admin", "gateway"):
            token = self.dc("exec", "-T", service, "cat", "/run/secrets/proxy/proxy_auth_token").stdout.strip()
            check(len(token) > 20 and token not in self.dc.logs(service), f"{service}: its token is in the log")

    @step("the panel is apart from the extranet")
    def panel_is_apart(self) -> None:
        # nothing of the panel's on the extranet, whoever asks
        for path in ("/api/admins", "/api/x509/certs", "/openapi.json", "/public/docs", "/public/docs/swagger-ui.css",
                     "/acme/acme/directory", "/internal/gateway/authorize?hostname=x", "/api/me", "/api/me/../admins", "/api/me/",
                     "/public/api/../../api/admins", "/public/api/%2e%2e/%2e%2e/api/admins", "//api/admins",
                     self.scripts[self.panel]):
            status, content, _ = self.portal.request("GET", path, cert=self.adm)
            check(status in (400, 403, 404) or b'<div id="root">' in content, f"extranet, {path}: {status} {content[:200]!r}")
        # and at the panel's address nothing for those without a certificate
        for path in ("/", "/api/me", "/api/admins", "/openapi.json", "/public/docs", "/public/healthz", "/public/api/roots.pem",
                     "/access", self.scripts[self.panel]):
            check(no_answer(self.panel, path), f"panel without a certificate, {path}")
        for name in (HOST, "anything.test"):
            check(no_answer(self.panel, hostname=name), f"{name} at the panel's port")

    @step("what the reverse proxies and the programs behind them can connect to")
    def who_reaches_what(self) -> None:
        def reaches(service: str, host: str, port: int) -> bool:
            return self.dc("exec", "-T", service, "nc", "-z", "-w", "3", host, str(port), check_rc=False).returncode == 0

        proxies = ("caddy-portal", "gateway", "caddy-http", "sni-router")
        networks = json.loads(run(["docker", "inspect", self.dc("ps", "-q", "webapp").stdout.strip()]).stdout)[0]["NetworkSettings"]["Networks"]
        # the webapp also by its addresses
        targets = [("portal-dmz", 8080), ("gateway-dmz", 8080), ("webapp", 8080), ("frontend", 8080), ("ca", 9000), ("db", 5432), ("caddy-admin", 443),
                   *((n["IPAddress"], 8080) for n in networks.values())]
        attempts = [(proxy, *target) for proxy in proxies for target in targets]
        # at the same time: each one that fails takes seconds
        with ThreadPoolExecutor(len(attempts)) as pool:
            reached = [a for a, ok in zip(attempts, pool.map(lambda a: reaches(*a), attempts)) if ok]
        check(reached == [("caddy-portal", "portal-dmz", 8080), ("gateway", "gateway-dmz", 8080), ("caddy-http", "portal-dmz", 8080)],
              f"connections from the extranet: {reached}")
        # these two have no program for trying it, so by who is in their networks
        members: dict[str, set[str]] = {}
        for container in json.loads(run(["docker", "inspect", *self.dc("ps", "-q").stdout.split()]).stdout):
            for network in container["NetworkSettings"]["Networks"]:
                members.setdefault(network.removeprefix(f"{BUNDLE_PROJECT}_"), set()).add(container["Config"]["Labels"]["com.docker.compose.service"])
        neighbours = {name: set().union(*(m for m in members.values() if name in m)) - {name} for name in ("portal-dmz", "gateway-dmz")}
        check(neighbours == {"portal-dmz": {"webapp", "caddy-portal", "caddy-http"}, "gateway-dmz": {"gateway", "db"}}, f"{neighbours}")

        # nor does the intranet's side reach more than it needs
        attempts = [(name, *target) for name in ("caddy-admin", "frontend")
                    for target in (("webapp", 8080), ("frontend", 8080), ("ca", 9000), ("db", 5432), ("portal-dmz", 8080), ("gateway-dmz", 8080))]
        with ThreadPoolExecutor(len(attempts)) as pool:
            reached = [a for a, ok in zip(attempts, pool.map(lambda a: reaches(*a), attempts)) if ok]
        check(reached == [("caddy-admin", "webapp", 8080), ("caddy-admin", "frontend", 8080),
                          ("frontend", "webapp", 8080), ("frontend", "frontend", 8080)], f"connections of the panel: {reached}")

    @step("port 443 is shared by hostname")
    def shared_port(self) -> None:
        def ask(sni: str, host: str) -> int:
            """The status for a hostname in HTTP, over a connection for a hostname in TLS."""
            with (socket.create_connection(("127.0.0.1", SERVICES_PORT), timeout=10) as sock,
                  ssl._create_unverified_context().wrap_socket(sock, server_hostname=sni) as tls):
                tls.sendall(f"GET /public/healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                return int(tls.makefile("rb").readline().split()[1])

        check([ask(name, HOST) for name in (HOST, HOST.upper())] == [200, 200], "the portal, however its name is written")
        # what makes a browser open another connection, if it used the portal's for a service
        check(ask(HOST, "anything.test") == 421, "another hostname over the portal's connection")
        # what isn't TLS gets no answer
        with socket.create_connection(("127.0.0.1", SERVICES_PORT), timeout=20) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            check(b"200" not in sock.recv(100), "plain HTTP at port 443")

        # only sni-router can say who the client is, and has to: without that, the reverse proxies don't answer
        for service in ("caddy-portal", "gateway"):
            out = self.dc("exec", "-T", "sni-router", "curl", "-sk", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}",
                          f"https://{service}/", check_rc=False)
            check(out.returncode != 0 and out.stdout == "000", f"{service} without sni-router: {out.stdout} {out.stderr}")

        # it finds a container that was created anew, and probably has another address
        self.dc("up", "-d", "--force-recreate", "--no-deps", "caddy-portal")
        wait_until(lambda: self.portal.request("GET", "/public/healthz")[0] == 200, "the portal's new container", timeout=60)

    @step("privileges of the containers")
    def privileges(self) -> None:
        for container in json.loads(run(["docker", "inspect", *self.dc("ps", "-a", "-q").stdout.split()]).stdout):
            name, host = container["Config"]["Labels"]["com.docker.compose.service"], container["HostConfig"]
            check(host["CapDrop"] == ["ALL"] and "no-new-privileges:true" in host["SecurityOpt"], f"privileges of {name}: {host}")
            # the reverse proxies have users of their own, and need no capabilities
            if name in PROXY_USERS:
                check(container["Config"]["User"] == PROXY_USERS[name] and not host["CapAdd"], f"user of {name}: {container['Config']['User']}")
                # the program that starts Caddy, and Caddy; nginx takes the place of the one that starts it
                for process in ("1",) if name == "sni-router" else ("1", "$(pidof caddy)"):
                    status = self.dc("exec", "-T", name, "sh", "-c", f"cat /proc/{process}/status").stdout
                    check(f"Uid:\t{PROXY_USERS[name].partition(':')[0]}\t" in status and "CapEff:\t0000000000000000" in status,
                          f"process {process} of {name}: {status}")
            check(host["ReadonlyRootfs"] == (name in ("secrets", "ca", "bootstrap", "webapp", "frontend", "portal-dmz", "gateway-dmz", *PROXY_USERS)), f"{name}: read-only")

        for proxy, other in (("caddy-portal", "gateway"), ("gateway", "portal")):
            files = self.dc("exec", "-T", proxy, "find", "/run/tinypki", "/run/secrets").stdout
            check("admin" not in files and f"tinypki/{other}" not in files and files.count("token") == 1, f"files of {proxy}: {files}")
            check(("server.pem" in files) == (proxy == "caddy-portal"), f"the portal's key: {files}")
        check("No such file" in self.dc("exec", "-T", "caddy-http", "ls", "/run/tinypki", "/run/secrets", check_rc=False).stderr, "no secrets")

    @step("what gateway-dmz can do in the database")
    def database_role_of_the_gateway(self) -> None:
        def query(sql: str, database: str = "tinypki") -> set[str]:
            return set(self.dc("exec", "-T", "db", "psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", database, "-c", sql).stdout.split())

        expected = set(self.dc("exec", "-T", "webapp", "python", "-c", """
from app.internal.gateway_role import ADDS, READS
for right, tables in (("SELECT", READS), ("INSERT", ADDS)):
    for table, columns in tables.items():
        for column in columns: print(f"{right}:{table}.{column}")
""").stdout.split())
        granted = query("""SELECT r || ':' || table_name || '.' || column_name FROM information_schema.columns,
            unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) r
            WHERE table_schema = 'public' AND has_column_privilege('tinypki_gateway', format('public.%I', table_name), column_name, r)""")
        check(granted == expected and len(expected) > 20, f"columns: {granted ^ expected}")
        check(query("""SELECT r || ':' || tablename FROM pg_tables, unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER']) r
            WHERE schemaname = 'public' AND has_table_privilege('tinypki_gateway', format('public.%I', tablename), r)""") == set(), "whole tables")
        check(query("""SELECT 'stepca' WHERE has_database_privilege('tinypki_gateway', 'stepca', 'CONNECT')
            UNION SELECT 'create' WHERE has_schema_privilege('tinypki_gateway', 'public', 'CREATE')
            UNION SELECT 'role' FROM pg_roles WHERE rolname = 'tinypki_gateway' AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls)
            UNION SELECT 'member' FROM pg_auth_members WHERE member = 'tinypki_gateway'::regrole""") == set(), "anything else")

    @step("portal-dmz knows the public endpoints, and refuses the rest")
    def endpoints_of_the_dmz(self) -> None:
        # the same endpoints, parameters and fields in both, apart from what portal-dmz leaves out on purpose
        described = json.loads(self.dc("exec", "-T", "portal-dmz", "/portal-dmz", "endpoints").stdout)
        spec = self.panel.json("GET", "/openapi.json", cert=self.adm)

        def fields(operation: dict) -> list[str]:
            if "requestBody" not in operation:
                return []
            schema = operation["requestBody"]["content"]["application/json"]["schema"]
            return sorted(spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]["properties"])

        expected = [{"method": method.upper(), "path": path, "query": sorted(p["name"] for p in o.get("parameters", []) if p["in"] == "query"),
                     "body": fields(o)}
                    for path, operations in spec["paths"].items() if path.startswith("/public/")
                    for method, o in operations.items()]
        by_path = lambda e: (e["path"], e["method"])  # noqa: E731
        check(sorted(described, key=by_path) == sorted(expected, key=by_path), f"portal-dmz: {described}\nthe webapp: {expected}")

        # what isn't as it should be never gets to the webapp
        for method, path, status, kw in (("PUT", "/public/healthz", 405, {}), ("POST", "/public/api/redeem/init", 415, {}),
                                         ("POST", "/public/api/redeem/init", 422, {"body": {"redeem_code": ["x"]}}),
                                         ("POST", "/public/api/redeem/init", 403, {"body": {}, "headers": {"Sec-Fetch-Site": "cross-site"}}),
                                         ("GET", "/public/api/redeem/sign-in?provider=a&provider=b", 422, {})):
            got = self.portal.request(method, path, **kw)[0]
            check(got == status, f"{method} {path}: {got}")
        # the header that the reverse proxies authenticate themselves with can't come from outside
        for value in ("x", "wrong MIIB"):
            check(self.portal.request("GET", "/api/me", headers={"X-TinyPKI-Proxy": value})[0] == 404, "a header from outside")
            check(self.portal.request("GET", "/public/healthz", headers={"X-TinyPKI-Proxy": value})[0] == 200, "it is replaced")

        # without any services published, there is nothing to see at any other hostname than the portal's
        services = Http(f"https://{HOST}:{SERVICES_PORT}", None)
        for name in ("anything.test", f"x.{HOST}", f"{HOST}.test", "127.0.0.1"):
            check(no_answer(services, hostname=name), f"{name} at the services' port")
        check_gateway(self.dc)
        # plain HTTP has the CRL, and otherwise answers the same for every hostname and path; nobody waits for a public CA here
        for headers in ({}, {"X-TinyPKI-Proxy": "from outside"}):
            status, content, received = self.http.request("GET", self.crl_path, headers={"Host": HOST, **headers})
            check(status == 200 and received["Content-Type"] == "application/pkix-crl"
                  and content == self.https.request("GET", self.crl_path)[1], f"the CRL over plain HTTP: {status} {content[:200]!r}")
        for name in (HOST, "anything.test"):
            for path in ("/", "/a%2F..//b?c=%20d", "/public/api/crl", "/public/api/crl/", f"{self.crl_path}/", "/public/api/roots.pem", "/.well-known/acme-challenge/x"):
                check(redirected(self.http, path, SERVICES_PORT, name), f"plain HTTP: {name}, {path}")
        check(redirected(self.http, self.crl_path, SERVICES_PORT, "anything.test"), "the CRL at another hostname")
        # one of another CA, and no address without a CA
        for path in (f"/public/api/crl/{'ab' * 20}.crl", "/public/api/crl", "/public/api/crl/x.crl"):
            check(self.https.request("GET", path)[0] == 404, path)
        check(self.http.request("GET", f"/public/api/crl/{'ab' * 20}.crl", headers={"Host": HOST})[0] == 404, "another CA's CRL over plain HTTP")
        for proxy in ("caddy-portal", "gateway"):
            check("acme" not in self.dc("exec", "-T", proxy, "cat", "/config/caddy/autosave.json").stdout, f"{proxy} knows a public CA")

    @step("the webapp only believes the reverse proxy")
    def webapp_believes_the_reverse_proxy(self) -> None:
        token, portal_token = (self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "proxy-token", *option).stdout.strip()
                               for option in ((), ("--extranet",)))
        stored = {name: self.dc("exec", "-T", name, "cat", "/run/secrets/proxy/proxy_auth_token").stdout.strip()
                  for name in ("caddy-admin", "caddy-portal", "gateway")}
        extranet_token = self.dc("exec", "-T", "webapp", "python", "-c", "from app.config import PORTAL_DMZ_AUTH_TOKEN as t; print(t)").stdout.strip()
        check((stored["caddy-admin"], stored["caddy-portal"]) == (token, portal_token)
              and len({*stored.values(), extranet_token}) == 4, "a token for each")
        pem = "".join(open(self.adm[0]).read().partition("-----END CERTIFICATE-----")[:2])
        der = base64.b64encode(ssl.PEM_cert_to_DER_cert(pem)).decode()
        probe = ("import http.client, json, sys\n"
                 "for host, headers, path in json.loads(sys.argv[1]):\n"
                 "    c = http.client.HTTPConnection('127.0.0.1', 8080)\n"
                 "    c.putrequest('GET', path, skip_host=True)\n"
                 "    c.putheader('Host', host)\n"
                 "    for k, v in headers.items(): c.putheader(k, v)\n"
                 "    c.endheaders()\n"
                 "    r = c.getresponse()\n"
                 "    print(r.status, json.loads(r.read())['error']['code'] if r.status != 200 else 'OK')\n")
        cases = [
            # a Host header that makes the URL look like a public one
            ("x/public/", {}, "401 PROXY_AUTH_INVALID"),
            (HOST, {}, "401 PROXY_AUTH_INVALID"),
            (HOST, {"X-TinyPKI-Proxy": f"wrong {der}"}, "401 PROXY_AUTH_INVALID"),
            # a certificate from anywhere but the proxy's own header
            (HOST, {"X-Proxy-Auth": token, "X-Client-Cert": der}, "401 PROXY_AUTH_INVALID"),
            (HOST, {"X-TinyPKI-Proxy": token, "X-Client-Cert": der}, "401 AUTH_NO_CLIENT_CERT"),
            (HOST, {"X-TinyPKI-Proxy": f"{token} {der}"}, "200 OK"),
            # somebody who took over portal-dmz, and sends an administrator's certificate, which is public
            (HOST, {"X-TinyPKI-Proxy": f"{extranet_token} {der}"}, "403 NOT_ON_EXTRANET"),
            # the tokens of the reverse proxies in front of it are good for nothing here
            (HOST, {"X-TinyPKI-Proxy": f"{portal_token} {der}"}, "401 PROXY_AUTH_INVALID"),
            (HOST, {"X-TinyPKI-Proxy": f"{stored['gateway']} {der}"}, "401 PROXY_AUTH_INVALID"),
        ]
        stolen = {"X-TinyPKI-Proxy": f"{extranet_token} {der}"}
        cases = [(host, headers, "/api/admins", expected) for host, headers, expected in cases] + [
            (HOST, stolen, path, "403 NOT_ON_EXTRANET") for path in ("/openapi.json", "/public/docs", "/public/x", "/api/me", "/api/me/")
        ]
        out = self.dc("exec", "-T", "webapp", "python3", "-c", probe,
                      json.dumps([c[:3] for c in cases])).stdout.strip().splitlines()
        check(out == [c[3] for c in cases], f"direct requests to the webapp: {out}")
        # the backend itself has no pages
        probe = ("import urllib.request, urllib.error\n"
                 "for p in ('/public/ui/redeem', '/public/static/css/dashboard.css'):\n"
                 "    try: print(urllib.request.urlopen('http://127.0.0.1:8080' + p).status)\n"
                 "    except urllib.error.HTTPError as e: print(e.code)")
        out = self.dc("exec", "-T", "webapp", "python3", "-c", probe).stdout.split()
        check(out == ["404", "404"], f"GUI endpoints in the backend: {out}")

    @step("API used by the frontend")
    def api_of_the_frontend(self) -> None:
        me = self.https.json("GET", "/api/me", cert=self.adm)
        check(me["identity"] == "tinyadmin" and me["serial_no"] == serial_of(self.adm[0]) and not me["is_debug"], f"{me}")
        with open(os.path.join(ROOT, "webapp", "pyproject.toml")) as f:
            check(f'\nversion = "{me["version"]}"\n' in f.read(), f"the version shown in the panel: {me['version']}")
        check(me["disabled_features"] == ["OAUTH2", "OIDC"], f"signing in with identity providers is off by default: {me}")
        for path in ("sign-in", "callback"):
            status, content, _ = self.portal.request("GET", f"/public/api/redeem/{path}")
            check(status == 403 and b"FEATURE_DISABLED" in content, f"{path} by default: {status} {content[:200]!r}")
        check(self.https.json("GET", "/api/index/status", cert=self.adm)["failed_rows"] == 0, "index status")
        cert = self.https.json("GET", f"/api/x509/certs/{serial_of(self.adm[0])}", cert=self.adm)
        check(cert["subject_name"] == "CN=tinyadmin" and cert["revocation"] is None, f"certificate: {cert}")
        self.https.json("GET", "/api/x509/certs/1", cert=self.adm, expect=404)

        def squeeze(value: str) -> str:
            return re.sub(r"\s", "", value).lower()

        # everything openssl shows; it doesn't know Step CA's extension
        details, text = cert["details"], squeeze(openssl("x509", "-in", self.adm[0], "-noout", "-text"))
        shown = [details["serial_hex"], details["signature"], details["signature_algorithm"]["name"],
                 *(p["value"] for p in details["public_key"]["parameters"])]
        names = [e["name"] for e in details["extensions"]]
        check("X509v3 Key Usage" in names and "Step CA Provisioner" in names, f"extensions: {names}")
        for extension in details["extensions"]:
            shown += [extension["oid"]] if extension["name"] == "Step CA Provisioner" \
                else [extension["name"], *extension["value"]]
        missing = [value for value in shown if squeeze(value) not in text]
        check(not missing, f"not in the output of openssl: {missing}")

        out = self.dc("exec", "-T", "webapp", "python3", "-", check_rc=False,
                      input=open(os.path.join(ROOT, "tests", "e2e", "openapi_examples.py")).read())
        check(out.returncode == 0, f"examples in the API documentation: {out.stdout}{out.stderr}")
        empty = self.https.json("GET", "/api/x509/certs?search=no-such-certificate", cert=self.adm)
        check(empty["result"]["count"] == 0 and empty["pages"]["cursor"] is None, f"empty search: {empty}")

        provisioners = self.https.json("GET", "/api/provisioners", cert=self.adm)["provisioners"]
        check([(p["name"], p["is_default"]) for p in provisioners] == [("collaborators", False), ("tinypki", True)], f"{provisioners}")
        check([p["allows_sign_in"] for p in provisioners] == [False, True], f"{provisioners}")
        check(set(provisioners[0]) == {"name", "is_default", "allows_sign_in", "registered_at"}, "keys must not be exposed")
        self.https.json("POST", "/api/provisioners", cert=self.adm, expect=400, body={"name": "admin", "password": "wrong"})
        self.ca_password = self.dc("exec", "-T", "ca", "cat", "/run/secrets/ca/password").stdout.strip()
        self.admin_jwk = {"name": "admin", "password": self.ca_password}
        self.https.json("POST", "/api/provisioners", cert=self.adm, expect=201, body=self.admin_jwk)
        self.https.json("POST", "/api/provisioners", cert=self.adm, expect=409, body=self.admin_jwk)
        self.https.json("DELETE", "/api/provisioners/admin", cert=self.adm, expect=204)
        # without the default provisioner, another one becomes the default: revoking needs one
        self.https.json("POST", "/api/provisioners", cert=self.adm, expect=201, body={**self.admin_jwk, "make_default": True})
        defaults = {p["name"]: p["is_default"] for p in self.https.json("GET", "/api/provisioners", cert=self.adm)["provisioners"]}
        check(defaults == {"admin": True, "collaborators": False, "tinypki": False}, f"new default: {defaults}")
        self.https.json("DELETE", "/api/provisioners/admin", cert=self.adm, expect=204)
        defaults = {p["name"]: p["is_default"] for p in self.https.json("GET", "/api/provisioners", cert=self.adm)["provisioners"]}
        check(defaults == {"collaborators": False, "tinypki": True}, f"default after removing the default one: {defaults}")
        # nobody could sign in any more
        self.https.json("DELETE", "/api/provisioners/tinypki", cert=self.adm, expect=409)

        algorithms = self.https.json("GET", "/api/key-algorithms", cert=self.adm)["key_algorithms"]
        check(len(algorithms) == len(set(algorithms)) and "Ed25519" in algorithms, f"{algorithms}")
        check(algorithms[0] == "ECDSA/P-384/SHA-384", f"default algorithm: {algorithms}")
        blueprints = self.https.json("GET", "/api/blueprints", cert=self.adm)["blueprints"]
        check([(b["name"], b["grants_role"], b["key_algorithm"], b["not_after"]) for b in blueprints]
              == [("admin", "ADMIN", algorithms[0], "1y"), ("collaborators", None, algorithms[0], "1y")], f"bootstrap's blueprints: {blueprints}")
        check(blueprints[1] | {"provisioner_name": "collaborators", "subject_mode": "SIMPLE_EMAIL", "keygen_flow": "CLIENT_SIDE",
                               "invitation_validity": "7d", "available_to_operators": False, "self_service": None, "spread_expiry": True}
              == blueprints[1], f"for collaborators: {blueprints[1]}")
        own = self.https.json("GET", "/api/step-ca/provisioners/tinypki", cert=self.adm)
        check(own["max_duration"] == "17520h", f"longest validity: {own['max_duration']}")
        users = self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={
            "name": "users", "provisioner_name": "tinypki", "subject_mode": "DEFAULT", "not_after": "1y"})
        check(users["grants_role"] is None and not users["available_to_operators"] and users["key_algorithm"] == algorithms[0], f"defaults: {users}")
        settings = {"provisioner_name": "tinypki", "not_before": "-1m", "not_after": "30d",
                    "invitation_validity": "3d", "key_algorithm": "ECDSA/P-256/SHA-256",
                    "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS"}
        path = "/api/blueprints/web%20%2F%20test"
        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={"name": "web / test", **settings})
        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=409, body={"name": "web / test", **settings})
        for wrong in ({"not_before": "soon"}, {"key_algorithm": "DSA"}, {"not_after": "0d"}, {"not_after": "200y"},
                      {"not_after": "a week"}, {"not_after_days": 3}):
            self.https.json("PUT", path, cert=self.adm, expect=422, body={**settings, **wrong})
        self.https.json("PUT", path, cert=self.adm, expect=400, body={**settings, "provisioner_name": "missing"})
        updated = self.https.json("PUT", path, cert=self.adm, body={**settings, "not_after": "20d"})
        check(updated["not_after"] == "20d", f"updated blueprint: {updated}")

        inv = self.https.json("POST", "/api/invitations/web%20%2F%20test", cert=self.adm, body={
            "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "server.lan"},
            "invitation_validity": "90m"})
        left = datetime.fromisoformat(inv["expires_at"]).replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)
        check(timedelta(minutes=85) < left <= timedelta(minutes=90), f"invitation validity: {inv}")
        init = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
        check(init["requirements"]["not_after"] == "20d" and init["pkcs12_password"], f"{init}")
        bundle = self.https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})
        check(bool(bundle["pkcs12B64"]), "server-side PKCS#12")
        self.https.json("DELETE", path, cert=self.adm, expect=400)  # used by an invitation
        # never a Common Name alone, of which Step CA would make an alternative name; and the longest one
        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={"name": "names", **settings, "subject_mode": "DEFAULT"})
        for cn in ("żółw", "only a name", "ceo@example.com"):
            self.https.json("POST", "/api/invitations/names", cert=self.adm, expect=422, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": cn, "subject_alt_names": []}})
        for cn, sans in (("a name", ["dns:" + ".".join(["a" * 63] * 3 + ["b" * 61])]), ("ż" * 32, ["dns:long.lan"])):
            inv = self.https.json("POST", "/api/invitations/names", cert=self.adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": cn, "subject_alt_names": sans}})
            init = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
            check(bool(self.https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})["pkcs12B64"]), cn)
            found = self.https.json("GET", f"/api/x509/certs?{urllib.parse.urlencode({'search': cn})}", cert=self.adm)["result"]["data"]
            check([(c["subject_name"], c["subject_alt_names"]) for c in found] == [(f"CN={cn}", sans)], f"{cn}: {found}")
        # hours, and what the provisioner or the API don't accept: too short, administrators by invitation
        two_hours = {"subject_mode": "DEFAULT", "not_after": "2h",
                     "req_default": {"subject_common_name": "hours", "subject_alt_names": ["dns:hours.lan"]}}
        for wrong, expect in (({"not_after": "1m"}, 400), ({"not_after": "731d"}, 400), ({"grants_role": "ADMIN"}, 422)):
            self.https.json("POST", "/api/invitations/users", cert=self.adm, expect=expect, body={**two_hours, **wrong})
        inv = self.https.json("POST", "/api/invitations/users", cert=self.adm, body=two_hours)
        hours = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "hours", "/CN=hours", "DNS:hours.lan")
        cert = self.https.json("GET", f"/api/x509/certs/{serial_of(hours[0])}", cert=self.adm)
        valid = datetime.fromisoformat(cert["time_not_after"]) - datetime.fromisoformat(cert["time_not_before"])
        check(timedelta(hours=2) <= valid <= timedelta(hours=2, minutes=2), f"validity in hours: {valid}")
        # the provisioner's longest validity can be used in full, however much certificates are backdated
        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={
            "name": "longest", "provisioner_name": "tinypki", "subject_mode": "DEFAULT", "not_before": "-1h"})
        for blueprint in ("users", "longest"):
            inv = self.https.json("POST", f"/api/invitations/{blueprint}", cert=self.adm, body={**two_hours, "not_after": "2y"})
            redeem_client_side(self.https, self.workdir, inv["redeem_code"], "longest", "/CN=hours", "DNS:hours.lan")
        self.https.json("POST", "/api/invitations/users", cert=self.adm, expect=422, body={
            "subject_mode": "DEFAULT",
            "req_default": {"subject_common_name": "x", "subject_alt_names": ["dns:not a name"]}})
        for wrong in ("not a name", "user@example.com", "10.0.0.1/8 "):
            self.https.json("POST", "/api/invitations/web%20%2F%20test", cert=self.adm, expect=422, body={
                "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": wrong}})
        for cn, sans, expect in (("x", ["email:zażółć@example.com"], 422), ("x", ["dns:" + ".".join(["a" * 63] * 4)], 422), ("x" * 65, ["dns:x.lan"], 400), ("ż" * 33, ["dns:x.lan"], 400)):
            self.https.json("POST", "/api/invitations/users", cert=self.adm, expect=expect, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": cn, "subject_alt_names": sans}})
        # the same name twice counts once; an administrator's identity may be longer than a Common Name
        long_name = "a" * 60 + "@example.com"
        inv = self.https.json("POST", "/api/invitations/admin", cert=self.adm, body={
            "subject_mode": "DEFAULT",
            "req_default": {"subject_common_name": "", "subject_alt_names": [f"email:{long_name}"] * 2}})
        check(inv["subject_alt_names"] == [f"email:{long_name}"], f"repeated SAN: {inv}")
        self.https.json("DELETE", f"/api/invitations/{inv['id']}", cert=self.adm, expect=204)
        for wrong in ("zażółć-aaaa-aaaa-aaaa-aaaa", "AAAA-AAAA-AAAA-AAAA"):
            self.https.json("POST", "/public/api/redeem/init", expect=422, body={"redeem_code": wrong})

        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={"name": "unused", **settings})
        self.https.json("DELETE", "/api/blueprints/unused", cert=self.adm, expect=204)

    @step("every kind of key can be generated on the server")
    def generated_keys(self) -> None:
        algorithms = self.https.json("GET", "/api/key-algorithms", cert=self.adm)["key_algorithms"]
        # one of each kind: "RSA-PSS/2048/SHA-256" is of the same as "RSA-PSS/4096/SHA-256"
        kinds = {a.split("/")[0]: a for a in reversed(algorithms)}
        check({"ECDSA", "Ed25519", "RSA-PSS"} < kinds.keys(), f"{kinds}")
        for kind, algorithm in kinds.items():
            self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={
                "name": kind, "provisioner_name": "tinypki", "subject_mode": "DEFAULT", "key_algorithm": algorithm, "keygen_flow": "SERVER_SIDE"})
            inv = self.https.json("POST", f"/api/invitations/{kind}", cert=self.adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "", "subject_alt_names": [f"dns:{kind.lower().replace('_', '-')}.keys.lan"]}})
            init = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
            check(bool(self.https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})["pkcs12B64"]), algorithm)

    @step("every kind of key gets through the portal")
    def keys_of_browsers(self) -> None:
        """OpenSSL on the host may be too old for some of them, so the webapp makes the CSRs."""
        for kind in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519", "RSA-PSS"):
            algorithm, name = f"{kind}/2048/SHA-256" if kind == "RSA-PSS" else kind, f"dns:{kind.lower()}.browsers.lan"
            blueprint = f"browser-{kind}"
            self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={
                "name": blueprint, "provisioner_name": "tinypki", "subject_mode": "DEFAULT", "key_algorithm": algorithm, "keygen_flow": "CLIENT_SIDE"})
            inv = self.https.json("POST", f"/api/invitations/{blueprint}", cert=self.adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "", "subject_alt_names": [name]}})
            csr = self.dc("exec", "-T", "webapp", "python3", "-c", "import sys; from app.internal.key_spec import KeySpec; from app.stepapi.sign import CSR; "
                          "c = CSR(None, [sys.argv[2]]); c.generate(KeySpec.from_string(sys.argv[1])); print(c.csr_pem)", algorithm, name).stdout
            init = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
            chain = self.https.json("POST", "/public/api/redeem/client-side", body={"token": init["token"], "csr": csr})["certChain"]
            check(chain.count("BEGIN CERTIFICATE") >= 2, f"{algorithm}: {chain}")

    def ca(self, method: str, path: str = "", expect: int = 200, **body):
        """The API for Step CA's configuration, as the administrator."""
        return self.https.json(method, f"/api/step-ca{path}", cert=self.adm, expect=expect, **({"body": body} if body else {}))

    @step("Step CA's provisioners are managed")
    def step_ca_provisioners(self) -> None:
        status = self.ca("GET")
        check(status["managed"] and not status["ssh_enabled"], f"Step CA: {status}")
        check(no_answer(self.panel, "/api/step-ca"), "no certificate must be rejected")

        acme = {"challenges": ["DNS_01"], "caa_identities": ["ca.lan"], "website": "https://ca.lan"}
        path = "/provisioners/My%20ACME%20%401"
        self.ca("POST", "/provisioners", 201, name="My ACME @1", type="ACME", acme=acme)
        self.ca("POST", "/provisioners", 400, name="My ACME @1", type="ACME", acme=acme)
        self.ca("PUT", path, 422, name="My ACME @1", acme=acme, claims={"x509": {"min": "2h", "max": "1h"}})
        self.ca("PUT", path, 422, name="My ACME @1", acme=acme, claims={"x509": {"min": "-5m"}})
        self.ca("PUT", path, 400, name="My ACME @1", acme=acme, x509_template={"template": "{{ wrong"})
        renamed = self.ca("PUT", path, name="acme2", acme={**acme, "force_cn": True}, claims={"x509": {"max": "48h"}})
        check(renamed["acme"]["force_cn"] and renamed["acme"]["challenges"] == ["DNS_01"]
              and renamed["max_duration"] == "48h", f"ACME provisioner: {renamed}")
        # Step CA would accept these, and couldn't issue certificates with the default validity
        for claims in ({"default": "48h"}, {"default": "1m"}):
            error = self.ca("PUT", "/provisioners/acme2", 422, name="acme2", acme=acme, claims={"x509": claims})
            check("Set the" in error["error"]["message"], f"{claims}: {error}")
        days = self.ca("PUT", "/provisioners/acme2", name="acme2", acme=acme, claims={"x509": {"default": "30d", "max": "1y"}})
        check(days["claims"]["x509"] == {"min": None, "default": "720h", "max": "8760h"}, f"days and years: {days}")
        self.ca("GET", path, 404)
        self.ca("DELETE", "/provisioners/acme2", 204)

        self.ca("POST", "/provisioners", 400, name="devices", type="JWK", key={"mode": "generate"})
        jwk = self.ca("POST", "/provisioners", 201, name="devices", type="JWK", register_in_tinypki=True,
                      key={"mode": "generate", "password": PROVISIONER_PASSWORD}, claims={"x509": {"max": "720h"}})
        check(jwk["registered"] and jwk["jwk"]["has_encrypted_key"], f"JWK provisioner: {jwk}")
        check(jwk["jwk"]["algorithm"] == "EC P-384", f"default algorithm: {jwk['jwk']}")
        admin_key = self.ca("GET", "/provisioners/admin")["jwk"]
        check(admin_key["algorithm"] == "EC P-384" and admin_key["has_encrypted_key"], f"rotated key: {admin_key}")
        # Step CLI has to be able to decrypt the published key
        self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_DEVICES, "sh", PROVISIONER_PASSWORD)
        check(self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_DEVICES, "sh", "wrong", check_rc=False).returncode != 0, "wrong password")

        path = "/provisioners/devices"
        secret = self.ca("POST", f"{path}/webhooks", 201, name="hook", url="https://hook.invalid/{{ .Token.sub }}",
                         kind="ENRICHING", auth={"type": "bearer", "token": "e2e-token"})["secret"]
        check(self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_DEVICES, "sh", PROVISIONER_PASSWORD, check_rc=False).returncode != 0,
              "an unreachable webhook must prevent issuance")
        # neither changing the webhook nor the provisioner loses secrets, and they aren't exposed
        self.ca("PUT", f"{path}/webhooks/hook", 204, url="https://hook.invalid/2", kind="AUTHORIZING")
        jwk = self.ca("PUT", path, name="devices", key={"mode": "generate", "password": PROVISIONER_PASSWORD})
        check(jwk["webhooks"] == [{"name": "hook", "url": "https://hook.invalid/2", "kind": "AUTHORIZING",
                                   "cert_type": "ALL", "disable_tls_client_auth": False, "auth": "bearer",
                                   "username": None}], f"webhooks: {jwk['webhooks']}")
        check(secret not in json.dumps(jwk) and "e2e-token" not in json.dumps(jwk), "secrets must not be exposed")
        self.ca("DELETE", f"{path}/webhooks/hook", 204)
        self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_DEVICES, "sh", PROVISIONER_PASSWORD)

        self.ca("PUT", path, 409, name="renamed")  # registered in TinyPKI
        self.ca("DELETE", path, 409)
        self.https.json("DELETE", "/api/provisioners/devices", cert=self.adm, expect=204)
        self.ca("DELETE", path, 204)

    @step("changes that would lock TinyPKI out of Step CA are reverted")
    def lockout_is_reverted(self) -> None:
        own = self.ca("GET", "/provisioners/tinypki")
        keep = {k: own[k] for k in ("name", "claims", "x509_template")}
        self.ca("PUT", "/provisioners/tinypki", **keep)
        self.ca("PUT", "/provisioners/tinypki", 400, **{**keep, "claims": {"x509": {"default": "1h", "max": "1h"}, "disable_renewal": True}})
        for claims in (None, {**own["claims"], "disable_renewal": False}):
            self.ca("PUT", "/provisioners/tinypki", 409, **{**keep, "claims": claims})
        check(self.ca("GET", "/provisioners/tinypki") == own, "TinyPKI's provisioner must be unchanged")
        self.ca("DELETE", "/provisioners/tinypki", 409)
        self.ca("DELETE", "/provisioners/admin", 409)
        self.ca("PUT", "/provisioners/admin", 409, name="admin", key={"mode": "generate", "password": PROVISIONER_PASSWORD})

    @step("simple certificate settings and templates written by hand")
    def certificate_templates(self) -> None:
        crl_url = f"http://{HOST}{self.crl_path}"
        crl = self.ca("GET", "/crl")
        check(crl == {"available": True, "url": crl_url, "idp_urls": [crl_url]}, f"CRL: {crl}")
        default = {"usages": ["server", "client"], "organization": None, "organizational_unit": None, "country": None,
                   "crl_url": None}
        own = self.ca("GET", "/provisioners/tinypki")
        check(own["x509_simple"] == {**default, "crl_url": crl_url}, f"bootstrap's template: {own}")
        check(own["required_usages"] == ["server", "client"], f"required usages: {own}")
        theirs = self.ca("GET", "/provisioners/collaborators")
        check(theirs["x509_simple"] == {**default, "usages": ["client"], "crl_url": crl_url}, f"collaborators' template: {theirs}")
        check((theirs["max_duration"], theirs["claims"]["disable_renewal"], theirs["registered"]) == ("8760h", True, True), f"{theirs}")

        # TinyPKI needs its own provisioner for signing in; other parts of the CSR's subject give way to fixed ones
        own_path, keep = "/provisioners/tinypki", {"name": "tinypki", "claims": own["claims"]}
        self.ca("PUT", own_path, 409, **keep, x509_simple={"usages": ["server"]})
        self.ca("PUT", own_path, **keep, x509_simple={"crl_url": crl_url, "organization": "Fixed"})
        code = self.https.json("POST", "/api/invitations/users", cert=self.adm, body={
            "subject_mode": "DEFAULT", "invitation_validity": "1d",
            "req_default": {"subject_common_name": "fixed-name", "subject_alt_names": ["dns:fixed.e2e.lan"]},
        })["redeem_code"]
        # whoever redeems an invitation doesn't choose anything in the subject: such a CSR is refused
        _, csr = new_csr(self.workdir, "greedy", "/CN=fixed-name/O=Mine/L=Here", "DNS:fixed.e2e.lan")
        init = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": code})
        self.https.json("POST", "/public/api/redeem/client-side", expect=400,
                        body={"token": init["token"], "csr": open(csr).read()})
        self.https.json("POST", "/public/api/redeem/client-side", expect=400,
                        body={"token": init["token"], "csr": "not a CSR"})
        # x400Address and ediPartyName, which cryptography can't read
        for tag in ("A3", "A5"):
            _, csr = new_csr(self.workdir, "odd", "/CN=fixed-name", f"DER:30:02:{tag}:00")
            self.https.json("POST", "/public/api/redeem/client-side", expect=400,
                            body={"token": init["token"], "csr": open(csr).read()})
        # ...and the invitation can still be redeemed with a proper one
        self.fixed = redeem_client_side(self.https, self.workdir, code, "fixed", "/CN=fixed-name", "DNS:fixed.e2e.lan")
        subject = openssl("x509", "-in", self.fixed[0], "-noout", "-subject", "-nameopt", "RFC2253").strip()
        check(subject == "subject=CN=fixed-name,O=Fixed", f"fixed subject: {subject}")
        restored = self.ca("PUT", own_path, **keep, x509_simple={"crl_url": crl_url})
        check(restored["x509_template"] == own["x509_template"], "TinyPKI's template must be restored")

        path = "/provisioners/templates"
        new = self.ca("POST", "/provisioners", 201, name="templates", type="JWK", key={"mode": "generate", "password": PROVISIONER_PASSWORD})
        check(new["x509_template"] is None and new["x509_simple"] == default, f"new provisioner: {new}")
        self.ca("PUT", path, 422, name="templates", x509_simple={"crl_url": 'http://a/{{ "x" }}'})
        self.ca("PUT", path, 422, name="templates", x509_simple={"organization": '{{ "x" }}'})
        self.ca("PUT", path, 422, name="templates", x509_simple={"usages": []})
        settings = {"usages": ["client"], "organization": 'Żółw "A" \\ <&>', "organizational_unit": "IT, \"country\": \"X\"",
                    "country": "pl", "crl_url": crl_url}
        simple = self.ca("PUT", path, name="templates", x509_simple=settings, revision=new["revision"])
        check(simple["x509_simple"] == {**settings, "country": "PL"}, f"simple settings: {simple}")
        self.ca("PUT", path, 409, name="templates", x509_simple={"crl_url": None}, revision=new["revision"])  # outdated
        self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_DEVICES.replace("--provisioner devices", "--provisioner templates"), "sh", PROVISIONER_PASSWORD)
        text = self.dc("exec", "-T", "ca", "step", "certificate", "inspect", "/tmp/x.crt").stdout
        check(crl_url in text and "Client Authentication" in text and "Server Authentication" not in text
              and "CN=x.lan" in text and "C=PL" in text and "Żółw" in text, f"certificate: {text}")

        # Step CA's default template is the one shown as a start for writing another
        base = new["x509_base_template"]
        same = self.ca("PUT", path, name="templates", x509_template={"template": base})
        check(same["x509_template"] is None and same["x509_simple"] == default, f"default template: {same}")

        # changed with another tool: not simple any more, and not overwritten by simple settings
        step_ca = ("umask 077; step ca certificate step /tmp/s.crt /tmp/s.key --force --provisioner admin "
                     "--provisioner-password-file /run/secrets/ca/password --not-after 10m "
                     "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt && "
                     "printf %s \"$1\" > /tmp/t.tpl && step ca provisioner update templates --x509-template /tmp/t.tpl "
                     "--admin-cert /tmp/s.crt --admin-key /tmp/s.key "
                     "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt")
        before = same["revision"]
        self.dc("exec", "-T", "ca", "sh", "-c", step_ca, "sh", base.replace('"serverAuth"', '"codeSigning"'))
        changed = self.ca("GET", path)
        check(changed["x509_simple"] is None and changed["revision"] != before, f"changed by Step CLI: {changed}")
        check('"codeSigning"' in changed["x509_template"]["template"], f"template: {changed}")
        self.ca("PUT", path, 409, name="templates", x509_simple={"crl_url": crl_url})
        self.ca("PUT", path, 409, name="templates", x509_template=None, revision=before)
        check(self.ca("GET", path) == changed, "the template must be unchanged")
        self.ca("DELETE", path, 204)

    def step_admins(self) -> dict:
        return {a["subject"]: a for a in self.ca("GET", "/admins")["admins"]}

    @step("bootstrap again: what it repairs, and what it leaves to the administrators")
    def bootstrap_again(self) -> None:
        def bootstrap() -> str:
            return self.dc("run", "--rm", "--no-deps", "-T", "bootstrap", "python3", "-m", "app.cli", "bootstrap").stdout

        def sql(query: str) -> None:
            self.dc("exec", "-T", "db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "tinypki", "-c", query)

        path, blueprint = "/provisioners/collaborators", "/api/blueprints/collaborators"
        created = self.ca("GET", path)
        simple = {**created["x509_simple"], "organization": "Ours"}
        claims = {**created["claims"], "x509": {**created["claims"]["x509"], "max": "1000h"}}
        self.ca("PUT", path, name="collaborators", claims=claims, x509_simple={**simple, "crl_url": None})
        self.https.json("DELETE", blueprint, cert=self.adm, expect=204)
        boot = bootstrap()
        check("Updated the CRL distribution point of provisioner 'collaborators'" in boot and "WARNING" not in boot, boot[-2000:])
        changed = self.ca("GET", path)
        check((changed["x509_simple"], changed["claims"], changed["jwk"]) == (simple, claims, created["jwk"]), f"only the CRL: {changed}")
        self.https.json("GET", "/api/me", cert=self.adm)
        names = [b["name"] for b in self.https.json("GET", "/api/blueprints", cert=self.adm)["blueprints"]]
        check("collaborators" not in names, f"deleted: {names}")
        check("collaborators" not in bootstrap(), "nothing is left to update")
        written = {"template": '{"subject": {{ toJson .Subject }}, "sans": {{ toJson .SANs }}}', "data": ""}
        self.ca("PUT", path, name="collaborators", claims=claims, x509_template=written)
        check("collaborators" not in bootstrap() and self.ca("GET", path)["x509_template"] == written, "a template written by hand")

        # interrupted for the first time, once before Step CA had the provisioner and once before there was a blueprint
        for in_step_ca in (False, True):
            sql("UPDATE setting SET value = (value::jsonb - 'completed_at')::json WHERE key = 'bootstrap'")
            if in_step_ca:
                self.https.json("DELETE", blueprint, cert=self.adm, expect=204)
            else:
                self.dc("exec", "-T", "ca", "step", "ca", "provisioner", "remove", "collaborators", "--admin-subject", "step",
                        "--admin-provisioner", "admin", "--admin-password-file", "/run/secrets/ca/password", "--ca-url",
                        "https://localhost:9000", "--root", "/home/step/certs/root_ca.crt")
            boot = bootstrap()
            check(("Created provisioner 'collaborators'" in boot) != in_step_ca and "Created blueprint 'collaborators'" in boot
                  and "WARNING" not in boot and "First administrator" not in boot, boot[-2000:])
            repaired = self.ca("GET", path)
            check([repaired[k] for k in ("x509_simple", "claims", "jwk", "registered")]
                  == [created[k] for k in ("x509_simple", "claims", "jwk", "registered")], f"as at first: {repaired}")

    @step("name policy and Step CA's administrators")
    def name_policy_and_step_ca_administrators(self) -> None:
        required = [n["name"] for n in self.ca("GET", "/policy")["required_names"]]
        check(set(required) == {"step", "tinypki-admin", HOST}, f"required names: {required}")
        self.ca("PUT", "/policy", 400, x509={"allow": {"dns": ["*.lan"]}})  # locks out Step CA's administrators
        self.ca("PUT", "/policy", 400, x509={"deny": {"common_names": ["tinypki-admin"]}})  # Step CA doesn't notice
        check(self.ca("GET", "/policy")["policy"] is None, "the policy must be reverted")
        policy = self.ca("PUT", "/policy", x509={"allow": {"dns": ["*.lan", *required]}, "allow_wildcard_names": True})
        check(policy["policy"]["x509"]["allow"]["dns"] == ["*.lan", *required]
              and policy["policy"]["x509"]["allow_wildcard_names"], f"policy: {policy}")
        self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_ADMIN, "sh", "a.lan")
        check(self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_ADMIN, "sh", "a.example", check_rc=False).returncode != 0,
              "names outside the policy must be refused")
        # an e-mail address is the Common Name too, which a policy for addresses has to accept
        self.ca("PUT", "/policy", x509={"allow": {"dns": required, "emails": ["@e2e.test"]}})
        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201, body={
            "name": "addresses", "provisioner_name": "tinypki", "subject_mode": "SIMPLE_EMAIL", "keygen_flow": "CLIENT_SIDE"})
        inv = self.https.json("POST", "/api/invitations/addresses", cert=self.adm, body={
            "subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": "paula@e2e.test"}})
        paula = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "paula", "/CN=paula@e2e.test", "email:paula@e2e.test")
        check(openssl("x509", "-in", paula[0], "-noout", "-subject", "-nameopt", "RFC2253").strip() == "subject=CN=paula@e2e.test", "shown by browsers")
        self.ca("DELETE", "/policy", 204)
        self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_ADMIN, "sh", "a.example")

        self.step_ca_login = {"subject": "step", "provisioner": "admin", "password": self.ca_password}

        new = {"subject": "carol", "provisioner": "admin"}
        self.ca("POST", "/admins", 403, **new, login={**self.step_ca_login, "password": "wrong"})
        self.ca("POST", "/admins", 201, **new, login=self.step_ca_login)
        status, content, _ = self.https.request("POST", "/api/invitations/users", cert=self.adm, body={
            "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "carol", "subject_alt_names": ["dns:other.lan"]}})
        check(status == 400, f"a new Step CA administrator's name must be reserved: {status} {content[:200]!r}")
        for type_ in ("SUPER_ADMIN", "ADMIN"):
            self.ca("POST", f"/admins/{self.step_admins()['carol']['id']}/type", 204, type=type_, login=self.step_ca_login)
            check(self.step_admins()["carol"]["type"] == type_, f"carol must be {type_}")
        for subject in ("step", "tinypki-admin"):
            self.ca("POST", f"/admins/{self.step_admins()[subject]['id']}/remove", 409, login=self.step_ca_login)
        self.ca("POST", f"/admins/{self.step_admins()['carol']['id']}/remove", 204, login=self.step_ca_login)
        check(set(self.step_admins()) == {"step", "tinypki-admin"}, "administrators at the end")

        # a certificate issued before would become the administrator's, also a revoked one: Step CA doesn't check that
        admin_auth = ("--admin-cert /tmp/$1.crt --admin-key /tmp/$1.key --ca-url https://localhost:9000 "
                      "--root /home/step/certs/root_ca.crt")
        for name in ("step", "heidi"):
            self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_ADMIN.replace("/tmp/x.", "/tmp/$1."), "sh", name)
        heidi = str(int(self.dc("exec", "-T", "ca", "step", "certificate", "inspect", "--format", "json", "/tmp/heidi.crt")
                        .stdout.split('"serial_number": "')[1].split('"')[0]))
        wait_until(lambda: self.https.request("GET", f"/api/x509/certs/{heidi}", cert=self.adm)[0] == 200, "heidi to be indexed")
        for _ in range(2):
            error = self.ca("POST", "/admins", 409, subject="Heidi", provisioner="admin", login=self.step_ca_login)["error"]
            check(error["code"] == "STEP_ADMIN_NAME_HAS_CERTIFICATES" and heidi in error["message"], f"{error}")
            self.https.request("POST", "/api/x509/revoke", cert=self.adm, body={"serial_no": heidi, "reason": "superseded"})
        check(self.https.json("GET", f"/api/x509/certs/{heidi}", cert=self.adm)["revocation"], "heidi must be revoked")
        check("heidi" not in self.step_admins(), "heidi must not be an administrator")
        self.dc("exec", "-T", "ca", "sh", "-c", f"step ca admin add heidi admin {admin_auth}", "sh", "step")
        listed = self.dc("exec", "-T", "ca", "sh", "-c", f"step ca admin list {admin_auth}", "sh", "heidi", check_rc=False)
        check(listed.returncode == 0 and "heidi" in listed.stdout,
              f"Step CA refuses revoked administrators now, the check can be relaxed: {listed.stdout}{listed.stderr}")
        self.ca("POST", f"/admins/{self.step_admins()['heidi']['id']}/remove", 204, login=self.step_ca_login)
        # the name isn't affected with another provisioner
        self.ca("POST", "/provisioners", 201, name="other", type="JWK", key={"mode": "generate", "password": self.ca_password})
        self.ca("POST", "/admins", 201, subject="heidi", provisioner="other", login=self.step_ca_login)
        self.ca("POST", f"/admins/{self.step_admins()['heidi']['id']}/remove", 204, login=self.step_ca_login)
        self.ca("DELETE", "/provisioners/other", 204)

        # Step CA has to start with what was stored
        self.dc("restart", "ca")
        wait_until(lambda: self.https.request("GET", "/api/step-ca/policy", cert=self.adm)[0] == 200, "Step CA to restart",
                   timeout=60)
        check(self.ca("GET", "/policy")["policy"] is None, "no policy after the restart")

    @step("a provisioner with a P-384 key")
    def p384_provisioner(self) -> None:
        keys = self.dc("exec", "-T", "ca", "sh", "-c",
                       "umask 077; cd /tmp && step crypto jwk create p384.pub p384.jwe --kty EC --crv P-384 --use sig --force "
                       "--password-file /run/secrets/ca/password >&2 && cat p384.pub && echo ===== && cat p384.jwe").stdout
        public, _, encrypted = keys.partition("=====")
        created = self.ca("POST", "/provisioners", 201, name="p384", type="JWK",
                          key={"mode": "import", "public_key": public, "encrypted_key": encrypted})
        check(created["jwk"]["algorithm"] == "EC P-384", f"P-384 provisioner: {created['jwk']}")
        p384 = {"name": "p384", "password": self.ca_password}

        # a Step CA super administrator signs in with it, like bootstrap does
        self.ca("POST", "/admins", 201, subject="erin", provisioner="p384", type="SUPER_ADMIN", login=self.step_ca_login)
        self.ca("POST", "/admins", 201, subject="grace", provisioner="admin",
                login={"subject": "erin", "provisioner": "p384", "password": self.ca_password})
        for subject in ("grace", "erin"):
            self.ca("POST", f"/admins/{self.step_admins()[subject]['id']}/remove", 204, login=self.step_ca_login)

        # as the default provisioner it revokes certificates
        self.https.json("POST", "/api/provisioners", cert=self.adm, expect=201, body={**p384, "make_default": True})
        self.https.json("POST", "/api/x509/revoke", cert=self.adm, body={"serial_no": serial_of(self.fixed[0]), "reason": "superseded"})
        self.https.json("DELETE", "/api/provisioners/p384", cert=self.adm, expect=204)

        self.https.json("POST", "/api/provisioners", cert=self.adm, expect=201, body=p384)
        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201,
                        body={
            "name": "p384", "provisioner_name": "p384", "not_after": "1d", "key_algorithm": "ECDSA/P-384/SHA-384",
            "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS"})
        inv = self.https.json("POST", "/api/invitations/p384", cert=self.adm, body={
            "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "p384.lan"}})
        init = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
        self.https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})
        found = self.https.json("GET", "/api/x509/certs?search=p384.lan", cert=self.adm)["result"]["data"]
        check([c["provisioner_name"] for c in found] == ["p384"], f"issued through P-384: {found}")
        self.https.json("DELETE", "/api/provisioners/p384", cert=self.adm, expect=400)  # used by a blueprint

    @step("tokens that can't be read are refused")
    def unreadable_tokens(self) -> None:
        csr = open(new_csr(self.workdir, "unused", "/CN=unused", "DNS:unused.e2e.lan")[1]).read()
        for body in ({"token": ""}, {"token": "not a token"}, {"token": "a.b.c.d.e"}):
            self.https.json("POST", "/public/api/redeem/server-side", body=body, expect=401)
            self.https.json("POST", "/public/api/redeem/client-side", body={**body, "csr": csr}, expect=401)
        logs = self.dc.logs("webapp")
        check("Traceback" not in logs, "anybody can send these, so they must not cost a traceback")
        # they are good for 15 minutes
        made = self.dc("exec", "-T", "webapp", "python3", "-c", """
import json, time
from app.dbmodels.tinypki import KeygenFlow
from app.internal.redeem_logic import RedeemRequest, create_api_redeem_token
now, request = time.time, RedeemRequest("0" * 64, pkcs12_password="x")
def token(age):
    time.time = lambda: now() - age
    return create_api_redeem_token(request, KeygenFlow.SERVER_SIDE)
print(json.dumps([token(age) for age in (0, 14 * 60, 17 * 60, -300)]))
""").stdout
        # the first two are only of an invitation that doesn't exist
        for token, expected, too_old in zip(json.loads(made.splitlines()[-1]), (403, 403, 401, 401), (False, False, True, False)):
            answer = self.https.json("POST", "/public/api/redeem/server-side", body={"token": token}, expect=expected)
            check(("Too much time" in json.dumps(answer)) == too_old, f"{expected}: {answer}")

    @step("provisioners with other kinds of keys")
    def other_kinds_of_keys(self) -> None:
        blueprint = {"key_algorithm": "ECDSA/P-256/SHA-256", "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS",
                     "not_after": "12h"}
        self.ca("POST", "/provisioners", 201, name="keys", type="JWK", key={"mode": "generate", "password": PROVISIONER_PASSWORD},
                register_in_tinypki=True)
        self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201,
                        body={"name": "keys", "provisioner_name": "keys", **blueprint})
        self.https.json("DELETE", "/api/blueprints/keys", cert=self.adm, expect=204)
        self.https.json("DELETE", "/api/provisioners/keys", cert=self.adm, expect=204)
        self.ca("PUT", "/provisioners/keys", 422, name="keys",
                key={"mode": "generate", "algorithm": "RSA 1024", "password": PROVISIONER_PASSWORD})

        for algorithm in ("RSA 2048", "RSA 3072", "RSA 4096", "EC P-256", "EC P-521", "Ed25519"):
            changed = self.ca("PUT", "/provisioners/keys", name="keys",
                              key={"mode": "generate", "algorithm": algorithm, "password": PROVISIONER_PASSWORD})
            check(changed["jwk"]["algorithm"] == algorithm, f"{algorithm}: {changed['jwk']}")
            # Step CLI uses the published key, TinyPKI its own copy: to issue, and to revoke as the default provisioner
            self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_DEVICES.replace("--provisioner devices", "--provisioner keys"), "sh", PROVISIONER_PASSWORD)
            self.https.json("POST", "/api/provisioners", cert=self.adm, expect=201,
                            body={"name": "keys", "password": PROVISIONER_PASSWORD, "make_default": True})
            name = algorithm.replace(" ", "").lower()
            self.https.json("POST", "/api/blueprints", cert=self.adm, expect=201,
                            body={"name": name, "provisioner_name": "keys", **blueprint})
            inv = self.https.json("POST", f"/api/invitations/{name}", cert=self.adm, body={
                "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": f"{name}.lan"}})
            init = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
            self.https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})
            found = self.https.json("GET", f"/api/x509/certs?search={name}.lan", cert=self.adm)["result"]["data"]
            check([c["provisioner_name"] for c in found] == ["keys"], f"issued with {algorithm}: {found}")
            self.https.json("POST", "/api/x509/revoke", cert=self.adm, body={"serial_no": found[0]["serial_no"], "reason": "superseded"})
            # invitations keep the blueprint, and the blueprint the provisioner
            self.https.json("PUT", f"/api/blueprints/{name}", cert=self.adm, body={"provisioner_name": "tinypki", **blueprint})
            self.https.json("DELETE", "/api/provisioners/keys", cert=self.adm, expect=204)

        self.ca("DELETE", "/provisioners/keys", 204)

    @step("provisioners with keys that TinyPKI can't sign with are refused")
    def unusable_keys(self) -> None:
        # Step CLI doesn't create such keys (any more), but Step CA accepts them
        weak = ("import sys\n"
                "from jwcrypto.jwk import JWK\n"
                "from app.stepapi.provisioner import encrypt_jwk\n"
                "key = JWK.generate(kty='RSA', size=1024, use='sig', alg='RS256')\n"
                "key['kid'] = key.thumbprint()\n"
                "print(key.export_public(), '=====', encrypt_jwk(key, sys.stdin.read()))")
        keys = self.dc("exec", "-T", "webapp", "python3", "-c", weak, input=self.ca_password).stdout.strip()
        public, _, encrypted = keys.partition("=====")
        self.ca("POST", "/provisioners", 201, name="rsa1024", type="JWK",
                key={"mode": "import", "public_key": public, "encrypted_key": encrypted})
        error = self.https.json("POST", "/api/provisioners", cert=self.adm, expect=400, body={
            "name": "rsa1024", "password": self.ca_password, "make_default": True})["error"]
        check(error["code"] == "UNSUPPORTED_PROVISIONER_KEY" and "RSA 1024" in error["message"], f"{error}")
        out = self.dc("run", "--rm", "--no-deps", "-T", "bootstrap", "python3", "-m", "app.cli", "bootstrap", "--provisioner",
                      "rsa1024", "--provisioner-password-file", "/run/secrets/bootstrap/stepca_password", check_rc=False)
        check(out.returncode == 1 and "at least 2048 bits" in out.stderr and "Traceback" not in out.stderr,
              f"bootstrap with a short key: {out.returncode} {out.stderr[-500:]}")
        self.ca("DELETE", "/provisioners/rsa1024", 204)
        defaults = [p["name"] for p in self.https.json("GET", "/api/provisioners", cert=self.adm)["provisioners"] if p["is_default"]]
        check(defaults == ["tinypki"], f"default provisioner: {defaults}")

    @step("requests from other websites are refused")
    def other_websites(self) -> None:
        revoke = {"serial_no": serial_of(self.adm[0]), "reason": "unused"}
        for headers in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                        {"Origin": "https://evil.example"}, {"Origin": self.https.base}):
            status, content, _ = self.https.request("POST", "/api/x509/revoke", cert=self.adm, body=revoke, headers=headers)
            check(status == 403 and b"CROSS_SITE_REQUEST" in content, f"{headers}: {status} {content[:200]!r}")
        for headers in ({"Sec-Fetch-Site": "same-origin"}, {"Origin": self.panel.base}):
            status, content, _ = self.https.request("POST", "/api/blueprints", cert=self.adm, body={}, headers=headers)
            check(status == 422, f"{headers}: {status} {content[:200]!r}")

    @step("certificates of the CA")
    def certificates_of_the_ca(self) -> None:
        authorities = self.https.json("GET", "/api/x509/authorities", cert=self.adm)["authorities"]
        check([a["type"] for a in authorities] == ["ROOT", "INTERMEDIATE"], f"{authorities}")
        for authority, file in zip(authorities, ("root_ca.crt", "intermediate_ca.crt")):
            pem = self.dc("exec", "-T", "ca", "cat", f"/home/step/certs/{file}").stdout
            check(ssl.PEM_cert_to_DER_cert(authority["cert_pem"]) == ssl.PEM_cert_to_DER_cert(pem), f"{file}: {authority}")
            shown = openssl("x509", "-noout", "-fingerprint", "-sha256", input=pem).split("=")[1].strip()
            check(authority["fingerprint_sha256"] == shown.replace(":", "").lower(), f"{file}: {authority}")
            check("X509v3 Basic Constraints" in [e["name"] for e in authority["details"]["extensions"]], f"{authority}")

    @step("a regular user is not an administrator")
    def regular_user(self) -> None:
        inv = self.https.json("POST", "/api/invitations/users", cert=self.adm, body={
            "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "alice",
                                                      "subject_alt_names": ["email:alice@example.com"]}})
        self.alice = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "alice", "/CN=alice",
                                        "email:alice@example.com")
        status, content, _ = self.https.request("GET", "/api/admins", cert=self.alice)
        check(status == 403 and b"AUTH_NOT_ADMIN" in content, f"alice: {status} {content[:200]!r}")

    @step("reserved and administrator names are refused")
    def reserved_names(self) -> None:
        for name in ("step", "tinypki-admin", "tinyadmin"):
            # in the Common Name too, although it gives access to nothing of TinyPKI's
            for cn, san in ((name, name), ("", name), (name, "other.lan")):
                status, content, _ = self.https.request("POST", "/api/invitations/users", cert=self.adm, body={
                    "subject_mode": "DEFAULT",
                    "req_default": {"subject_common_name": cn, "subject_alt_names": [f"dns:{san}"]}})
                check(status == 400, f"invitation for {cn}, {san}: expected 400, got {status} {content[:200]!r}")

    @step("revoking an administrator certificate takes effect immediately")
    def revoking_an_administrator(self) -> None:
        inv = self.https.json("POST", "/api/invitations/admin", cert=self.adm, body={
            "subject_mode": "DEFAULT",
            "req_default": {"subject_common_name": "tinyadmin", "subject_alt_names": ["dns:tinyadmin"]}})
        self.adm2 = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "adm2", "/CN=tinyadmin", "DNS:tinyadmin")
        check(self.https.request("GET", "/api/admins", cert=self.adm2)[0] == 200, "second admin certificate must work")
        self.https.json("POST", "/api/x509/revoke", cert=self.adm,
                        body={"serial_no": serial_of(self.adm2[0]), "reason": "keyCompromise"})
        status, content, _ = self.https.request("GET", "/api/admins", cert=self.adm2)
        check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"revoked: {status} {content[:200]!r}")
        check(self.https.request("GET", "/api/admins", cert=self.adm)[0] == 200, "first admin must still work")

    @step("certificates can't be renewed past TinyPKI")
    def no_renewal_past_tinypki(self) -> None:
        inv = self.https.json("POST", "/api/invitations/users", cert=self.adm, body={
            "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "renata", "subject_alt_names": ["dns:renata"]}})
        renata = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "renata", "/CN=renata", "DNS:renata")
        step_ca = Http(f"https://localhost:{STEPCA_PORT}", self.https.cafile)

        def renew(cert) -> int:
            status, content, _ = step_ca.request("POST", "/1.0/renew", cert=cert)
            if status == 201:
                open(copy[0], "w").write(json.loads(content)["crt"])
            return status

        def doctor() -> str:
            return self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout

        copy = os.path.join(self.workdir, "renata-copy.pem"), renata[1]
        check(renew(renata) == 401, "Step CA must refuse to renew it")
        # other provisioners, which earlier steps registered, may allow it
        out = doctor()
        check("Renewal with 'tinypki'" not in out and "Renewed certificates" not in out, out)
        # as it was before version 4.1
        self.dc("exec", "-T", "ca", "step", "ca", "provisioner", "update", "tinypki", "--disable-renewal=false", "--admin-subject", "step",
                "--admin-provisioner", "admin", "--admin-password-file", "/run/secrets/ca/password",
                "--ca-url", "https://localhost:9000", "--root", "/home/step/certs/root_ca.crt")
        check(renew(renata) == 201, "Step CA must renew it now")
        wait_until(lambda: self.https.request("GET", "/api/me", cert=copy)[0] == 200, "the copy to work", timeout=30)
        check("Renewal with 'tinypki'" in doctor(), "doctor must warn")
        before = self.https.json("GET", "/api/step-ca/provisioners/tinypki", cert=self.adm)
        self.dc("restart", "webapp")
        self.https.wait_ready("TinyPKI after a restart")
        wait_until(lambda: renew(renata) == 401, "TinyPKI to turn renewal off", timeout=60)
        check(renew(copy) == 401, "the copy can't be renewed either")
        after = self.https.json("GET", "/api/step-ca/provisioners/tinypki", cert=self.adm)
        check({k: v for k, v in after.items() if k not in ("claims", "revision")} == {k: v for k, v in before.items() if k not in ("claims", "revision")}
              and after["claims"] == {**before["claims"], "disable_renewal": True}, f"nothing else may change: {before} {after}")
        out = doctor()
        check("Renewal with 'tinypki'" not in out and serial_of(copy[0]) in out and serial_of(renata[0]) not in out, out)
        self.https.json("POST", "/api/x509/revoke", cert=self.adm, body={"serial_no": serial_of(copy[0]), "reason": "superseded"})
        check("Renewed certificates" not in doctor(), "nothing is left")

    @step("a revocation that can't be read counts too")
    def unreadable_revocation(self) -> None:
        inv = self.https.json("POST", "/api/invitations/users", cert=self.adm, body={
            "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "rita", "subject_alt_names": ["dns:rita"]}})
        rita = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "rita", "/CN=rita", "DNS:rita")
        serial = serial_of(rita[0])
        check(self.https.request("GET", "/api/me", cert=rita)[0] == 200, "rita's certificate must work")

        def revoked_row(sql: str) -> None:
            self.dc("exec", "-T", "db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "stepca", "-c", sql)

        def refusal() -> bytes:
            status, content, _ = self.https.request("GET", "/api/me", cert=rita)
            return content if status == 401 else b""

        # as if another version of Step CA wrote something else there
        revoked_row(f"INSERT INTO revoked_x509_certs VALUES ('{serial}', '{{\"Serial\": \"{serial}\"}}')")
        wait_until(lambda: b"CLIENT_CERT_REVOKED" in refusal(), "rita to be refused", timeout=30)
        check(self.https.json("GET", "/api/index/status", cert=self.adm)["failed_rows"] == 1, "the row must be reported")
        shown = self.https.json("GET", f"/api/x509/certs/{serial}", cert=self.adm)["revocation"]
        check(shown and "can't read" in shown["reason"], f"revocation: {shown}")
        # tried again after a restart, and still refused
        self.dc("restart", "webapp")
        self.https.wait_ready("TinyPKI after a restart")
        wait_until(lambda: b"CLIENT_CERT_REVOKED" in refusal(), "rita to be refused after a restart", timeout=30)
        # nothing is left behind once the row is gone
        revoked_row(f"DELETE FROM revoked_x509_certs WHERE nkey = '{serial}'")
        wait_until(lambda: self.https.request("GET", "/api/me", cert=rita)[0] == 200, "rita to be let in again", timeout=30)
        check(self.https.json("GET", "/api/index/status", cert=self.adm)["failed_rows"] == 0, "nothing must be reported any more")

    @step("administrators are their certificates' names")
    def administrators_are_names(self) -> None:
        # alice has a certificate already, which must not become an administrator's
        status, content, _ = self.https.request("POST", "/api/invitations/admin", cert=self.adm, body={
            "subject_mode": "DEFAULT",
            "req_default": {"subject_common_name": "", "subject_alt_names": ["email:alice@example.com"]}})
        check(status == 409 and b"Revoke them first" in content, f"alice as admin: {status} {content[:300]!r}")
        # the Common Name of her certificate isn't an identity
        inv = self.https.json("POST", "/api/invitations/admin", cert=self.adm, body={
            "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "", "subject_alt_names": ["dns:alice"]}})
        check(self.https.request("GET", "/api/admins", cert=self.alice)[0] == 403, "alice's Common Name must not make her an administrator")
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout
        check("Name 'alice'" in out, out)
        self.https.json("DELETE", f"/api/invitations/{inv['id']}", cert=self.adm, expect=204)
        bob_invitation = {"subject_mode": "DEFAULT",
                          "req_default": {"subject_common_name": "bob", "subject_alt_names": ["dns:bob"]}}
        inv = self.https.json("POST", "/api/invitations/admin", cert=self.adm, body=bob_invitation)
        self.bob = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "bob", "/CN=bob", "DNS:bob")
        check(self.https.request("GET", "/api/admins", cert=self.bob)[0] == 200, "bob must be an administrator")
        self.https.json("DELETE", "/api/admins/bob", cert=self.adm, expect=204)
        status, content, _ = self.https.request("GET", "/api/admins", cert=self.bob)
        check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"removed admin: {status} {content[:200]!r}")
        # inviting the name again doesn't bring the old certificate back
        pending = self.https.json("POST", "/api/invitations/admin", cert=self.adm, body=bob_invitation)
        check(self.https.request("GET", "/api/admins", cert=self.bob)[0] == 401, "bob's old certificate must stay revoked")

        def identities() -> list[str]:
            return sorted(a["identity"] for a in self.https.json("GET", "/api/admins", cert=self.adm)["admins"])

        # an identity without a valid certificate doesn't make the only working administrator removable
        check(identities() == ["bob", "tinyadmin"], f"administrators: {identities()}")
        status, content, _ = self.https.request("DELETE", "/api/admins/tinyadmin", cert=self.adm)
        check(status == 400 and b"LAST_ADMIN" in content, f"last working admin: {status} {content[:200]!r}")
        check(self.https.request("GET", "/api/admins", cert=self.adm)[0] == 200, "tinyadmin must still work")
        # deleting the invitation that nobody redeemed takes its identity with it
        self.https.json("DELETE", f"/api/invitations/{pending['id']}", cert=self.adm, expect=204)
        check(identities() == ["tinyadmin"], f"administrators after deleting the invitation: {identities()}")
        self.https.json("DELETE", "/api/admins/tinyadmin", cert=self.adm, expect=400)

        # removing an administrator takes the invitations with their name along
        old = [self.https.json("POST", "/api/invitations/admin", cert=self.adm, body=body)["redeem_code"] for body in (
            bob_invitation, {**bob_invitation, "req_default": {"subject_common_name": "bob2",
                                                               "subject_alt_names": ["dns:bob"]}})]
        self.https.json("DELETE", "/api/admins/bob", cert=self.adm, expect=204)
        check(identities() == ["tinyadmin"], f"administrators after removing bob: {identities()}")
        pending = self.https.json("POST", "/api/invitations/admin", cert=self.adm, body=bob_invitation)
        for code in old:
            self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": code}, expect=403)
        self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": pending["redeem_code"]})
        self.https.json("DELETE", f"/api/invitations/{pending['id']}", cert=self.adm, expect=204)

    @step("only provisioners allowed for it sign in")
    def provisioners_allowed_to_sign_in(self) -> None:
        def allowed() -> dict:
            return {p["name"]: p["allows_sign_in"] for p in self.https.json("GET", "/api/provisioners", cert=self.adm)["provisioners"]}

        def impostor(name: str) -> tuple[str, str]:
            """An administrator's name in a certificate made with the password of the provisioner "admin"."""
            pem = self.dc("exec", "-T", "ca", "sh", "-c", ISSUE_WITH_ADMIN + " >&2 && cat /tmp/x.crt /tmp/x.key", "sh", "tinyadmin").stdout
            path = os.path.join(self.workdir, f"{name}.pem")
            open(path, "w").write(pem)
            return path, path

        def me(cert) -> tuple[int, str]:
            status, content, _ = self.https.request("GET", "/api/admins", cert=cert)
            return status, json.loads(content).get("error", {}).get("code", "")

        def allow(name: str, value: bool, expect: int = 204):
            return self.https.json("PUT", f"/api/provisioners/{name}/sign-in", cert=self.adm, body={"allowed": value}, expect=expect)

        self.https.json("POST", "/api/provisioners", cert=self.adm, expect=201, body=self.admin_jwk)
        check(allowed() == {"tinypki": True, "admin": False, "collaborators": False, "p384": False}, f"allowed: {allowed()}")
        first = impostor("impostor1")
        check(me(first) == (401, "CLIENT_CERT_FOREIGN_PROVISIONER"), f"registered provisioner: {me(first)}")
        check(allow("tinypki", False, 409)["error"]["code"] == "LAST_SIGN_IN_PROVISIONER", "last one")
        p384_blueprint = {"provisioner_name": "p384", "subject_mode": "SIMPLE_DNS", "grants_role": "ADMIN"}
        error = self.https.json("PUT", "/api/blueprints/p384", cert=self.adm, expect=400, body=p384_blueprint)["error"]
        check(error["code"] == "PROVISIONER_WITHOUT_SIGN_IN", f"blueprint for administrators: {error}")
        # also when the permission is taken back later
        allow("p384", True)
        self.https.json("PUT", "/api/blueprints/p384", cert=self.adm, body=p384_blueprint)
        allow("p384", False)
        error = self.https.json("POST", "/api/invitations/p384", cert=self.adm, expect=400, body={
            "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "p384admin.lan"}})["error"]["message"]
        check("can't sign in to TinyPKI" in error, f"administrator invitation: {error}")

        # allowing it must not turn certificates that exist into administrator certificates
        error = allow("admin", True, 409)["error"]
        check(serial_of(first[0]) in error["message"], f"existing certificates: {error}")
        self.https.json("POST", "/api/x509/revoke", cert=self.adm, body={"serial_no": serial_of(first[0]), "reason": "superseded"})
        allow("admin", True)
        second = impostor("impostor2")
        check(me(second)[0] == 200, f"allowed provisioner: {me(second)}")
        allow("admin", False)
        check(me(second) == (401, "CLIENT_CERT_FOREIGN_PROVISIONER"), f"forbidden again: {me(second)}")
        allow("no-such", True, 404)

        # from the command line, for when nobody can sign in: only warns
        out = self.dc("exec", "-T", "webapp", "python3", "-m", "app.cli", "allow-sign-in", "admin").stdout
        check("WARNING" in out and serial_of(second[0]) in out and me(second)[0] == 200, f"allow-sign-in: {out}")

        allow("admin", False)
        check(allowed() == {"tinypki": True, "admin": False, "collaborators": False, "p384": False}, f"allowed at the end: {allowed()}")
        self.https.json("DELETE", "/api/provisioners/admin", cert=self.adm, expect=204)
        self.https.json("POST", "/api/x509/revoke", cert=self.adm, body={"serial_no": serial_of(second[0]), "reason": "superseded"})

    @step("CRL, verified with openssl")
    def crl(self) -> None:
        # by the webapp in one piece, which has a length, and not line by line
        sizes = self.dc("exec", "-T", "webapp", "python3", "-c", "import urllib.request\n"
                        f"for name in ('{self.crl_path.removeprefix('/public/api/')}', 'roots.pem', 'intermediates.pem'):\n"
                        "    r = urllib.request.urlopen(f'http://127.0.0.1:8080/public/api/{name}')\n"
                        "    print(r.headers['Content-Length'] == str(len(r.read())))").stdout.split()
        check(sizes == ["True"] * 3, f"answers of the webapp with a length: {sizes}")
        status, crl_der, headers = self.https.request("GET", self.crl_path)
        check(status == 200, f"CRL: HTTP {status}")
        crl = os.path.join(self.workdir, "crl.pem")
        der = os.path.join(self.workdir, "crl.der")
        open(der, "wb").write(crl_der)
        openssl("crl", "-inform", "der", "-in", der, "-out", crl)
        status, inter, _ = self.https.request("GET", "/public/api/intermediates.pem")
        inter_file = os.path.join(self.workdir, "intermediates.pem")
        open(inter_file, "wb").write(inter)

        def verify(cert):
            return run(["openssl", "verify", "-CAfile", self.https.cafile, "-untrusted", inter_file, "-crl_check",
                        "-CRLfile", crl, cert], check_rc=False)

        check(verify(self.adm[0]).returncode == 0, f"valid cert: {verify(self.adm[0]).stdout}")

        # reasons are CRLReason codes: privilegeWithdrawn (bob was removed) is 9 and aACompromise 10, not 8,
        # which would be removeFromCRL and leave the certificate valid
        self.https.json("POST", "/api/x509/revoke", cert=self.adm,
                        body={"serial_no": serial_of(self.alice[0]), "reason": "aACompromise"})

        def crl_text() -> str:
            open(der, "wb").write(self.https.request("GET", self.crl_path)[1])
            openssl("crl", "-inform", "der", "-in", der, "-out", crl)
            return openssl("crl", "-in", crl, "-noout", "-text")

        wait_until(lambda: all(reason in crl_text() for reason in ("Privilege Withdrawn", "AA Compromise")),
                   "the CRL to list the new revocations with their reasons", timeout=60)
        for name, cert in (("bob", self.bob[0]), ("alice", self.alice[0])):
            refused = verify(cert)
            check(refused.returncode != 0 and "revoked" in (refused.stdout + refused.stderr),
                  f"{name}: {refused.stdout}")
        revoked = verify(self.adm2[0])
        check(revoked.returncode != 0 and "revoked" in (revoked.stdout + revoked.stderr), revoked.stdout)

    @step("the cache of Step CA's public endpoints can be turned off")
    def public_cache_off(self) -> None:
        probe = ("import asyncio\n"
                 "from app.internal.cached_upstream import cached_upstream_request as get\n"
                 "async def main(): print((await get('/1.0/crl')).time_generated != (await get('/1.0/crl')).time_generated)\n"
                 "asyncio.run(main())")
        for interval, fresh in (("0", "True"), ("10", "False")):
            out = self.dc("exec", "-T", "-e", f"PUBLIC_PROXY_CACHE_INTERVAL={interval}", "webapp", "python3", "-c", probe)
            check(out.stdout.split()[-1] == fresh, f"cache interval {interval}: {out.stdout}")

    @step("Step CA or its database is unavailable")
    def step_ca_unavailable(self) -> None:
        inv = self.https.json("POST", "/api/invitations/users", cert=self.adm, body={
            "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "frank", "subject_alt_names": ["dns:frank"]}})
        frank = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "frank", "/CN=frank", "DNS:frank")
        revoke = {"serial_no": serial_of(frank[0]), "reason": "superseded"}
        self.dc("stop", "-t", "3", "ca")
        error = self.https.json("POST", "/api/x509/revoke", cert=self.adm, body=revoke, expect=502)["error"]
        check(error["code"] == "STEPCA_ERROR" and "unable to reach Step CA" in error["message"], f"{error}")
        self.dc("start", "ca")

        # revocations can't be read: nobody signs in, until they can be again
        grant = ("exec", "-T", "db", "psql", "-q", "-U", "postgres", "stepca", "-c")
        self.dc(*grant, "REVOKE SELECT ON revoked_x509_certs FROM tinypki")
        wait_until(lambda: self.https.request("GET", "/api/me", cert=self.adm)[0] == 503, "sign-in to be refused", timeout=60)
        check(self.https.json("GET", "/api/me", cert=self.adm, expect=503)["error"]["code"] == "INDEX_STALE", "stale index")
        self.dc(*grant, "GRANT SELECT ON revoked_x509_certs TO tinypki")
        wait_until(lambda: self.https.request("GET", "/api/me", cert=self.adm)[0] == 200, "sign-in to work again", timeout=30)
        wait_until(lambda: self.https.request("POST", "/api/x509/revoke", cert=self.adm, body=revoke)[0] == 200,
                   "Step CA to revoke again", timeout=60)

    @step("doctor")
    def doctor(self) -> None:
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
        check(out.returncode == 0, out.stdout + out.stderr)

    @step("the webapp doesn't start when Step CA has another root")
    def another_root(self) -> None:
        out = self.dc("run", "--rm", "-T", "-e", f"STEPCA_FINGERPRINT={'ab' * 32}", "webapp", check_rc=False, timeout=60)
        check(out.returncode != 0 and "set STEPCA_FINGERPRINT to the" in out.stdout + out.stderr, (out.stdout + out.stderr)[-2000:])

    @step("backup, down -v, restore")
    def backup_and_restore(self) -> None:
        out = self.dc("--profile", "tools", "run", "--rm", "backup").stdout
        name = re.search(r"(tinypki-\d{8}T\d{6}Z\.tar)", out).group(1)
        check(os.stat(os.path.join(self.backups, name)).st_uid == os.getuid(), "backup must belong to the user")
        refused = self.dc("--profile", "tools", "run", "--rm", "restore", name, check_rc=False)
        check(refused.returncode != 0 and "must be empty" in refused.stdout, "restore must refuse")

        self.dc("down", "-v")
        self.dc("--profile", "tools", "run", "--rm", "restore", name)
        self.dc("up", "-d", "--wait", timeout=900)
        check("already bootstrapped" in self.dc.logs("bootstrap"), "bootstrap must be skipped after restore")
        self.https.wait_ready("TinyPKI after restore")
        check(self.https.request("GET", "/api/admins", cert=self.adm)[0] == 200, "administrator certificate after restore")
        status, content, _ = self.https.request("GET", "/api/admins", cert=self.adm2)
        check(status == 401, f"revoked certificate after restore: {status}")
        invitations = self.https.json("GET", "/api/invitations", cert=self.adm)["invitations"]
        check(any(i["subject_common_name"] == "alice" for i in invitations), "invitations after restore")

    @step("a flood from one address leaves the portal to others")
    def flood_from_one_address(self) -> None:
        with ThreadPoolExecutor(1) as pool:
            flood = pool.submit(self.dc, "exec", "-T", "-w", "/webapp", "webapp", "python3", "-c", FLOOD, "5", "10.1.2.3", timeout=120)
            statuses = []
            while not flood.done() and len(statuses) < 60:
                statuses.append(self.https.request("GET", "/public/api/redeem/providers")[0])
                time.sleep(0.1)
            self.flood_answers = json.loads(flood.result().stdout)
        check(len(statuses) > 10 and set(statuses) == {200}, f"another address during the flood: {statuses}")
        check(self.flood_answers["429"] > 500, f"answers to the flood: {self.flood_answers}")

    @step("a flood doesn't fill the log, and what was done before is remembered")
    def flood_and_the_log(self) -> None:
        def audited(event: str) -> list[dict]:
            lines = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "audit").stdout.splitlines()
            return [e for e in map(json.loads, lines) if e["event"] == event]

        time.sleep(1)
        lines = [line for line in self.dc.logs("webapp").splitlines() if "10.1.2.3" in line or "redeem/session" in line]
        check(0 < len(lines) < 400, f"{len(lines)} lines about {self.flood_answers}")
        for _ in range(5):
            self.https.request("GET", "/public/healthz")
        check("/public/healthz" not in self.dc.logs("webapp"), "health checks aren't logged")
        wait_until(lambda: "weren't logged one by one" in self.dc.logs("webapp"), "the summary", timeout=90)
        revoked = audited("Certificate revoked")
        check(revoked and all(e["by"] == "tinyadmin" and e["serial_no"] for e in revoked), f"from before the restore: {revoked}")
        check(any(e["path"] == "/api/x509/revoke" and e["status"] == 200 and e["client"] and e["request_id"] == revoked[-1]["request_id"]
                  for e in audited("Panel request")), "the request")
        check(audited("Invitation created") and audited("Panel used"), "events")

    @step("redeeming is rate limited")
    def rate_limit(self) -> None:
        statuses = [self.https.request("POST", "/public/api/redeem/init", body={"redeem_code": "AAAA-AAAA-AAAA-AAAA-AAAA"})[0]
                    for _ in range(40)]
        check(statuses[0] == 403 and statuses[-1] == 429 and set(statuses) == {403, 429}, f"rate limit: {statuses}")
        check(self.https.request("GET", "/public/healthz")[0] == 200, "other endpoints aren't limited")
        # counted in several threads, with more addresses than it remembers
        out = self.dc("exec", "-T", "webapp", "python3", "-c", """
import sys
from concurrent.futures import ThreadPoolExecutor
from app.internal import rate_limit
rate_limit.MAX_TRACKED = 500
sys.setswitchinterval(1e-6)
limit = rate_limit.RateLimit(5)
def count(thread):
    return sum(limit.allow(f"10.{thread}.{i >> 8 & 255}.{i & 255}") for i in range(20000))
with ThreadPoolExecutor(8) as pool:
    print("allowed", sum(pool.map(count, range(8))))
""", check_rc=False)
        check("allowed 160000" in out.stdout, f"many addresses at once: {out.stdout[-300:]} {out.stderr[-300:]}")
