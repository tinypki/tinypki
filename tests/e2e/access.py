"""
A bundle with its own CA name whose Caddy uses TINYPKI_PUBLIC_ACME (Step CA's ACME stands in for a public one); ACME published
at the panel's address; certificates without access to the panel; operators; identity providers, self-service, one-time codes
and blocked accounts, against mock_services.py.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import time
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from browser import Browser, at_once
from common import (ACCESS_ADMIN_HOST, ACCESS_ADMIN_PORT, ACCESS_HOST, ACCESS_HTTPS_PORT, ACCESS_HTTP_PORT, ACCESS_PROJECT,
                    ACCESS_SERVICES_PORT, ACCESS_STEPCA_HOST, ACCESS_STEPCA_PORT, ACME_CLIENT, ACME_CLIENT_HOST,
                    ACME_CLIENT_PORT, CADDY_IMAGE, Certificate, ECHO, FLOOD, Http, MOCK, MOCK_HOST, MOCK_PORT, ROOT,
                    SERVICE_HOST, SERVICE_TLS_HOST, Scenario, TinyPKI, VERSION, check, check_gateway, invitation_code, log,
                    new_csr, no_answer, openssl, redeem_client_side, redirected, run, serial_of, server_cert, step, wait_until)

MOCK_URL = f"https://{MOCK_HOST}:{MOCK_PORT}"
GITHUB = {"kind": "OAUTH2", "client_id": "tinypki", "client_secret": "e2e:secret/+", "scopes": "read:user",
          "authorization_url": f"{MOCK_URL}/github/authorize", "token_url": f"{MOCK_URL}/github/token",
          "data_urls": {n: f"{MOCK_URL}/github/api/{n}" for n in ("user", "emails", "orgs")},
          "mapping": {"id": "user.id", "username": "user.login", "email": "emails[?primary].email | [0]",
                      "email_verified": "emails[?primary].verified | [0]", "groups": "orgs[].id"}}
# organizations at GitHub
ORGS = {"staff": 101, "other": 102}
OIDC = {"kind": "OIDC", "client_id": "tinypki", "client_secret": "e2e:secret/+", "scopes": "openid email",
        "issuer": f"{MOCK_URL}/oidc", "mapping": {"username": "preferred_username", "email": "email",
                                                  "email_verified": "email_verified", "department": "org.department"}}
SWITCHES = ("DISABLE_INVITATIONS", "DISABLE_SELF_SERVICE", "DISABLE_GATEWAY", "REQUIRE_CODE")

_OVERRIDE = f"""
services:
  webapp:
    environment:
      TINYPKI_TWILIO_API_URL: https://{MOCK_HOST}:{MOCK_PORT}
      TINYPKI_REDEEM_RATE_LIMIT: "1000"
      TINYPKI_EXPIRY_CHECK_INTERVAL: "2"
  ca:
    networks:
      default:
        aliases: [{ACCESS_STEPCA_HOST}]
  caddy-portal:
    environment:
      # Step CA's ACME server plays a public one, which the system would trust
      SSL_CERT_FILE: /run/tinypki/portal/root.pem
    networks: [edge, extranet, default]
  # the "public" CA checks the hostnames here, as over the Internet
  caddy-http:
    networks:
      edge: {{}}
      default:
        aliases: [{ACCESS_HOST}, {SERVICE_HOST}]
  gateway:
    environment:
      SSL_CERT_FILE: /run/tinypki/gateway/root.pem
    networks: [edge, gateway-dmz, default]
"""


def code_of(response: dict) -> str:
    return response["error"]["code"]


def refused(response: dict, reason: str = "FEATURE_DISABLED") -> None:
    check(code_of(response) == reason, f"expected {reason}: {response}")


# --- people at the identity providers ---

def gh_user(id_: int, login: str, *orgs: str, verified: bool = True) -> dict:
    return {"user": {"id": id_, "login": login}, "orgs": [{"login": o, "id": ORGS[o]} for o in orgs],
            "emails": [{"email": "old@e2e.test", "primary": False, "verified": True},
                       {"email": f"{login}@e2e.test", "primary": True, "verified": verified}]}


def employee(n: int) -> dict:
    return {"sub": f"sw-{n}", "claims": {"preferred_username": f"sw{n}"},
            "userinfo": {"email": f"sw{n}@e2e.test", "email_verified": True}}


# --- invitations ---

def to_email(address: str) -> dict:
    return {"subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": address}}


def named(name: str) -> dict:
    return {"subject_mode": "DEFAULT", "req_default": {"subject_common_name": name, "subject_alt_names": [f"dns:{name}"]}}


class Access(Scenario):
    # what steps leave for later ones
    root: str  # the file with Step CA's root certificate
    adm: Certificate  # tinyadmin, the first administrator
    olga: Certificate  # an operator
    blueprint: dict  # settings that most blueprints here have in common
    members: dict  # self-service for an organization on GitHub
    ann: dict  # a user of GitHub, in that organization
    ann_cert: Certificate
    zoe: dict  # a user of the OpenID Connect provider
    zoe_cert: Certificate
    eve: Certificate  # with an account, by invitation
    plain: dict  # settings of the first service, which gets who its users are
    tls: dict  # settings of another one, with TLS behind the reverse proxy too
    service: Http
    tls_service: Http
    janusz: Certificate  # of the staff
    grazyna: Certificate  # of the staff, with letters outside of ASCII in the Common Name
    partner: Certificate  # from another provisioner, with an O and OU
    mallory: Certificate  # with somebody else's address as the Common Name
    hub: dict  # a blueprint for self-service with OAuth 2.0

    late: Browser  # signed in with OAuth 2.0 before it was turned off
    token: dict  # that browser's, with which it could have collected a certificate
    by_hub: dict  # an invitation that needs signing in with OAuth 2.0

    def __init__(self, args, workdir: str):
        os.chmod(workdir, 0o755)
        self.files_dir = os.path.join(workdir, "mock")
        os.makedirs(self.files_dir)
        shutil.copy(os.path.join(ROOT, "tests", "e2e", "mock_services.py"), self.files_dir)
        super().__init__(args, workdir, ACCESS_PROJECT, {
            "TINYPKI_HOSTNAME": ACCESS_HOST, "TINYPKI_PORTAL_PORT": str(ACCESS_HTTPS_PORT),
            "TINYPKI_HTTP_PORT": str(ACCESS_HTTP_PORT), "STEPCA_PORT": str(ACCESS_STEPCA_PORT), "STEPCA_HOSTNAME": ACCESS_STEPCA_HOST,
            "TINYPKI_CA_NAME": "E2E Works",
            "TINYPKI_ADMIN_HOSTNAME": ACCESS_ADMIN_HOST, "TINYPKI_ADMIN_PORT": str(ACCESS_ADMIN_PORT),
            "TINYPKI_SERVICES_PORT": str(ACCESS_SERVICES_PORT), "TINYPKI_SERVICES_HSTS": "True", "TINYPKI_IPV6": "true",
            "TINYPKI_PUBLIC_ACME": "https://ca:9000/acme/public/directory", "TINYPKI_PUBLIC_ACME_EMAIL": "pki@e2e.test",
            "TINYPKI_ENABLE_OIDC": "true", "TINYPKI_ENABLE_OAUTH": "true",
            "TINYPKI_SMTP_HOST": MOCK_HOST, "TINYPKI_SMTP_USERNAME": "mailer", "TINYPKI_SMTP_PASSWORD": "e2e-smtp",
            "TINYPKI_SMTP_FROM": "pki@e2e.test", "TINYPKI_TWILIO_ACCOUNT_SID": "AC" + "0" * 32,
            "TINYPKI_TWILIO_AUTH_TOKEN": "e2e-twilio-token", "TINYPKI_TWILIO_FROM": "+15005550006"}, override=_OVERRIDE)
        self.https = TinyPKI(f"https://{ACCESS_HOST}:{ACCESS_HTTPS_PORT}", f"https://{ACCESS_ADMIN_HOST}:{ACCESS_ADMIN_PORT}")

    def show_logs(self) -> None:
        log(run(["docker", "logs", MOCK], check_rc=False).stderr[-2000:])
        for name in ("gateway", "caddy-portal", "caddy-http", "portal-dmz", "gateway-dmz"):
            log(self.dc.logs(name)[-1500:])
        log(self.dc.logs("webapp")[-5000:])

    def clean_up(self) -> None:
        run(["docker", "rm", "-f", MOCK, ACME_CLIENT, ECHO], check_rc=False)
        super().clean_up()

    def admin(self, method: str, path: str, expect: int = 200, cert: Certificate | None = None, **body):
        """The API, as the administrator or with another certificate."""
        return self.https.json(method, f"/api/{path}", cert=cert or self.adm, expect=expect, **({"body": body} if body else {}))

    def invite(self, blueprint: str, cert: Certificate | None = None, expect: int = 200, **body):
        return self.admin("POST", f"invitations/{blueprint}", expect, cert, **body)

    @step("name of the CA, Caddy's certificate from TINYPKI_PUBLIC_ACME")
    def ca_name_and_public_acme(self) -> None:
        self.dc("up", "-d", "--wait", "caddy-admin", timeout=1800)
        self.dc("exec", "-T", "ca", "step", "ca", "provisioner", "add", "public", "--type", "ACME", "--admin-subject", "step",
                "--admin-provisioner", "admin", "--admin-password-file", "/run/secrets/ca/password",
                "--ca-url", "https://localhost:9000", "--root", "/home/step/certs/root_ca.crt")
        self.dc("up", "-d", "--wait", timeout=300)
        self.root = os.path.join(self.workdir, "access-root.pem")
        open(self.root, "w").write(self.dc("exec", "-T", "ca", "cat", "/home/step/certs/root_ca.crt").stdout)
        subject = openssl("x509", "-in", self.root, "-noout", "-subject", "-nameopt", "RFC2253")
        check("CN=E2E Works Root CA" in subject and "O=E2E Works" in subject, f"root: {subject}")
        self.https.cafile = self.root
        self.https.wait_ready("Caddy (certificate via ACME)")
        issuer = openssl("x509", "-noout", "-issuer", input=server_cert(ACCESS_HTTPS_PORT, ACCESS_HOST))
        check("E2E Works Intermediate CA" in issuer, f"Caddy's certificate: {issuer}")
        self.adm = redeem_client_side(self.https, self.workdir, invitation_code(self.dc.logs("bootstrap")), "access-adm", "/CN=tinyadmin",
                                      "DNS:tinyadmin")
        me = self.https.json("GET", "/api/me", cert=self.adm)
        check(me["role"] == "ADMIN", f"administrator: {me}")

    @step("servers obtain certificates from Step CA with ACME")
    def acme_for_servers(self) -> None:
        # what the panel shows is an address of Step CA itself, whose certificate has the name from STEPCA_HOSTNAME
        step_ca = Http(f"https://{ACCESS_STEPCA_HOST}:{ACCESS_STEPCA_PORT}", self.root)
        check(step_ca.request("GET", "/acme/servers/directory")[0] == 404, "there is no such provisioner yet")
        created = self.admin("POST", "step-ca/provisioners", 201, name="servers", type="ACME", acme={"challenges": ["HTTP_01"]})
        base = f"{step_ca.base}/acme/servers"
        check(created["acme_directory"] == f"{base}/directory", f"address in the panel: {created['acme_directory']}")
        directory = step_ca.json("GET", "/acme/servers/directory")
        check(directory["newOrder"] == f"{base}/new-order", f"addresses for clients, with the port: {directory}")
        # nowhere else
        status, content, _ = Http(self.https.base, self.root).request("GET", "/acme/servers/directory")
        check(b"newOrder" not in content, f"ACME isn't on the extranet: {status} {content[:200]!r}")
        check(no_answer(self.https.panel, "/acme/servers/directory"), "nor at the panel's address")

        # another Caddy plays the server; both it and Step CA have to reach the other one
        client = os.path.join(self.files_dir, "acme-client")
        open(client, "w").write(f"""{{
                acme_ca https://{ACCESS_STEPCA_HOST}:9000/acme/servers/directory
                acme_ca_root /root.pem
            }}
            {ACME_CLIENT_HOST} {{
                respond "hello"
            }}""")
        os.chmod(client, 0o644)
        os.chmod(self.root, 0o644)
        run(["docker", "run", "-d", "--name", ACME_CLIENT, "--network", f"{ACCESS_PROJECT}_default",
             "--network-alias", ACME_CLIENT_HOST, "-p", f"127.0.0.1:{ACME_CLIENT_PORT}:443", "-v", f"{self.root}:/root.pem:ro",
             "-v", f"{client}:/etc/caddy/Caddyfile:ro", CADDY_IMAGE])
        server = Http(f"https://{ACME_CLIENT_HOST}:{ACME_CLIENT_PORT}", self.root)
        wait_until(lambda: server.request("GET", "/")[1] == b"hello", "the server's certificate", timeout=60)
        # Step CA writes down the provisioner after the certificate
        certs = wait_until(lambda: (lambda found: found if found and all(c["provisioner_name"] for c in found) else None)(
                               self.admin("GET", f"x509/certs?search={ACME_CLIENT_HOST}")["result"]["data"]),
                           "the certificate to be indexed", timeout=30)
        check([c["provisioner_name"] for c in certs] == ["servers"], f"the server's certificate: {certs}")

    @step("start the identity providers, SMTP and Twilio")
    def start_mock_services(self) -> None:
        self.dc("exec", "-T", "ca", "sh", "-c", f"step ca certificate {MOCK_HOST} /tmp/m.crt /tmp/m.key --provisioner admin "
                "--provisioner-password-file /run/secrets/ca/password --ca-url https://localhost:9000 "
                "--root /home/step/certs/root_ca.crt")
        for source, name in (("m.crt", "cert.pem"), ("m.key", "key.pem")):
            path = os.path.join(self.files_dir, name)
            open(path, "w").write(self.dc("exec", "-T", "ca", "cat", f"/tmp/{source}").stdout)
            os.chmod(path, 0o644)
        run(["docker", "run", "-d", "--name", MOCK, "--network", f"{ACCESS_PROJECT}_default", "--network-alias", MOCK_HOST,
             "-p", f"127.0.0.1:{MOCK_PORT}:{MOCK_PORT}", "-v", f"{self.files_dir}:/mock:ro",
             f"ghcr.io/tinypki/tinypki:{VERSION}", "python3", "/mock/mock_services.py", MOCK_HOST, str(MOCK_PORT), "/mock"])
        wait_until(lambda: Http(MOCK_URL, self.https.cafile).request("GET", "/oidc/jwks")[0] == 200, "the mock services", timeout=30)

    @step("identity providers are configured and tested")
    def identity_providers(self) -> None:
        self.admin("POST", "identity-providers", 201, name="GitHub", **GITHUB)
        check(code_of(self.admin("POST", "identity-providers", 409, name="GitHub", **GITHUB)) == "IDENTITY_PROVIDER_EXISTS", "409")
        for wrong in ({"token_url": "http://x.test/"}, {"mapping": {"username": "user.login"}}, {"issuer": "https://x.test"},
                      {"mapping": {"id": "user.["}}, {"mapping": {"id": "user.id", "No Spaces": "x"}}):
            self.admin("POST", "identity-providers", 422, name="x", **{**GITHUB, **wrong})
        for wrong in ({"mapping": {"id": "sub"}}, {"scopes": "email"}, {"issuer": None}):
            self.admin("POST", "identity-providers", 422, name="x", **{**OIDC, **wrong})
        self.admin("POST", "identity-providers", 201, name="Work / SSO", **{**OIDC, "client_secret": "wrong"})
        providers = self.admin("GET", "identity-providers")
        check(providers["redirect_uri"] == f"{self.https.base}/public/api/redeem/callback", f"{providers}")
        check("e2e:secret" not in json.dumps(providers) and "client_secret" not in json.dumps(providers), "secret exposed")

        def test_provider(browser: Browser, user: dict, name: str = "Work / SSO") -> dict:
            url = browser.json("POST", f"/api/identity-providers/{urllib.parse.quote(name, safe='')}/test", cert=self.adm)["url"]
            callback = browser.to_provider(user, url)
            status, _, headers = browser.request("GET", callback)
            # the provider only knows the extranet's address, which sends the administrator back to the panel
            check(status == 303 and headers["Location"].startswith(f"{self.https.panel.base}/api/"), f"callback: {status} {headers}")
            status, _, headers = browser.request("GET", headers["Location"].removeprefix(self.https.panel.base), cert=self.adm)
            check(headers["Location"] == "/identity-providers?tested", f"back from the test: {status} {headers}")
            # nobody else learns the panel's address: neither with an answer that has been used, nor with one that is made up
            for state in (urllib.parse.parse_qs(urllib.parse.urlsplit(callback).query)["state"][0], "test." + "a" * 43):
                check(state.startswith("test."), state)
                headers = self.https.request("GET", f"/public/api/redeem/callback?code=x&state={state}")[2]
                check(headers["Location"] == "/access?sign-in=expired", f"an answer to no test: {headers}")
            return browser.json("GET", "/api/identity-provider-test", cert=self.adm)

        self.zoe = {"sub": "z-1", "claims": {"preferred_username": "zoe", "org": {"department": "IT"}},
                    "userinfo": {"email": "Zoe@e2e.test", "email_verified": False}}
        browser = Browser(self.https)
        result = test_provider(browser, self.zoe)
        check("invalid_client" in result["error"] and result["profile"] is None, f"wrong secret: {result}")
        path = "identity-providers/Work%20%2F%20SSO"
        self.admin("PUT", path, **OIDC)
        self.admin("PUT", path, **{**OIDC, "client_secret": None})  # keeps it
        result = test_provider(browser, self.zoe)
        check(result["error"] is None and result["data"]["email"] == "Zoe@e2e.test", f"{result}")
        check({k: result["profile"][k] for k in ("id", "username", "email", "email_verified", "custom")}
              == {"id": "z-1", "username": "zoe", "email": "zoe@e2e.test", "email_verified": False,
                  "custom": {"department": ["IT"]}}, f"{result['profile']}")
        check("another provider" in test_provider(browser, {**self.zoe, "iss": "https://evil.test"})["error"], "issuer")
        check("invalid" in test_provider(browser, {**self.zoe, "forged": True})["error"], "signature")
        check("another sign-in" in test_provider(browser, {**self.zoe, "claims": {"nonce": "x"}})["error"], "nonce")
        check("access_denied" in test_provider(browser, {"deny": True})["error"], "denied")
        # like a GitHub App in an organization: no scopes, and 404 for those who aren't members
        app = {**GITHUB, "scopes": "", "data_urls": {n: f"{MOCK_URL}/github/api/{n}" for n in ("user", "emails", "membership")},
               "mapping": {**GITHUB["mapping"], "groups": "[membership][?state=='active'].organization.id"}}
        self.admin("POST", "identity-providers", 201, name="GitHub App", **app)
        check("scope" not in browser.json("POST", "/api/identity-providers/GitHub%20App/test", cert=self.adm)["url"], "empty scope")
        for state, groups in (("active", ["101"]), ("pending", []), (None, [])):
            user = gh_user(7, "gus")
            if state:
                user["membership"] = {"state": state, "organization": {"login": "staff", "id": ORGS["staff"]}}
            result = test_provider(browser, user, "GitHub App")
            check(result["error"] is None and result["profile"]["groups"] == groups, f"membership {state}: {result}")
        user.pop("user")
        check("user's id" in test_provider(browser, user, "GitHub App")["error"], "no user data")
        self.admin("DELETE", "identity-providers/GitHub%20App", 204)
        # a test never leads to a certificate
        check(browser.redeem("GET", "session") == {**browser.redeem("GET", "session"), "active": False}, "test session")
        browser.redeem("POST", "start", 403)
        check(browser.redeem("GET", "providers") == {"providers": [], "invitations": True}, "no self-service yet")
        Browser(self.https).json("GET", "/public/api/redeem/sign-in?provider=GitHub", expect=404)

    @step("blueprints for self-service and for operators")
    def blueprints(self) -> None:
        self.blueprint = {"provisioner_name": "tinypki", "not_after": "30d", "subject_mode": "DEFAULT"}
        self.members = {"provider": "GitHub", "common_name": "{username}", "subject_alt_names": ["email:{email}"],
                        "conditions": [{"attribute": "groups", "values": [str(ORGS["staff"]), "103"]}], "max_certificates": 2}
        for wrong, expect in (({"self_service": self.members, "grants_role": "OPERATOR"}, 422),
                              ({"available_to_operators": True, "grants_role": "OPERATOR"}, 422),
                              ({"self_service": {**self.members, "common_name": "everybody"}}, 422),
                              ({"self_service": {**self.members, "subject_alt_names": []}}, 422),
                              ({"self_service": {**self.members, "subject_alt_names": ["email:{username}@x.test"]}}, 422),
                              ({"self_service": {**self.members, "provider": "missing"}}, 400),
                              ({"self_service": {**self.members, "conditions": [{"attribute": "team", "values": ["x"]}]}}, 400)):
            self.admin("POST", "blueprints", expect, name="x", **self.blueprint, **wrong)
        self.admin("POST", "blueprints", 201, name="members", **self.blueprint, self_service=self.members)
        self.admin("POST", "blueprints", 201, name="it", **self.blueprint, self_service={
            "provider": "Work / SSO", "subject_alt_names": ["email:{email}"],
            "conditions": [{"attribute": "department", "values": ["IT"]},
                           {"attribute": "email", "operator": "EMAIL_DOMAIN", "values": ["e2e.test"]}]})
        self.admin("POST", "blueprints", 201, name="guests", **{**self.blueprint, "subject_mode": "SIMPLE_EMAIL"},
                   available_to_operators=True)
        self.admin("POST", "blueprints", 201, name="operators", **self.blueprint, grants_role="OPERATOR")
        check(Browser(self.https).redeem("GET", "providers") == {"providers": ["GitHub", "Work / SSO"], "invitations": True}, "self-service")

    @step("certificates without an invitation (OAuth 2.0)")
    def oauth_self_service(self) -> None:
        browser, self.ann = Browser(self.https), gh_user(1, "ann", "other", "staff")
        session = browser.sign_in(self.ann, "GitHub")
        check(session["account"]["username"] == "ann" and [(o["blueprint"], o["common_name"], o["subject_alt_names"],
              o["steps"], o["problem"]) for o in session["offers"]]
              == [("members", "ann", ["email:ann@e2e.test"], [], None)], f"{session}")
        self.ann_cert = browser.collect(self.workdir, "ann1", "/CN=ann", "email:ann@e2e.test", blueprint="members")
        # the certificate is valid, but isn't for the panel
        me = self.https.json("GET", "/api/me", cert=self.ann_cert)
        check((me["identity"], me["role"], me["version"]) == ("ann@e2e.test", None, None), f"{me}")
        check(self.https.request("GET", "/api/x509/certs", cert=self.ann_cert)[0] in (401, 403), "not for the panel")

        browser.collect(self.workdir, "ann2", "/CN=ann", "email:ann@e2e.test", blueprint="members")
        browser.redeem("POST", "start", 400, blueprint="members")
        check("problem" in session["offers"][0] and browser.redeem("GET", "session")["offers"][0]["problem"], "limit")
        browser.redeem("POST", "start", 403, blueprint="it")

        # a new account with the same names; panel users' names; collaborators outside of the organization
        other = Browser(self.https)
        check(other.sign_in({**self.ann, "user": {"id": 2, "login": "ann"}}, "GitHub")["offers"][0]["problem"], "taken name")
        check(code_of(other.redeem("POST", "start", 409, blueprint="members")) == "NAME_TAKEN", "taken name")
        other.sign_in(gh_user(3, "TinyAdmin", "staff"), "GitHub")
        check(code_of(other.redeem("POST", "start", 400, blueprint="members")) == "NAME_IS_ADMIN", "administrator's name")
        # invited before, without signing in: the address is confirmed, so it's the same person
        code = self.invite("guests", **to_email("moe@e2e.test"))["redeem_code"]
        self.invite("guests", **to_email("moe@e2e.test"))
        redeem_client_side(self.https, self.workdir, code, "moe-invited", "/CN=moe@e2e.test", "email:moe@e2e.test")
        moe = Browser(self.https)
        check(moe.sign_in(gh_user(6, "moe", "staff"), "GitHub")["offers"][0]["problem"] is None, "from an invitation to self-service")
        own = moe.collect(self.workdir, "moe", "/CN=moe", "email:moe@e2e.test", blueprint="members")
        check(other.sign_in({**gh_user(6, "moe", "staff"), "user": {"id": 60, "login": "moe"}}, "GitHub")["offers"][0]["problem"],
              "another account's address")
        self.admin("POST", "x509/revoke", serial_no=serial_of(own[0]), reason="superseded")
        # nobody owns a common name: another ann, with another address
        other.sign_in({**gh_user(5, "ann", "staff"), "emails": [{"email": "ann5@e2e.test", "primary": True, "verified": True}]}, "GitHub")
        other.redeem("POST", "start", blueprint="members")
        check(other.sign_in(gh_user(4, "dan", "other"), "GitHub")["offers"] == [], "not a member")
        check(code_of(other.redeem("POST", "start", 403, blueprint="members")) == "NOT_ELIGIBLE", "not a member")

        # answers that don't belong to this browser's sign-in, and used ones
        location = browser.request("GET", "/public/api/redeem/sign-in?provider=GitHub")[2]["Location"]
        callback = browser.to_provider(self.ann, location)
        for victim in (Browser(self.https), other):
            check(victim.request("GET", callback)[2]["Location"] == "/access?sign-in=expired", "foreign answer")
        check(browser.request("GET", callback)[2]["Location"] == "/access", "own answer")
        check(browser.request("GET", callback)[2]["Location"] == "/access?sign-in=expired", "used answer")
        check(browser.redeem("GET", "session")["account"]["username"] == "ann", "the sign-in still counts")
        browser.redeem("DELETE", "session", 204)
        check(not browser.redeem("GET", "session")["active"], "started over")

    @step("requests at the same moment")
    def requests_at_the_same_moment(self) -> None:
        def start(b: Browser):
            return lambda: b.request("POST", "/public/api/redeem/start", body={"blueprint": "members"})

        # different accounts that would get the same name
        twins = [Browser(self.https) for _ in range(5)]  # as many as one address may have at the same time
        for number, twin in enumerate(twins):
            check(not twin.sign_in(gh_user(20 + number, "twin", "staff"), "GitHub")["offers"][0]["problem"], "a free name")
        statuses = at_once(*map(start, twins))
        check(sorted(statuses) == [200] + [409] * 4, f"one name for five accounts: {statuses}")

        # one account, which could have two certificates: only the last request counts, so it can't collect more than it may
        winner = twins[statuses.index(200)]
        with ThreadPoolExecutor(5) as pool:
            started = list(pool.map(lambda _: winner.redeem("POST", "start", blueprint="members"), range(5)))
        csr = open(new_csr(self.workdir, "twin", "/CN=somebody-else", "email:twin@e2e.test")[1]).read()
        # 400: a certificate request that doesn't fit, but the token does
        statuses = [winner.request("POST", "/public/api/redeem/client-side", body={"token": i["token"], "csr": csr})[0] for i in started]
        check(sorted(statuses) == [400] + [403] * 4, f"one certificate under way: {statuses}")

        # an answer of the provider is used once, and one code is sent
        hasty = Browser(self.https)
        hasty_user = {"sub": "h-1", "claims": {"preferred_username": "hasty", "org": {"department": "IT"}},
                      "userinfo": {"email": "hasty@e2e.test", "email_verified": False}}
        location = hasty.request("GET", "/public/api/redeem/sign-in?" + urllib.parse.urlencode({"provider": "Work / SSO"}))[2]["Location"]
        callback, answers = hasty.to_provider(hasty_user, location), []
        at_once(*[lambda: answers.append(hasty.request("GET", callback)) or answers[-1]] * 5)
        locations = sorted(headers["Location"] for _, _, headers in answers)
        check(locations == ["/access"] + ["/access?sign-in=expired"] * 4, f"one answer five times: {locations}")
        step_id = hasty.redeem("GET", "session")["offers"][0]["steps"][0]["id"]
        statuses = at_once(*[lambda: hasty.request("POST", "/public/api/redeem/send-code", body={"step": step_id})] * 5)
        check(sorted(statuses) == [204] + [429] * 4, f"one code: {statuses}")

    @step("an unverified e-mail address needs a code (OpenID Connect)")
    def oidc_unverified_address(self) -> None:
        browser = Browser(self.https)
        offer = browser.sign_in(self.zoe, "Work / SSO")["offers"][0]
        check([(s["type"], s["hint"]) for s in offer["steps"]] == [("EMAIL", "z•••@e2e.test")], f"{offer}")
        check(code_of(browser.redeem("POST", "start", 403, blueprint="it")) == "STEPS_MISSING", "without the code")
        id_ = offer["steps"][0]["id"]
        browser.redeem("POST", "send-code", 204, step=id_)
        check(code_of(browser.redeem("POST", "send-code", 429, step=id_)) == "CODE_TOO_SOON", "again at once")
        right = browser.sent_code("zoe@e2e.test")
        wrong = "000000" if right != "000000" else "000001"
        for _ in range(4):
            check(code_of(browser.redeem("POST", "verify-code", 400, step=id_, code=wrong)) == "CODE_WRONG", "wrong code")
        # somebody else who signs in with the same address can't use the code
        stranger = Browser(self.https)
        own_id = stranger.sign_in({**self.zoe, "sub": "z-2"}, "Work / SSO")["offers"][0]["steps"][0]["id"]
        check(own_id != id_, "the id would tell that it's the same address")
        check(code_of(stranger.redeem("POST", "verify-code", 404, step=id_, code=right)) == "OBJECT_NOT_FOUND", "another browser's id")
        check(code_of(stranger.redeem("POST", "verify-code", 400, step=own_id, code=right)) == "CODE_EXPIRED", "stranger")
        browser.redeem("POST", "verify-code", 204, step=id_, code=right)
        check(code_of(browser.redeem("POST", "verify-code", 404, step=id_, code=right)) == "OBJECT_NOT_FOUND", "used code")
        browser.collect(self.workdir, "zoe", "/CN=zoe@e2e.test", "email:zoe@e2e.test", blueprint="it")
        listed = [a for a in self.admin("GET", "accounts")["accounts"] if a["username"] == "zoe"]
        check([(a["blocked"], a["wrong_codes"]) for a in listed] == [(False, 0)], f"mistyped, then entered correctly: {listed}")

    @step("an e-mail address that programs read in different ways counts as none")
    def ambiguous_address(self) -> None:
        before = Browser(self.https).mock.json("GET", "/control/messages")
        for address in ("=?utf-8?q?mallory=40evil.test=2C?=x@e2e.test", "1:victim@e2e.test", "victim@e2e.test,mallory@evil.test",
                        '"mallory@evil.test"@e2e.test', "<mallory@evil.test>@e2e.test", "mallory@evil.test(x)@e2e.test", "x@e2e.test;",
                        # not those that would become another address: a Kelvin sign in lower case, an invisible character
                        "\u212aate@e2e.test", "kate\u200b@e2e.test", "kate@e2e.test\u200b"):
            session = Browser(self.https).sign_in({**self.zoe, "sub": "m-1", "userinfo": {"email": address, "email_verified": False}}, "Work / SSO")
            check(session["account"] is not None and session["offers"] == [], f"{address}: {session}")
        # the same with usernames
        for username, expected in (("\u212aate", None), ("ka\u200bte", None), (" kate", None), ("kate ", None), ("Kate", "Kate"), ("Łucja", "Łucja")):
            account = Browser(self.https).sign_in({**self.zoe, "sub": "m-2", "claims": {**self.zoe["claims"], "preferred_username": username}},
                                                  "Work / SSO")["account"]
            check(account["username"] == expected, f"{username!r}: {account}")
        # nor is anything sent to one that is in the database already
        out = self.dc("exec", "-T", "webapp", "python3", "-c", """
import asyncio
from app.internal.messages import send_code
async def main():
    for address in ("=?utf-8?q?mallory=40evil.test=2C?=x@e2e.test", "1:victim@e2e.test"):
        try:
            await send_code(f"email:{address}", "123456", 10)
            print("sent")
        except Exception as e:
            print(e.reason.name)
asyncio.run(main())
""").stdout.split()
        check([word for word in out if word in ("sent", "MESSAGE_NOT_SENT")] == ["MESSAGE_NOT_SENT"] * 2, f"{out}")
        check(Browser(self.https).mock.json("GET", "/control/messages") == before, "nothing was sent")

    @step("wrong codes block the account that signed in")
    def wrong_codes(self) -> None:
        def yan(address: str) -> dict:
            return {"sub": "y-1", "claims": {**self.zoe["claims"], "preferred_username": "yan"},
                    "userinfo": {"email": address, "email_verified": False}}

        def yan_account() -> dict:
            return next(a for a in self.admin("GET", "accounts")["accounts"] if a["subject"] == "y-1")

        def guess(address: str, times: int) -> tuple[Browser, str, str, str]:
            """In a new browser, for an address that yan claims at the provider."""
            b = Browser(self.https)
            step_id = b.sign_in(yan(address), "Work / SSO")["offers"][0]["steps"][0]["id"]
            b.redeem("POST", "send-code", 204, step=step_id)
            sent = b.sent_code(address)
            bad = "000000" if sent != "000000" else "000001"
            for _ in range(times):
                check(code_of(b.redeem("POST", "verify-code", 400, step=step_id, code=bad)) == "CODE_WRONG", "wrong code")
            return b, step_id, sent, bad

        guess("boss@e2e.test", 3)
        check(yan_account()["wrong_codes"] == 3, f"{yan_account()}")
        # confirming one's own address gives no more attempts at the codes of others
        own, step_id, sent, _ = guess("yan@e2e.test", 0)
        own.redeem("POST", "verify-code", 204, step=step_id, code=sent)
        check(yan_account()["wrong_codes"] == 3, f"{yan_account()}")
        last, step_id, sent, bad = guess("chief@e2e.test", 1)
        error = last.redeem("POST", "verify-code", 403, step=step_id, code=bad)
        check(code_of(error) == "TOO_MANY_WRONG_CODES" and "account" in json.dumps(error), f"the fifth: {error}")
        check(code_of(last.redeem("POST", "verify-code", 403, step=step_id, code=sent)) == "ACCOUNT_BLOCKED", "right code")
        check(code_of(own.redeem("POST", "start", 403, blueprint="it")) == "ACCOUNT_BLOCKED", "a browser that was ready")
        check("any more" in Browser(self.https).sign_in(yan("yan@e2e.test"), "Work / SSO")["error"], "signs in again")
        blocked = yan_account()
        check((blocked["blocked"], blocked["wrong_codes"]) == (True, 5), f"{blocked}")
        self.admin("POST", f"accounts/{blocked['id']}/unblock", 204)
        check((yan_account()["blocked"], yan_account()["wrong_codes"]) == (False, 0), f"{yan_account()}")
        offer = own.redeem("GET", "session")["offers"][0]
        check((offer["steps"], offer["problem"]) == ([], None), f"unblocked: {offer}")

    @step("wrong codes count for the address, whichever account enters them")
    def wrong_codes_for_an_address(self) -> None:
        address = "ceo@e2e.test"

        def ready(number: int) -> tuple[Browser, str, str]:
            # as if a minute had passed since the last code
            self.dc("exec", "-T", "db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "tinypki", "-c",
                    f"UPDATE verificationcode SET created_at = created_at - interval '2 minutes' WHERE destination = 'email:{address}'")
            b = Browser(self.https)
            step_id = b.sign_in({"sub": f"c-{number}", "claims": {**self.zoe["claims"], "preferred_username": f"c{number}"},
                                 "userinfo": {"email": address, "email_verified": False}}, "Work / SSO")["offers"][0]["steps"][0]["id"]
            b.redeem("POST", "send-code", 204, step=step_id)
            return b, step_id, b.sent_code(address)

        def use_up(b: Browser, step_id: str, sent: str) -> None:
            bad = "000000" if sent != "000000" else "000001"
            for expect in (400, 400, 400, 400, 403):
                b.redeem("POST", "verify-code", expect, step=step_id, code=bad)

        use_up(*ready(1))
        waiting, step_id, sent = ready(2)
        use_up(*ready(3))
        check(code_of(waiting.redeem("POST", "verify-code", 429, step=step_id, code=sent)) == "WRONG_CODE_LIMIT", "even the right code")
        check(code_of(waiting.redeem("POST", "send-code", 429, step=step_id)) == "WRONG_CODE_LIMIT", "another code")
        blocked = {a["subject"] for a in self.admin("GET", "accounts")["accounts"] if a["blocked"]}
        check({"c-1", "c-3"} <= blocked and "c-2" not in blocked, f"it isn't this account's fault: {blocked}")

    def reachable(self, http: Http) -> bool:
        try:
            return bool(http.request("GET", "/", cert=self.adm))
        except (urllib.error.URLError, OSError):
            return False

    def allow(self, **settings) -> None:
        """Changes who can use the first service."""
        self.admin("PUT", "services/Grafana%20%2F%20main", **{**self.plain, **settings})
        self.forget_answers()

    @staticmethod
    def forget_answers() -> None:
        """Afterwards, gateway-dmz decides again: it remembers its answers for 5 seconds."""
        time.sleep(5.1)

    def status_of(self, cert: Certificate, http: Http | None = None) -> int:
        return (http or self.service).request("GET", "/", cert=cert)[0]

    def access_of(self, *certs: Certificate) -> list[int]:
        """What the gateway answers at the first service. The panel has to show the same: both have the rules, in Go and in Python."""
        statuses = [self.status_of(c) for c in certs]

        for cert, status in zip(certs, statuses):
            shown = {s["service"]: s["allowed"] for s in self.admin("GET", f"x509/certs/{serial_of(cert[0])}/services")["services"]}
            check(shown["Grafana / main"] is (status == 200), f"{cert[0]}: {status}, and in the panel: {shown}")

        return statuses

    @step("services behind the reverse proxy: settings")
    def service_settings(self) -> None:
        self.tls = {"hostname": SERVICE_TLS_HOST, "upstream": MOCK_URL, "upstream_ca": open(self.root).read()}
        self.plain = {"hostname": SERVICE_HOST, "upstream": "http://echo_service:8000", "send_identity": True}
        for wrong in ({"hostname": ACCESS_HOST}, {"hostname": ACCESS_ADMIN_HOST}, {"upstream": f"https://{ACCESS_ADMIN_HOST}"},
                      {"upstream": "http://caddy-admin:443"}, {"hostname": "*.e2e.test"}, {"hostname": "grafana"}, {"hostname": "10.0.0.1"},
                      {"hostname": "a.test {\n}"}, {"hostname": "a.test/x"}, {"upstream": "http://webapp:8080"},
                      {"upstream": "http://portal-dmz:8080"}, {"upstream": "http://gateway-dmz:8080"}, {"upstream": "https://caddy-portal"},
                      {"upstream": "https://ca:9000"}, {"upstream": "http://localhost:2019"}, {"upstream": "http://127.0.0.1:80"},
                      {"upstream": "http://127.1"}, {"upstream": "http://0x7f000001"}, {"upstream": "http://[::1]:80"},
                      {"upstream": "http://[::ffff:127.0.0.1]"}, {"upstream": "http://0.0.0.0"}, {"upstream": "http://169.254.169.254"},
                      {"upstream": "http://10.0.0.1/path"}, {"upstream": "http://u@10.0.0.1"}, {"upstream": "unix//run/x.sock"},
                      {"upstream": "http://a {env.X}"}, {"upstream": "http://10.0.0.1:99999"}, {"upstream_host": "a b"},
                      # Caddy would refuse these, and all other services with them
                      {"upstream": "http://10.0.0.1:443"}, {"upstream": "https://10.0.0.1:80"}, {"upstream": "http://[10.0.0.1]"},
                      {"upstream_host": "{env.PROXY_AUTH_TOKEN}"}, {"upstream_ca": "x"}, {"upstream_ca": self.tls["upstream_ca"]},
                      {"extra_headers": ["Remote-User"]}, {"extra_headers": ["X-Forwarded-Host"]}, {"extra_headers": ["X_Token"]},
                      {"extra_headers": ["X-*"]}, {"collaborators": ["*@e2e.test"]}, {"provisioners": []}, {"unknown": 1}):
            self.admin("POST", "services", 422, name="x", **{**self.plain, **wrong})
        for wrong in ([{}], [{"identities": ["*"]}], [{"identities": ["a*@e2e.test"]}], [{"identities": ["*@*.test"]}], [{"x": ["y"]}]):
            self.admin("POST", "access-groups", 422, name="x", rules=wrong)
        self.admin("POST", "access-groups", 422, name="a,b", rules=[])
        self.admin("POST", "access-groups", 400, name="x", rules=[{"blueprints": ["missing"]}])
        self.admin("POST", "access-groups", 400, name="x", rules=[{"identity_providers": ["missing"]}])
        self.admin("POST", "services", 400, name="x", **self.plain, groups=["missing"])

        self.admin("POST", "blueprints", 201, name="staff", **self.blueprint)
        # with an O and OU, from another provisioner
        self.admin("POST", "step-ca/provisioners", 201, name="partners", type="JWK", register_in_tinypki=True,
                   key={"mode": "generate", "password": "e2e-password"}, claims={"x509": {"max": "8760h"}})
        self.admin("PUT", "step-ca/provisioners/partners", name="partners", claims={"x509": {"max": "8760h"}}, x509_simple={
            "usages": ["client"], "organization": "Partner", "organizational_unit": "Sales", "crl_url": None})
        self.admin("POST", "blueprints", 201, name="partners", **{**self.blueprint, "provisioner_name": "partners"})

        def person(name: str, blueprint_: str = "staff", cn: str | None = None) -> tuple[str, str]:
            cn = cn or name
            code = self.admin("POST", f"invitations/{blueprint_}", subject_mode="DEFAULT", req_default={
                "subject_common_name": cn, "subject_alt_names": [f"email:{name}@staff.test"]})["redeem_code"]
            return redeem_client_side(self.https, self.workdir, code, f"svc-{name}", f"/CN={cn}", f"email:{name}@staff.test")

        self.janusz, self.grazyna, self.partner = person("janusz"), person("grazyna", cn="Grażyna"), person("partner", "partners")
        # a username that is somebody else's address
        browser = Browser(self.https)
        browser.sign_in({**gh_user(40, "mallory", "staff"), "user": {"id": 40, "login": "boss@staff.test"}}, "GitHub")
        self.mallory = browser.collect(self.workdir, "mallory", "/CN=boss@staff.test", "email:mallory@e2e.test", blueprint="members")
        ann_cert, self.zoe_cert = ((os.path.join(self.workdir, f"{n}.pem"), os.path.join(self.workdir, f"{n}.key")) for n in ("ann1", "zoe"))
        run(["docker", "run", "-d", "--name", ECHO, "--network", f"{ACCESS_PROJECT}_default", "--network-alias", "echo_service",
             "-v", f"{os.path.join(ROOT, 'tests', 'e2e', 'echo_service.py')}:/echo.py:ro", f"ghcr.io/tinypki/tinypki:{VERSION}",
             "python3", "/echo.py"])

        self.admin("POST", "access-groups", 201, name="staff", rules=[{"blueprints": ["staff"], "identities": ["*@staff.test"]}])
        self.admin("POST", "access-groups", 201, name="address", rules=[{"identities": ["*@staff.test"]}])
        self.admin("POST", "access-groups", 201, name="github", rules=[{"identity_providers": ["GitHub"]}])
        self.admin("POST", "access-groups", 201, name="sales", rules=[{"organizations": ["Partner"], "organizational_units": ["Sales"]}])
        self.admin("POST", "access-groups", 201, name="not-both", rules=[{"organizations": ["Partner"], "blueprints": ["staff"]}])
        created = self.admin("POST", "services", 201, name="Grafana / main", **self.plain, collaborators=["Janusz@staff.test", "janusz@staff.test"])
        check((created["url"], created["collaborators"], created["problem"], created["foreign_requests"]) ==
              (f"https://{SERVICE_HOST}:{ACCESS_SERVICES_PORT}", ["janusz@staff.test"], None, False), f"{created}")
        self.admin("POST", "services", 409, name="Other", **self.plain)
        self.admin("POST", "services", 409, name="Grafana / main", **{**self.plain, "hostname": "other.e2e.test"})
        self.service = Http(created["url"], self.https.cafile)

        wait_until(lambda: self.reachable(self.service), "the service's certificate", timeout=60)

        # only the services' switch is on here
        for site, expected in ((Http(self.https.base, self.https.cafile), None), (self.https.panel, None), (self.service, "max-age=31536000")):
            headers = site.request("GET", "/", cert=self.adm)[2]
            check(headers.get("Strict-Transport-Security") == expected, f"HSTS of {site.base}: {headers}")

    def diagnosis(self) -> None:
        def results(service: str) -> dict[str, tuple[str, str]]:
            checks = self.admin("POST", f"services/{urllib.parse.quote(service, safe='')}/diagnosis")["checks"]
            return {c["name"]: (c["result"], c["message"]) for c in checks}

        found = results("Grafana / main")
        check(found["Settings"][0] == "OK" and found["Internal address"] == ("OK", "The service answers with the status 200."), f"{found}")
        # its container is only in webapp's network here; the name is only in the tests' own list of hosts
        self.admin("POST", "services", 201, name="broken", hostname="broken.e2e.test", upstream="http://no-such-host.invalid", enabled=False)
        found = results("broken")
        check({k: v[0] for k, v in found.items()} == {"Settings": "FAILED", "DNS": "FAILED", "Internal address": "UNKNOWN"}, f"{found}")
        self.admin("DELETE", "services/broken", 204)
        self.admin("POST", "services/missing/diagnosis", 404)

    def access_views(self) -> None:
        """What the panel says about the access that was just tried. The service is for the groups staff and github."""
        def serials(holders: dict, change: str | None = None) -> set[str]:
            return {c["serial_no"] for c in holders["certificates"] if c["change"] == change}

        janusz, grazyna, ann, partner, adm = (serial_of(c[0]) for c in (self.janusz, self.grazyna, self.ann_cert, self.partner, self.adm))
        url = f"services/{urllib.parse.quote('Grafana / main', safe='')}/access"
        now = self.admin("GET", url)
        check(serials(now) >= {janusz, grazyna, ann} and not serials(now) & {partner, adm, serial_of(self.mallory[0])}, f"{now}")
        check((now["count"], now["gain"], now["lose"]) == (len(now["certificates"]), 0, 0), f"{now}")
        check(next(c["groups"] for c in now["certificates"] if c["serial_no"] == janusz) == ["staff"], f"why: {now}")
        check(serials(self.admin("GET", "access-groups/staff/members")) == {janusz, grazyna}, "members")
        self.admin("GET", "access-groups/missing/members", 404)

        # nothing of this is saved
        new = self.admin("POST", "services/preview", name="Grafana / main", groups=["staff"], collaborators=["partner@staff.test"],
                         provisioners=["tinypki", "partners"])
        check(serials(new) == {janusz, grazyna} and serials(new, "GAINS") == {partner} and ann in serials(new, "LOSES"), f"{new}")
        check((new["count"], new["gain"]) == (3, 1), f"{new}")
        new = self.admin("POST", "access-groups/preview", name="staff", rules=[{"identities": ["janusz@staff.test", "partner@staff.test"]}])
        check((serials(new), serials(new, "GAINS"), serials(new, "LOSES")) == ({janusz}, {partner}, {grazyna}), f"{new}")
        # the service doesn't accept the partners' provisioner
        service = new["services"]["Grafana / main"]
        check((service["gain"], service["lose"], serials(service, "LOSES")) == (0, 1, {grazyna}), f"{service}")
        new = self.admin("POST", "access-groups/preview", rules=[{"blueprints": ["partners"]}])
        check((serials(new, "GAINS"), new["services"]) == ({partner}, {}), f"{new}")
        self.admin("POST", "access-groups/preview", 400, rules=[{"blueprints": ["missing"]}])
        check(serials(self.admin("GET", url)) == serials(now), "nothing was saved")

    @step("services behind the reverse proxy: who gets in")
    def who_gets_in(self) -> None:
        page = {"Accept": "text/html"}
        check(no_answer(self.service), "nothing is said without a certificate")
        check(no_answer(self.service, "/any/path"), "nothing is said without a certificate, wherever")
        check(no_answer(self.service, hostname="other.e2e.test"), "other hostnames are no different")
        # with a certificate, but for another hostname in TLS or in HTTP
        for base, host in ((f"https://{ACCESS_HOST}:{ACCESS_SERVICES_PORT}", None), (self.service.base, ACCESS_HOST)):
            try:
                status = Http(base, None).request("GET", "/public/healthz", cert=self.janusz, headers={"Host": host} if host else {})[0]
            except OSError:
                status = None
            check(status in (None, 421), f"{base}, Host: {host}: {status}")
        # the portal's address doesn't know the services
        status, content, _ = Http(self.https.base, self.https.cafile).request("GET", "/", cert=self.janusz, headers={"Host": SERVICE_HOST})
        check(content == b"", f"a service at the portal: {status} {content[:200]!r}")
        status, content, _ = self.service.request("GET", "/", cert=self.grazyna, headers=page)
        check(status == 403 and b"Hello <strong>grazyna@staff.test</strong>" in content and b"Grafana / main" in content, f"{content}")
        check(self.access_of(self.janusz, self.adm, self.ann_cert, self.zoe_cert, self.partner) == [200, 403, 403, 403, 403], "by name")

        # a Common Name gives access to nothing, whatever it looks like: usernames and full names are often their owner's choice
        check(self.admin("GET", f"x509/certs/{serial_of(self.mallory[0])}")["subject_name"] == "CN=boss@staff.test", "mallory's name")
        self.allow(collaborators=["grażyna", "boss@staff.test"])
        check(self.access_of(self.grazyna, self.mallory) == [403, 403], "a collaborator's Common Name")
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout
        check("Name 'grażyna'" in out and "Name '*@staff.test'" in out, out)
        self.allow(groups=["address"])
        check(self.access_of(self.janusz, self.grazyna, self.mallory) == [200, 200, 403], "a group's e-mail domain")
        self.allow(groups=["github"])
        got = self.service.json("GET", "/", cert=self.mallory)["headers"]
        check((got["remote-user"], got["remote-email"], got["remote-name"])
              == ("mallory@e2e.test", "mallory@e2e.test", "boss@staff.test"), f"{got}")
        self.admin("POST", "x509/revoke", serial_no=serial_of(self.mallory[0]), reason="superseded")

        self.allow(groups=["staff", "github"])
        check(self.status_of(self.mallory) == 401, "revoked")
        self.admin("DELETE", "access-groups/address", 204)
        check(self.access_of(self.janusz, self.grazyna, self.adm, self.ann_cert, self.zoe_cert, self.partner) == [200, 200, 403, 200, 403, 403], "groups")
        self.access_views()
        self.diagnosis()
        self.allow(groups=["sales", "not-both"], collaborators=["partner@staff.test"])
        check(self.access_of(self.janusz, self.partner) == [403, 403], "a provisioner that isn't trusted, whatever the name")
        self.allow(groups=["sales", "not-both"], provisioners=["partners"])
        check(self.access_of(self.janusz, self.partner) == [403, 200], "O and OU, from a trusted provisioner")
        self.allow()
        check(self.status_of(self.janusz) == 403, "nobody")

    @step("services behind the reverse proxy: certificates of bootstrap's blueprint for collaborators")
    def bootstraps_blueprint(self) -> None:
        code = self.invite("collaborators", **to_email("ula@e2e.test"))["redeem_code"]
        ula = redeem_client_side(self.https, self.workdir, code, "ula", "/CN=ula@e2e.test", "email:ula@e2e.test")
        usage = openssl("x509", "-in", ula[0], "-noout", "-ext", "extendedKeyUsage").splitlines()[1:]
        check([line.strip() for line in usage] == ["TLS Web Client Authentication"], f"only for clients: {usage}")
        check(self.https.json("GET", "/api/me", cert=ula)["role"] is None
              and self.https.request("GET", "/api/x509/certs", cert=ula)[0] in (401, 403), "not for the panel")
        # as the panel suggests it for new services; not without being chosen
        self.allow(collaborators=["ula@e2e.test", "janusz@staff.test"], provisioners=["collaborators", "tinypki"])
        check((self.status_of(ula), self.status_of(self.janusz), self.status_of(self.grazyna)) == (200, 200, 403), "both are accepted")
        self.allow(collaborators=["ula@e2e.test", "janusz@staff.test"])
        check((self.status_of(ula), self.status_of(self.janusz)) == (403, 200), "only the one for signing in")

    @step("a flood of requests to the portal doesn't stop the services")
    def flood_and_services(self) -> None:
        self.allow(groups=["staff"])
        with ThreadPoolExecutor(1) as pool:
            flood = pool.submit(self.dc, "exec", "-T", "-w", "/webapp", "webapp", "python3", "-c", FLOOD, "6", timeout=120)
            times = []
            while not flood.done():
                started_at = time.monotonic()
                for cert, expected in ((self.janusz, 200), (self.ann_cert, 403)):
                    check(self.status_of(cert) == expected, "a service during the flood")
                times.append(time.monotonic() - started_at)
            answers = json.loads(flood.result().stdout)
        log(f"    {len(times)} pairs of requests to a service, the slowest took {max(times):.2f} s; answers of the portal: {answers}")
        check(max(times) < 5, "services are slow during the flood")
        # what's too much is refused, everything else is answered
        check(set(answers) == {"200", "401", "403", "503"}, f"answers of the portal: {answers}")
        check(self.https.request("GET", "/public/api/redeem/providers")[0] == 200, "the portal afterwards")

    def check_access_log(self) -> None:
        def logged(path: str) -> list[dict]:
            lines = [json.loads(line[line.index("{"):]) for line in self.dc.logs("gateway").splitlines() if '"http.log.access' in line]
            return [e for e in lines if e["request"]["uri"] == path]

        self.service.json("GET", "/who-did-what?token=e2e-secret", cert=self.janusz, headers={"Authorization": "e2e-secret", "Cookie": "a=e2e-secret"})
        check(self.service.request("GET", "/who-is-refused?e2e-secret", cert=self.partner)[0] == 403, "no access")
        for path, cert, status in (("/who-did-what", self.janusz, 200), ("/who-is-refused", self.partner, 403)):
            entry = wait_until(lambda: logged(path), "the access log")[0]
            pem = re.search("-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", open(cert[0]).read(), re.S).group(0)
            check((entry["request"]["tls"]["client_serial"], entry["client_fingerprint"])
                  == (serial_of(cert[0]), hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()), f"{entry}")
            check((entry["status"], entry["request"]["method"]) == (status, "GET")
                  and entry["request"]["host"].startswith(SERVICE_HOST), f"{entry}")
            check("client_common_name" in entry["request"]["tls"] and entry["client_emails"] + entry["client_dns_names"], f"{entry}")
        check(logged("/who-did-what")[0]["client_emails"] == ["janusz@staff.test"], "names")
        check("e2e-secret" not in self.dc.logs("gateway"), "secrets in the log")

    @step("services behind the reverse proxy: what the service gets")
    def what_the_service_gets(self) -> None:
        self.allow(groups=["staff"], collaborators=["janusz@staff.test"])
        spoofed = {"Remote-User": "root", "Remote_User": "root", "Remote-Groups": "admins", "remote_groups": "admins",
                   "Remote-Email": "root@e2e.test", "Remote_Email": "root", "Remote_Name": "root", "X-TinyPKI-Proxy": "x",
                   "Remote.User": "root"}
        # what a service could believe because it's behind a reverse proxy, and names that TinyPKI has never heard of
        untrusted = ["Forwarded", "X-Forwarded-Uri", "X-Forwarded-Prefix", "X-Forwarded-User", "X-Forwarded-Client-Cert", "X-Real-IP",
                     "X_Real_IP", "X-Client-IP", "True-Client-IP", "X-Original-URL", "X-Rewrite-URL", "X-Remote-User", "X-WebAuth-User",
                     "X-Auth-Request-Email", "X-User", "X-User-Email", "X-Username", "X-Email", "X-Auth-User", "Http-Remote-User",
                     "Tailscale-User-Login", "Cf-Access-Authenticated-User-Email", "X-Goog-Authenticated-User-Email",
                     "X-SSL-Client-Verify", "SSL-Client-Cert", "Client-Cert", "X-Scheme", "Proxy", "X-Authenticated-User",
                     "X-Auth-Email", "X-Auth-Name", "X-Auth-Groups", "X-Auth-Roles", "X-Groups", "X-Proxy-User", "X-Vouch-User",
                     "X-Pomerium-Claim-Email", "X-Token-User-Email", "X-Token-Subject", "X-Consumer-Username",
                     "X-Credential-Identifier", "X-MS-Client-Principal-Name", "X-Amzn-Oidc-Identity", "X-Goog-Iap-Jwt-Assertion",
                     "X-ClientCert", "X-Client-Verify", "X-Client-DN", "X-Client-S-DN", "X-Client-I-DN", "X-Client-CN",
                     "X-Grafana-User", "Oidc-Claim-Sub", "X-Id-Token", "X-Role", "Whatever", "Depth", "X-Client-Version",
                     "X-Client-Subject", "X-Client-Issuer", "X-Client-Serial", "X-Client-Fingerprint", "X-TLS-Client-Cert"]
        got = self.service.json("POST", "/api/x?a=%2F&b=1", cert=self.janusz, body={"a": 1}, headers=spoofed)
        check((got["method"], got["path"], got["body"]) == ("POST", "/api/x?a=%2F&b=1", '{"a": 1}'), f"{got}")
        seen = {k: v for k, v in got["headers"].items() if k.startswith("remote") or "tinypki" in k}
        check(seen == {"remote-user": "janusz@staff.test", "remote-name": "janusz", "remote-email": "janusz@staff.test",
                       "remote-groups": "staff"}, f"{seen}")
        check(got["headers"]["host"] == f"{SERVICE_HOST}:{ACCESS_SERVICES_PORT}", f"{got}")
        kept = {"X-Requested-With": "spoofed", "X-Auth-Token": "spoofed", "X-Csrf-Token": "spoofed", "Authorization": "spoofed"}
        got = self.service.json("GET", "/", cert=self.janusz, headers={**kept, **dict.fromkeys(untrusted, "spoofed"),
                                                                       "X-Forwarded-For": "6.6.6.6", "X-Forwarded-Host": "spoofed",
                                                                       "X-Forwarded-Proto": "http"})["headers"]
        check({k for k, v in got.items() if "spoofed" in v} == {k.lower() for k in kept}, f"headers of the client's: {got}")
        check("6.6.6.6" not in got["x-forwarded-for"] and got["x-forwarded-proto"] == "https", f"{got}")
        # the values of headers are only passed on, and there are no empty ones in place of those that weren't sent
        got = self.service.json("GET", "/", cert=self.janusz, headers={"X-Api-Key": "{env.PROXY_AUTH_TOKEN} {header.Cookie}"})["headers"]
        check(got["x-api-key"] == "{env.PROXY_AUTH_TOKEN} {header.Cookie}" and all(got.values()) and "cookie" not in got, f"{got}")
        # frameworks take the host for links, e.g. to a new password, from here. Caddy only compares what is before the ":"
        for port in (f"{ACCESS_SERVICES_PORT},evil.test", "evil.test", ",evil.test", "80"):
            got = self.service.json("GET", "/", cert=self.janusz, headers={"Host": f"{SERVICE_HOST}:{port}"})["headers"]
            check(got["host"] == got["x-forwarded-host"] == f"{SERVICE_HOST}:{ACCESS_SERVICES_PORT}", f"port {port}: {got}")
        # Over IPv6 all the way. From this machine, Docker always shows its own address, but without IPv6 it would be an IPv4 one
        addresses = [ipaddress.ip_address(c["Gateway"]) for c in json.loads(
            run(["docker", "network", "inspect", f"{ACCESS_PROJECT}_edge"]).stdout)[0]["IPAM"]["Config"]]
        ipv6 = next(str(a) for a in addresses if a.version == 6)
        context = ssl.create_default_context(cafile=self.https.cafile)
        context.load_cert_chain(*self.janusz)
        with socket.create_connection((ipv6, ACCESS_SERVICES_PORT), timeout=20) as sock:
            with context.wrap_socket(sock, server_hostname=SERVICE_HOST) as conn:
                conn.sendall(f"GET / HTTP/1.1\r\nHost: {SERVICE_HOST}:{ACCESS_SERVICES_PORT}\r\nConnection: close\r\n\r\n".encode())
                got = json.loads(conn.makefile("rb").read().partition(b"\r\n\r\n")[2])["headers"]
        check(ipaddress.ip_address(got["x-forwarded-for"]).version == 6, f"over IPv6: {got}")

        self.check_access_log()
        # "Connection" names headers that a proxy must not pass on
        for value in ("close, Remote-User, Remote-Groups", "remote-user", "keep-alive, X-Forwarded-For, Remote-Email, Remote-Name"):
            # urllib would replace it
            ctx = ssl.create_default_context(cafile=self.https.cafile)
            ctx.load_cert_chain(*self.janusz)
            conn = http.client.HTTPSConnection(SERVICE_HOST, ACCESS_SERVICES_PORT, context=ctx, timeout=20)
            conn.request("GET", "/", headers={"Connection": value})
            got = json.loads(conn.getresponse().read())["headers"]
            conn.close()
            check({k: v for k, v in got.items() if k.startswith("remote")} == seen and got.get("x-forwarded-for"),
                  f"Connection: {value}: {got}")
        got = self.service.json("GET", "/", cert=self.grazyna)["headers"]
        check((got["remote-user"], got["remote-name"]) == ("grazyna@staff.test", "Grażyna"), f"{got}")
        self.allow(groups=["staff"], send_identity=False, upstream_host="echo.lan", extra_headers=["depth", "Depth", "X-Client-Version", "Accept"])
        got = wait_until(lambda: (lambda h: h if h["host"] == "echo.lan" else None)(
            self.service.json("GET", "/", cert=self.janusz, headers={**spoofed, "Depth": "1", "X-Client-Version": "2", "X-Role": "3"})["headers"]), "the new Host header", timeout=60)
        check(not [k for k in got if k.startswith("remote")], f"{got}")
        check((got["depth"], got["x-client-version"], got.get("x-role")) == ("1", "2", None), f"additional headers: {got}")
        check(got["x-forwarded-host"] == f"{SERVICE_HOST}:{ACCESS_SERVICES_PORT}", f"{got}")

        def web_socket(cert, lines: str = "Connection: Upgrade\r\nUpgrade: websocket", upgraded_to: str = "websocket") -> tuple[int, bytes]:
            ctx = ssl.create_default_context(cafile=self.https.cafile)
            ctx.load_cert_chain(*cert)
            with socket.create_connection((SERVICE_HOST, ACCESS_SERVICES_PORT), timeout=20) as sock:
                with ctx.wrap_socket(sock, server_hostname=SERVICE_HOST) as conn:
                    conn.sendall(f"GET /ws HTTP/1.1\r\nHost: {SERVICE_HOST}:{ACCESS_SERVICES_PORT}\r\n{lines}\r\n\r\n".encode())
                    stream = conn.makefile("rb")
                    code = int(stream.readline().split()[1])
                    answer = b""
                    while line := stream.readline().strip():
                        answer += line.lower() + b"\n"
                    if code != 101:
                        return code, b""
                    check(f"upgrade: {upgraded_to}\n".encode() in answer, f"{lines!r}: {answer}")
                    conn.sendall(b"hello\n")
                    return code, stream.readline()

        check(web_socket(self.janusz) == (101, b"echo hello\n"), "WebSocket")
        check(web_socket(self.partner)[0] == 403, "WebSocket without access")
        # any other protocol could carry requests that nobody checks, with a Remote-User of the client's
        for lines in ("Upgrade: h2c", "Upgrade: h2c\r\nUpgrade: websocket", "Upgrade: websocket, h2c"):
            code = web_socket(self.janusz, f"Connection: Upgrade\r\n{lines}", upgraded_to="websocket")[0]
            check(code == (101 if lines.count("Upgrade:") == 2 else 200), f"{lines!r}: {code}")

        # other websites can make requests with somebody's certificate, but not change anything
        own = f"https://{SERVICE_HOST}:{ACCESS_SERVICES_PORT}"
        for headers, foreign in (({"Origin": own}, False), ({"Sec-Fetch-Site": "same-origin", "Origin": "null"}, False),
                                 ({"Sec-Fetch-Site": "none"}, False), ({"Origin": "https://evil.test"}, True),
                                 ({"Origin": "null"}, True), ({"Origin": f"https://{SERVICE_HOST}"}, True), ({"Origin": f"{own}.evil.test"}, True),
                                 ({"Origin": own.replace("https", "http")}, True), ({"Sec-Fetch-Site": "same-site", "Origin": own}, True),
                                 ({"Sec-Fetch-Site": "cross-site"}, True)):
            codes = [self.service.request(method, "/", cert=self.janusz, headers=headers)[0] for method in ("GET", "POST", "PUT")]
            codes.append(web_socket(self.janusz, "\r\n".join(["Connection: Upgrade", "Upgrade: WebSocket",
                                                              *(f"{k}: {v}" for k, v in headers.items())]))[0])
            check(codes == ([200, 403, 403, 403] if foreign else [200, 200, 200, 101]), f"{headers}: {codes}")
        self.allow(groups=["staff"], foreign_requests=True)
        wait_until(lambda: self.service.request("POST", "/", cert=self.janusz, headers={"Origin": "https://evil.test"})[0] == 200,
                   "requests from other websites to be accepted", timeout=60)
        check(web_socket(self.janusz, "Connection: Upgrade\r\nUpgrade: websocket\r\nOrigin: https://evil.test")[0] == 101, "WebSocket")

        # a certificate issued by TinyPKI, and an upstream with TLS
        self.tls_service = Http(self.admin("POST", "services", 201, name="Wiki", **self.tls, groups=["staff"])["url"], self.https.cafile)
        wait_until(lambda: b"keys" in self.tls_service.request("GET", "/oidc/jwks", cert=self.janusz)[1], "the mock behind TLS", timeout=60)
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=Other",
                "-keyout", os.path.join(self.workdir, "other.key"), "-out", os.path.join(self.workdir, "other.pem"))
        self.admin("PUT", "services/Wiki", **{**self.tls, "upstream_ca": open(os.path.join(self.workdir, "other.pem")).read()}, groups=["staff"])
        wait_until(lambda: self.status_of(self.janusz, self.tls_service) == 502, "an unknown CA to be refused", timeout=60)

        # settings that Caddy would refuse, from before they were checked: only this service isn't published
        for upstream in ("http://10.0.0.1:443", "http://a {\n}"):
            self.dc("exec", "-T", "db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "tinypki", "-c",
                    f"UPDATE service SET upstream = '{upstream}' WHERE name = 'Wiki'")
            self.allow(groups=["staff"], foreign_requests=False)
            wait_until(lambda: self.service.request("POST", "/", cert=self.janusz, headers={"Origin": "https://evil.test"})[0] == 403,
                       "the other service to change", timeout=60)
            found = {s["name"]: s["problem"] for s in self.admin("GET", "services")["services"]}
            check("can't use these settings" in (found.pop("Wiki") or "") and not any(found.values()), str(found))
            self.allow(groups=["staff"], foreign_requests=True)
            wait_until(lambda: self.service.request("POST", "/", cert=self.janusz, headers={"Origin": "https://evil.test"})[0] == 200,
                       "the other service to change back", timeout=60)

        self.admin("PUT", "services/Wiki", **{**self.tls, "upstream_ca": open(os.path.join(self.workdir, "other.pem")).read()}, groups=["staff"])
        wait_until(lambda: self.status_of(self.janusz, self.tls_service) == 502, "the service to be published again", timeout=60)

        # one service's connection isn't good for another one's hostname, whoever it belongs to
        check(self.tls_service.request("GET", "/", cert=self.janusz, headers={"Host": SERVICE_HOST})[0] == 421, "Host of another service")
        check_gateway(self.dc)
        # other spellings are removed by the reverse proxy; gateway-dmz would refuse them (its own tests)
        for name in ("Remote.User", "remote.groups", "REMOTE_USER", "X_TinyPKI_Proxy"):
            status, content, _ = self.service.request("GET", "/", cert=self.janusz, headers={name: "spoofed"})
            check(status == 400 or b"spoofed" not in content, f"{name} from outside: {status} {content[:500]!r}")
        # over plain HTTP, only the public CA's question is passed on, and only while a reverse proxy waits for it
        for name in (SERVICE_HOST, ACCESS_HOST, "other.e2e.test"):
            for path in ("/", "/a?b=1", "/.well-known/acme-challenge/x", "/.well-known/acme-challenge/../../"):
                check(redirected(Http(f"http://{ACCESS_HOST}:{ACCESS_HTTP_PORT}", None), path, ACCESS_SERVICES_PORT, name),
                      f"plain HTTP: {name}, {path}")
        # asking is only for the reverse proxy
        out = self.dc("exec", "-T", "gateway", "wget", "-q", "-O-", f"http://gateway-dmz:8080/authorize?hostname={SERVICE_HOST}", check_rc=False)
        check("401" in out.stderr, f"without the token: {out.stdout} {out.stderr}")

    @step("services behind the reverse proxy: the panel, revocation, leftovers")
    def panel_revocation_and_leftovers(self) -> None:
        check(self.https.request("GET", "/api/services", cert=self.janusz)[0] in (401, 403), "only for administrators")
        access = {s["service"]: s for s in self.admin("GET", f"x509/certs/{serial_of(self.janusz[0])}/services")["services"]}
        check(access["Wiki"]["allowed"] and access["Wiki"]["groups"] == ["staff"], f"{access}")
        access = self.admin("GET", f"x509/certs/{serial_of(self.partner[0])}/services")["services"]
        check([(s["allowed"], s["trusted_provisioner"]) for s in access] == [(False, False)] * 2, f"{access}")
        self.admin("GET", "x509/certs/1/services", 404)

        check(self.status_of(self.janusz) == 200, "before revoking")
        self.admin("POST", "x509/revoke", serial_no=serial_of(self.janusz[0]), reason="superseded")
        self.forget_answers()
        check(self.status_of(self.janusz) == 401 and self.status_of(self.grazyna) == 200, "revoked")
        events = [json.loads(line) for line in self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "audit").stdout.splitlines()]
        found = {(e["event"], e["by"], e.get("reason")): e for e in events if e.get("hostname") == SERVICE_HOST}
        for expected in (("Service used", "janusz@staff.test", None), ("Access to a service refused", "partner@staff.test", "SERVICE_ACCESS_DENIED"),
                         ("Access to a service refused", None, "CLIENT_CERT_REVOKED")):
            check(expected in found and found[expected]["client"] and found[expected]["serial_no"], f"no event {expected}: {list(found)}")
        self.admin("DELETE", "access-groups/staff", 400)
        self.admin("DELETE", "blueprints/staff", 400)
        self.admin("DELETE", "identity-providers/GitHub", 400)
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout
        check("2 published through the reverse proxy" in out, out)

        # without the webapp, which reads the revocations, access goes on for as long as they are known well enough
        self.dc("stop", "webapp")
        check(self.status_of(self.grazyna) == 200, "without the webapp")
        status, content, _ = wait_until(lambda: (lambda answer: answer if answer[0] != 200 else None)(
            self.service.request("GET", "/", cert=self.grazyna)), "revocations to be out of date", timeout=60)
        check(status == 503 and b"INDEX_STALE" in content, f"revocations are out of date: {status} {content[:200]!r}")
        self.dc("start", "webapp")
        wait_until(lambda: self.status_of(self.grazyna) == 200, "access with the webapp", timeout=60)
        self.dc("stop", "gateway-dmz")
        check(self.status_of(self.grazyna) == 502, "nobody gets in without gateway-dmz")
        self.dc("start", "gateway-dmz")
        wait_until(lambda: self.status_of(self.grazyna) == 200, "access with gateway-dmz", timeout=30)

        # the webapp has been updated, and gateway-dmz hasn't
        def set_schema(version: str) -> None:
            self.dc("exec", "-T", "db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "tinypki", "-c",
                    f"UPDATE alembic_version SET version_num = '{version}'")

        schema = self.dc("exec", "-T", "db", "psql", "-qAt", "-U", "postgres", "tinypki", "-c", "SELECT version_num FROM alembic_version").stdout.strip()
        set_schema("9999")
        self.forget_answers()
        check(self.status_of(self.grazyna) in (502, 503), "another version of the schema")
        container = self.dc("ps", "-a", "-q", "gateway-dmz").stdout.strip()
        wait_until(lambda: json.loads(run(["docker", "inspect", container]).stdout)[0]["RestartCount"] > 1, "gateway-dmz to end, again and again")
        check(self.status_of(self.grazyna) in (502, 503), "gateway-dmz doesn't start")
        check('is of another version: it is ["9999"]' in self.dc.logs("gateway-dmz"), self.dc.logs("gateway-dmz")[-1000:])
        set_schema(schema)
        wait_until(lambda: self.status_of(self.grazyna) == 200, "gateway-dmz to start", timeout=90)

        self.allow(groups=["staff"], enabled=False)
        wait_until(lambda: not self.reachable(self.service), "Caddy to stop serving it", timeout=60)

        # Caddy also starts with services it can't use
        self.dc("stop", "webapp")
        # the reverse proxies log requests that nothing answers
        self.dc("stop", "portal-dmz")
        unused = "code=unused-code-1&state=unused-state-1"
        check(self.https.request("GET", f"/public/api/redeem/callback?{unused}&iss=x")[0] in (502, 503), "portal-dmz is down")
        check(self.https.request("GET", f"/api/identity-provider-test/callback?{unused}", cert=self.adm)[0] in (502, 503), "the webapp is down")
        for name, path in (("caddy-portal", "/public/api/redeem/callback"), ("caddy-admin", "/api/identity-provider-test/callback")):
            wait_until(lambda: path in self.dc.logs(name), f"{name} to log the request", timeout=20, interval=0.5)
        # with what providers send browsers back with, somebody signs in
        check(len(Browser.answers) > 20, f"answers of providers: {len(Browser.answers)}")
        for name in ("webapp", "portal-dmz", "gateway-dmz", "caddy-portal", "caddy-admin", "gateway"):
            logs = self.dc.logs(name)
            leaked = [v for v in (*Browser.answers, "unused-code-1", "unused-state-1") if v in logs]
            check(not leaked, f"{name}: {len(leaked)} answers of providers are in its log, e.g. {leaked[:1]}")
        logs = self.dc.logs("webapp")
        check("/public/api/redeem/callback" in logs and "/sign-in?provider=" in logs, "other addresses are logged completely")
        self.dc("start", "portal-dmz", "webapp")
        wait_until(lambda: self.https.request("GET", "/public/healthz")[0] == 200, "the webapp", interval=0.5)
        self.dc("exec", "-T", "webapp", "sh", "-c", "echo 'broken {' > /run/tinypki/gateway/gateway.caddy")
        self.dc("restart", "gateway")
        wait_until(lambda: "starting without them" in self.dc.logs("gateway"), "Caddy's log", timeout=60)
        check(self.https.request("GET", "/public/healthz")[0] == 200, "the portal doesn't depend on it")
        for name in ("Grafana%20%2F%20main", "Wiki"):
            self.admin("DELETE", f"services/{name}", 204)
        files = self.dc("exec", "-T", "webapp", "sh", "-c", "ls /run/tinypki/gateway; cat /run/tinypki/gateway/gateway.caddy").stdout
        check("service-" not in files and "{" not in files, f"leftovers: {files}")
        for name in ("staff", "github", "sales", "not-both"):
            self.admin("DELETE", f"access-groups/{name}", 204)
        # after starting without the services, they come back once they work
        self.admin("POST", "services", 201, name="Again", **self.plain, collaborators=["grazyna@staff.test"])
        wait_until(lambda: self.status_of(self.grazyna) == 200, "a service after the failure", timeout=60)
        self.admin("DELETE", "services/Again", 204)

    @step("invitations with additional verification")
    def verified_invitations(self) -> None:
        check(self.admin("GET", "invitation-options") == {"identity_providers": ["GitHub", "Work / SSO"],
                                                          "disabled_identity_providers": [], "email": True, "phone": True}, "options")
        for wrong, expect in (({"verify_phone": "123456789"}, 422), ({"verify_email": "nobody"}, 422),
                              ({"sign_in": {"provider": "missing"}}, 400),
                              ({"sign_in": {"provider": "GitHub", "username": "a", "email": "a@e2e.test"}}, 422)):
            self.invite("guests", expect=expect, **to_email("eve@e2e.test"), **wrong)
        inv = self.invite("guests", **to_email("eve@e2e.test"), verify_email="Eve@e2e.test", verify_phone="+48 123-456-789",
                          sign_in={"provider": "GitHub", "username": "Eve"})
        browser = Browser(self.https)
        init = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
        check(init["token"] is None and init["requirements"] is None, f"the code alone isn't enough: {init}")
        check([s["type"] for s in init["steps"]] == ["SIGN_IN", "EMAIL", "PHONE"], f"{init}")
        # without the steps' ids, which are random and can have the same digits
        shown = json.dumps({**init, "steps": [{k: v for k, v in s.items() if k != "id"} for s in init["steps"]]})
        check("eve" not in shown and "456" not in shown, f"addresses must not be shown: {init}")
        check(code_of(browser.redeem("POST", "start", 403)) == "STEPS_MISSING", "nothing done yet")
        browser.redeem("POST", "send-code", 404, step=init["steps"][2]["id"])  # signing in comes first
        session = browser.sign_in(gh_user(5, "mallory"))
        check("mallory" in session["error"] and session["account"] is None, f"another account: {session}")
        session = browser.sign_in(gh_user(6, "eve"))
        # GitHub vouches for the address
        check(session["error"] is None and [s["type"] for s in session["steps"]] == ["PHONE"], f"{session}")
        check(session["steps"][0]["hint"] == "+48 ••• 789", f"{session}")
        browser.confirm(session["steps"][0], "+48123456789")
        # what this browser has proven doesn't count for another one with the same code
        thief = Browser(self.https)
        check(len(thief.redeem("POST", "init", redeem_code=inv["redeem_code"])["steps"]) == 3, "another browser")
        self.eve = browser.collect(self.workdir, "eve", "/CN=eve@e2e.test", "email:eve@e2e.test")
        check(not thief.redeem("GET", "session")["active"], "redeemed in the meantime")
        listed = {i["id"]: i for i in self.admin("GET", "invitations")["invitations"]}[inv["id"]]
        check((listed["created_by"], listed["account"], listed["verify_phone"], listed["self_service"])
              == ("tinyadmin", "eve (GitHub)", "+48123456789", False), f"{listed}")
        # by a SAN with its type
        for subject, expected in (("email:eve@e2e.test", True), ("dns:eve@e2e.test", False)):
            found = self.admin("GET", "invitations?" + urllib.parse.urlencode({"subject": subject}))["invitations"]
            check((inv["id"] in [i["id"] for i in found]) == expected, f"invitations of {subject!r}: {found}")

        # by the account's address, which the provider doesn't vouch for
        inv = self.invite("guests", **to_email("kim@e2e.test"), sign_in={"provider": "GitHub", "email": "kim@e2e.test"})
        browser = Browser(self.https)
        browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
        check(browser.sign_in(gh_user(7, "joe"))["error"], "another address")
        session = browser.sign_in(gh_user(8, "kim", verified=False))
        check([s["type"] for s in session["steps"]] == ["EMAIL"], f"unverified address: {session}")
        browser.confirm(session["steps"][0], "kim@e2e.test")
        check(browser.redeem("GET", "session")["steps"] == [], "verified")
        # deleting the invitation ends it
        self.admin("DELETE", f"invitations/{inv['id']}", 204)
        browser.redeem("POST", "start", 403)

        # wrong codes count for the invitation, whichever code and browser they are entered for
        inv = self.invite("guests", **to_email("guess@e2e.test"), verify_email="guess@e2e.test", verify_phone="+48 500 600 700")
        browsers = [Browser(self.https), Browser(self.https)]
        for browser, (number, to) in zip(browsers, enumerate(("guess@e2e.test", "+48500600700"))):
            id_ = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])["steps"][number]["id"]
            browser.redeem("POST", "send-code", 204, step=id_)
            right = browser.sent_code(to)
            wrong = "000000" if right != "000000" else "000001"
            for _ in range(2):
                check(code_of(browser.redeem("POST", "verify-code", 400, step=id_, code=wrong)) == "CODE_WRONG", "wrong code")
        check(code_of(browser.redeem("POST", "verify-code", 403, step=id_, code=wrong)) == "TOO_MANY_WRONG_CODES", "the fifth")
        check(code_of(browser.redeem("POST", "verify-code", 403, step=id_, code=right)) == "REDEEM_CODE_EXPIRED", "right code")
        check(code_of(Browser(self.https).redeem("POST", "init", 403, redeem_code=inv["redeem_code"])) == "REDEEM_CODE_EXPIRED",
              "the invitation code")
        listed = {i["id"]: i for i in self.admin("GET", "invitations")["invitations"]}[inv["id"]]
        check(listed["status"] == "EXCEPTION" and "wrong one-time codes" in listed["error_message"], f"{listed}")

        # a message that can't be sent doesn't use up the next attempt
        inv = self.invite("guests", **to_email("sms@e2e.test"), verify_phone="+15005550001")
        browser = Browser(self.https)
        id_ = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])["steps"][0]["id"]
        for _ in range(2):
            check(code_of(browser.redeem("POST", "send-code", 502, step=id_)) == "MESSAGE_NOT_SENT", "Twilio's error")

    @step("operators")
    def operators(self) -> None:
        check(code_of(self.admin("PUT", "admins/tinyadmin/role", 400, role="OPERATOR")) == "LAST_ADMIN", "last administrator")
        inv = self.invite("operators", **named("olga"))
        check(inv["grants_role"] == "OPERATOR", f"{inv}")
        # the certificate would sign in as the administrator
        check(code_of(self.invite("operators", expect=409, subject_mode="DEFAULT", req_default={
            "subject_common_name": "", "subject_alt_names": ["email:olga@e2e.test", "dns:tinyadmin"]})) == "PANEL_NAME_OF_ANOTHER",
            "an administrator's name after the operator's")

        # a name can't become an operator's while an ordinary certificate with it is being issued
        def set_status(status: str) -> None:
            self.dc("exec", "-T", "db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "tinypki", "-c",
                    f"UPDATE tinyinvitation SET status = '{status}' WHERE id = {ordinary['id']}")

        both = {"subject_mode": "DEFAULT", "req_default": {"subject_common_name": "", "subject_alt_names": ["email:race@e2e.test"]}}
        ordinary = self.invite("guests", **to_email("race@e2e.test"))
        token = self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": ordinary["redeem_code"]})["token"]
        set_status("LOCKED")
        check("being issued" in self.invite("operators", expect=409, **both)["error"]["message"], "issued at the same time")
        set_status("OPENED")
        promoted = self.invite("operators", **both)
        # and the other way round
        self.https.json("POST", "/public/api/redeem/client-side", expect=500,
                        body={"token": token, "csr": open(new_csr(self.workdir, "race", "/CN=race@e2e.test", "email:race@e2e.test")[1]).read()})
        self.admin("DELETE", f"invitations/{promoted['id']}", 204)
        check("another role" in self.invite("admin", expect=409, **named("olga"))["error"]["message"], "other role")
        self.olga = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "olga", "/CN=olga", "DNS:olga")
        check(self.https.json("GET", "/api/me", cert=self.olga)["role"] == "OPERATOR", "role")

        for path in ("x509/certs", f"x509/certs/{serial_of(self.adm[0])}", "x509/authorities", "invitations", "accounts", "index/status"):
            self.admin("GET", path, cert=self.olga)
        check([b["name"] for b in self.admin("GET", "blueprints", cert=self.olga)["blueprints"]] == ["guests"], "blueprints")
        for path in ("admins", "provisioners", "identity-providers", "identity-provider-test", "key-algorithms", "step-ca",
                     "step-ca/crl", "step-ca/provisioners", "step-ca/policy", "step-ca/admins"):
            status, content, _ = self.https.request("GET", f"/api/{path}", cert=self.olga)
            check(status in (403, 404) and (status == 404 or b"ADMIN_ROLE_REQUIRED" in content), f"{path}: {status}")
        self.admin("PUT", "admins/olga/role", 403, self.olga, role="ADMIN")
        self.admin("POST", "blueprints", 403, self.olga, name="mine", **self.blueprint)
        self.admin("DELETE", "blueprints/guests", 403, self.olga)
        check("Operators" in self.invite("members", self.olga, 403, **named("x.lan"))["error"]["message"], "blueprint not for operators")
        self.invite("admin", self.olga, 403, **named("olga2"))
        self.invite("operators", self.olga, 403, **named("olga2"))
        inv = self.invite("guests", self.olga, **to_email("fay@e2e.test"))
        fay = redeem_client_side(self.https, self.workdir, inv["redeem_code"], "fay", "/CN=fay@e2e.test", "email:fay@e2e.test")
        pending = self.invite("admin", **named("second"))["id"]
        check("panel" in self.admin("DELETE", f"invitations/{pending}", 403, self.olga)["error"]["message"], "panel invitation")
        self.admin("DELETE", f"invitations/{self.invite('guests', self.olga, **to_email('gus@e2e.test'))['id']}", 204, self.olga)

        def revoke(cert, who, expect: int = 200):
            return self.admin("POST", "x509/revoke", expect, who, serial_no=serial_of(cert[0]), reason="superseded")

        for protected in (self.adm, self.olga):
            check(code_of(revoke(protected, self.olga, 403)) == "PANEL_USER_PROTECTED", "panel user's certificate")
        revoke(fay, self.olga)

    @step("panel users have a certificate for services, too")
    def panel_users_as_collaborators(self) -> None:
        uma = {"subject_mode": "DEFAULT", "req_default": {"subject_common_name": "", "subject_alt_names": ["email:uma@e2e.test"]}}
        code = self.invite("operators", **uma)["redeem_code"]
        panel = redeem_client_side(self.https, self.workdir, code, "uma-panel", "/", "email:uma@e2e.test")
        settings = {**self.blueprint, "provisioner_name": "collaborators", "subject_mode": "SIMPLE_EMAIL", "available_to_operators": True}
        by_account = {**self.members, "max_certificates": 1}
        self.admin("POST", "blueprints", 201, name="for-services", **settings, self_service=by_account)
        check(code_of(self.invite("guests", expect=400, **to_email("uma@e2e.test"))) == "NAME_IS_ADMIN", "it would sign in to the panel")
        check(code_of(self.invite("for-services", self.olga, 403, **to_email("uma@e2e.test"))) == "PANEL_USER_PROTECTED", "by an operator")
        code = self.invite("for-services", **to_email("uma@e2e.test"))["redeem_code"]
        invited = redeem_client_side(self.https, self.workdir, code, "uma-invited", "/CN=uma@e2e.test", "email:uma@e2e.test")

        browser = Browser(self.https)
        offers = {o["blueprint"]: o["problem"] for o in browser.sign_in(gh_user(51, "uma", "staff"), "GitHub")["offers"]}
        check(offers["for-services"] is None, f"{offers}")
        check(code_of(browser.redeem("POST", "start", 400, blueprint="members")) == "NAME_IS_ADMIN", "self-service with another provisioner")
        own = browser.collect(self.workdir, "uma-own", "/CN=uma", "email:uma@e2e.test", blueprint="for-services")
        check([self.https.json("GET", "/api/me", cert=c)["role"] for c in (panel, invited, own)] == ["OPERATOR", None, None], "only one is for the panel")
        for archived, expected in ((True, False), (False, True)):
            self.admin("PUT", "blueprints/for-services/archived", 204, archived=archived)
            offers = [o["blueprint"] for o in browser.redeem("GET", "session")["offers"]]
            check(("for-services" in offers) is expected, f"self-service, archived={archived}: {offers}")

        # a username isn't confirmed
        other = Browser(self.https)
        other.sign_in({**gh_user(52, "olga", "staff"), "emails": [{"email": "o52@e2e.test", "primary": True, "verified": True}]}, "GitHub")
        check(code_of(other.redeem("POST", "start", 400, blueprint="for-services")) == "NAME_IS_ADMIN", "a panel user's name as a username")

        check(code_of(self.admin("PUT", "provisioners/collaborators/sign-in", 409, allowed=True)) == "ADMIN_NAME_HAS_CERTIFICATES",
              "these would sign in to the panel then")
        self.admin("PUT", "blueprints/for-services", **settings)
        account = self.admin("GET", "accounts?search=uma@")["accounts"][0]["id"]
        self.admin("POST", f"accounts/{account}/block", 403, self.olga)

        # removing them from the panel leaves the rest
        pending = self.invite("for-services", **to_email("uma@e2e.test"))
        self.admin("DELETE", "admins/uma@e2e.test", 204)
        person = self.admin("GET", "people/uma@e2e.test")
        check((person["panel_role"], {c["serial_no"] for c in person["certificates"]}, [a["id"] for a in person["accounts"]],
               [i["id"] for i in person["invitations"]])
              == (None, {serial_of(invited[0]), serial_of(own[0])}, [account], [pending["id"]]), f"{person}")
        check({c["blueprint"] for c in person["certificates"]} == {"for-services"}, f"{person}")

        for cert, invitation in ((invited, {"blueprint_name": "for-services", "self_service": False, "created_by": "tinyadmin"}),
                                 (own, {"blueprint_name": "for-services", "self_service": True, "created_by": None}), (panel, None)):
            shown = self.admin("GET", f"x509/certs/{serial_of(cert[0])}")
            check(shown["identities"] == ["uma@e2e.test"] and (not invitation or shown["invitation"].items() >= invitation.items()), f"{shown}")

        # a panel user again, and then all of it at once
        code = self.invite("operators", **uma)["redeem_code"]
        panel = redeem_client_side(self.https, self.workdir, code, "uma-panel2", "/", "email:uma@e2e.test")
        check(code_of(self.admin("POST", "people/uma@e2e.test/end-access", 403, self.olga)) == "PANEL_USER_PROTECTED", "by an operator")
        check(code_of(self.admin("POST", "people/tinyadmin/end-access", 400)) == "LAST_ADMIN", "the last administrator")
        self.admin("POST", "people/UMA@e2e.test/end-access", 204)
        empty = self.admin("GET", "people/uma@e2e.test")
        check((empty["certificates"], empty["invitations"], empty["panel_role"]) == ([], [], None), f"{empty}")
        check([a["blocked"] for a in empty["accounts"]] == [True], f"{empty}")
        for cert in (panel, invited, own):
            status, content, _ = self.https.request("GET", "/api/me", cert=cert)
            check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"revoked: {status} {content[:200]!r}")
        self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": pending["redeem_code"]}, expect=403)
        check("uma@e2e.test" not in [a["identity"] for a in self.admin("GET", "admins")["admins"]], "not a panel user")
        self.admin("POST", "people/nobody@e2e.test/end-access", 204)

    @step("archiving and deleting blueprints")
    def deleting_blueprints(self) -> None:
        settings = {**self.blueprint, "provisioner_name": "collaborators", "subject_mode": "SIMPLE_EMAIL"}
        self.admin("POST", "blueprints", 201, name="old", **settings)
        code = self.invite("old", **to_email("vic@e2e.test"))["redeem_code"]
        vic = redeem_client_side(self.https, self.workdir, code, "vic", "/CN=vic@e2e.test", "email:vic@e2e.test")
        pending = self.invite("old", **to_email("vic@e2e.test"))
        # opened in a browser
        self.https.json("POST", "/public/api/redeem/init", body={"redeem_code": pending["redeem_code"]})

        def refused(*reasons: str) -> None:
            message = self.admin("DELETE", "blueprints/old", 400)["error"]["message"]
            check(all(r in message for r in reasons), f"why it can't be deleted: {message}")

        refused("1 valid certificate and 1 pending invitation.")
        self.admin("PUT", "blueprints/old/archived", 204, archived=True)
        check(code_of(self.invite("old", expect=409, **to_email("vic@e2e.test"))) == "BLUEPRINT_ARCHIVED", "a new invitation")
        check(self.admin("PUT", "blueprints/old", **settings)["archived"], "changing the settings doesn't undo it")
        check(self.https.request("GET", "/api/me", cert=vic)[0] == 200, "its certificate works")
        self.admin("DELETE", f"invitations/{pending['id']}", 204)
        refused("1 valid certificate.")
        self.admin("POST", "x509/revoke", serial_no=serial_of(vic[0]), reason="superseded")
        self.admin("POST", "access-groups", 201, name="old", rules=[{"blueprints": ["old"]}])
        refused("Access groups")
        self.admin("DELETE", "access-groups/old", 204)
        self.admin("DELETE", "blueprints/old", 204)
        check("old" not in [b["name"] for b in self.admin("GET", "blueprints")["blueprints"]], "deleted")
        check(not [i for i in self.admin("GET", "invitations")["invitations"] if i["blueprint_name"] == "old"], "its invitations")
        check(self.admin("GET", f"x509/certs/{serial_of(vic[0])}")["revocation"], "the certificate is still known")

    @step("filters of certificates and invitations")
    def filters(self) -> None:
        code = self.admin("POST", "invitations/collaborators", **to_email("flt-100%@e2e.test"), not_after="60d")["redeem_code"]
        first = serial_of(redeem_client_side(self.https, self.workdir, code, "flt", "/CN=flt-100%@e2e.test", "email:flt-100%@e2e.test")[0])
        code = self.invite("guests", **to_email("flt-100x@e2e.test"), not_after="10d")["redeem_code"]
        second = serial_of(redeem_client_side(self.https, self.workdir, code, "flt2", "/CN=flt-100x@e2e.test", "email:flt-100x@e2e.test")[0])
        self.invite("guests", **to_email("flt-pending@e2e.test"))
        self.admin("DELETE", f"invitations/{self.invite('guests', **to_email('flt-deleted@e2e.test'))['id']}", 204)

        def certificates(query: str) -> list[str]:
            result = self.admin("GET", f"x509/certs?search=flt-&{query}", cert=self.olga)["result"]
            check(result["count"] == len(result["data"]), f"{query}: count")
            return sorted(c["serial_no"] for c in result["data"])

        check(certificates("") == certificates("status=VALID") == sorted([first, second]), "valid")
        check((certificates("status=EXPIRING"), certificates("blueprint=collaborators")) == ([second], [first]), "expiring, blueprint")
        check(certificates("blueprint=guests&blueprint=collaborators") == sorted([first, second]), "two blueprints")
        self.admin("POST", "x509/revoke", serial_no=second, reason="superseded")
        check((certificates("status=REVOKED"), certificates("status=EXPIRING"), certificates("status=EXPIRED"), certificates("status=VALID"))
              == ([second], [], [], [first]), "revoked")
        check(certificates("status=REVOKED&status=VALID") == sorted([first, second]), "two statuses")
        self.admin("GET", "x509/certs?status=x", 422)

        def invitations(query: str) -> set[str]:
            return {i["subject_common_name"].removesuffix("@e2e.test") for i in self.admin("GET", f"invitations?search=FLT-&{query}")["invitations"]}

        check(invitations("") == {"flt-100%", "flt-100x", "flt-pending", "flt-deleted"}, f"{invitations('')}")
        check((invitations("status=CREATED"), invitations("status=DELETED&status=CREATED")) == ({"flt-pending"}, {"flt-pending", "flt-deleted"}), "status")
        check((invitations("status=ISSUED&blueprint=collaborators"), invitations("status=EXPIRED")) == ({"flt-100%"}, set()), "blueprint")
        by_olga = self.admin("GET", "invitations?created_by=olga")
        check({i["created_by"] for i in by_olga["invitations"]} == {"olga"} and {"olga", "tinyadmin"} <= set(by_olga["creators"]), "created by")
        check([i["subject_common_name"] for i in self.admin("GET", "invitations?search=100%25")["invitations"]] == ["flt-100%@e2e.test"],
              "a part of the name is taken as it is")

    @step("old invitations and accounts are deleted")
    def old_records(self) -> None:
        def sql(query: str) -> list[str]:
            return self.dc("exec", "-T", "db", "psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "tinypki", "-c", query).stdout.split()

        kept, unused = (self.invite("guests", **to_email("old@e2e.test"))["id"] for _ in range(2))
        issued = [int(i) for i in sql("SELECT id FROM tinyinvitation WHERE status = 'ISSUED' AND account_id IS NULL ORDER BY id LIMIT 2")]
        sql("INSERT INTO account (issuer, subject, provider_name, username, blocked, created_at, last_sign_in_at) SELECT 'https://old.test', name, "
            "'Old', name, name = 'blocked', now(), now() - days * interval '1 day' FROM (VALUES ('gone', 400), ('blocked', 400), ('recent', 300), "
            "('has-invitation', 400)) AS v (name, days)")
        sql(f"UPDATE tinyinvitation SET expires_at = now() - interval '400 days' WHERE id IN ({unused}, {issued[0]}, {issued[1]})")
        sql(f"UPDATE tinyinvitation SET account_id = (SELECT id FROM account WHERE username = 'has-invitation') WHERE id = {issued[0]}")
        # the index gets its real date back below
        ended = f"serial_no = (SELECT serial_no FROM tinyinvitation WHERE id = {issued[1]})"
        serial, date = sql(f"SELECT serial_no, to_char(time_not_after, 'YYYY-MM-DD\"T\"HH24:MI:SS') FROM certificate WHERE {ended}")[0].split("|")
        sql(f"UPDATE certificate SET time_not_after = now() - interval '400 days' WHERE serial_no = '{serial}'")
        self.dc("exec", "-T", "-w", "/webapp", "webapp", "python3", "-c", "from app.internal.records import _prune; _prune()")
        sql(f"UPDATE certificate SET time_not_after = '{date}' WHERE serial_no = '{serial}'")
        left = {int(i) for i in sql(f"SELECT id FROM tinyinvitation WHERE id IN ({kept}, {unused}, {issued[0]}, {issued[1]})")}
        check(left == {kept, issued[0]}, f"invitations: {left} of {kept}, {unused}, {issued}")
        accounts = set(sql("SELECT username FROM account WHERE provider_name = 'Old'"))
        check(accounts == {"blocked", "recent", "has-invitation"}, f"accounts: {accounts}")
        sql(f"UPDATE tinyinvitation SET account_id = NULL WHERE id = {issued[0]}")
        sql("DELETE FROM account WHERE provider_name = 'Old'")
        self.admin("DELETE", f"invitations/{kept}", 204)

    @step("webhooks about certificates that expire soon, and expiry dates apart from each other")
    def expiry(self) -> None:
        mock = Http(MOCK_URL, self.https.cafile)

        def received(path: str) -> list[dict]:
            return [h for h in mock.json("GET", "/control/hooks") if h["path"] == f"/hook/{path}"]

        def issue(blueprint: str, name: str) -> Certificate:
            code = self.invite(blueprint, **named(name))["redeem_code"]
            return redeem_client_side(self.https, self.workdir, code, name, f"/CN={name}", f"DNS:{name}")

        settings = {"provisioner_name": "tinypki", "subject_mode": "DEFAULT", "not_after": "2h", "available_to_operators": True}
        self.admin("POST", "blueprints", 201, name="short", **settings)
        first, revoked = issue("short", "first.lan"), issue("short", "revoked.lan")
        self.admin("POST", "x509/revoke", serial_no=serial_of(revoked[0]), reason="superseded")
        for wrong in ({"url": "ftp://x"}, {"before": ["2h"]}, {"before": []}):
            self.admin("PUT", "blueprints/short", 422, **settings,
                       expiry_webhook={"url": f"{MOCK_URL}/hook/a", "before": ["1h"], **wrong})
        self.admin("PUT", "blueprints/short", **settings, expiry_webhook={"url": f"{MOCK_URL}/hook/a", "before": ["7199s"]})
        wait_until(lambda: received("a"), "the webhook to be called", timeout=30)
        body = json.loads(received("a")[0]["body"])
        check([c["serial_no"] for c in body["certificates"]] == [serial_of(first[0])], f"only the one that isn't revoked: {body}")
        check((body["event"], body["blueprint"]) == ("certificates_expiring", "short") and "first.lan" in body["text"], f"{body}")
        secret = self.admin("POST", "webhooks/secret", url=f"{MOCK_URL}/hook/a")["secret"]
        signature = hmac.new(secret.encode(), received("a")[0]["body"].encode(), hashlib.sha256).hexdigest()
        check(received("a")[0]["signature"] == f"sha256={signature}", "signature")

        # what a broken server didn't get is sent again
        broken = {"url": f"{MOCK_URL}/hook/broken", "before": ["7199s", "7190s"]}
        self.admin("PUT", "blueprints/short", **settings, expiry_webhook=broken)
        wait_until(lambda: len(received("broken")) > 1, "the webhook to be called again", timeout=30)
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout
        check("aren't reported yet: 1 for blueprint:short" in out, out)
        self.admin("PUT", "blueprints/short", **settings, expiry_webhook={**broken, "url": f"{MOCK_URL}/hook/b"})
        wait_until(lambda: received("b"), "the other server to be told", timeout=30)
        time.sleep(5)
        check((len(received("a")), len(received("b"))) == (1, 1), "once for each time before the end")
        for path, delivered in (("b", True), ("broken", False)):
            answer = self.admin("POST", "webhooks/test", url=f"{MOCK_URL}/hook/{path}")
            check(answer["delivered"] == delivered, f"test: {answer}")
        # the address may be a secret
        check(self.admin("GET", "webhooks/ca-expiry", 403, cert=self.olga)["error"]["code"] == "ADMIN_ROLE_REQUIRED", "for administrators")
        seen = {b["name"]: b["expiry_webhook"] for b in self.admin("GET", "blueprints", cert=self.olga)["blueprints"]}
        check(seen["short"] is None, f"an operator sees {seen}")

        # Step CA's own certificates
        check(self.admin("GET", "webhooks/ca-expiry") == {"webhook": None}, "nobody is told by default")
        ends = [datetime.fromisoformat(a["time_not_after"] + "+00:00") for a in self.admin("GET", "x509/authorities")["authorities"]]
        before = int((max(ends) - datetime.now(timezone.utc)).total_seconds()) + 30
        self.admin("PUT", "webhooks/ca-expiry", webhook={"url": f"{MOCK_URL}/hook/ca", "before": [f"{before}s"]})
        wait_until(lambda: received("ca"), "the webhook about the CA to be called", timeout=30)
        body = json.loads(received("ca")[0]["body"])
        check(body["event"] == "ca_certificates_expiring" and sorted(c["type"] for c in body["certificates"]) == ["INTERMEDIATE", "ROOT"],
              f"{body}")
        self.admin("PUT", "webhooks/ca-expiry", webhook=None)

        # a year or up to a tenth less
        self.admin("POST", "blueprints", 201, name="year", **{**settings, "not_after": "1y"})
        exact = {**settings, "not_after": "1y", "spread_expiry": False}
        self.admin("POST", "blueprints", 201, name="exact-year", **exact)
        for blueprint in ("year", "exact-year"):
            found = []
            for n in range(5):
                cert = self.admin("GET", f"x509/certs/{serial_of(issue(blueprint, f'{blueprint}-{n}.lan')[0])}")
                found.append(datetime.fromisoformat(cert["time_not_after"]) - datetime.fromisoformat(cert["time_not_before"]))
            year = timedelta(days=365)
            least = year * 0.9 if blueprint == "year" else year
            check(all(least - timedelta(seconds=5) <= f <= year + timedelta(seconds=5) for f in found), f"{blueprint}: {found}")
            check((max(found) - min(found) > timedelta(minutes=2)) == (blueprint == "year"), f"{blueprint}: {found}")

    @step("blocking an account revokes its certificates")
    def blocking_an_account(self) -> None:
        accounts = {(a["provider_name"], a["username"], a["subject"]): a for a in self.admin("GET", "accounts", cert=self.olga)["accounts"]}
        ann_account = accounts["GitHub", "ann", "1"]
        check(len(ann_account["valid_certificates"]) == 2, f"{ann_account}")
        check([a["username"] for a in self.admin("GET", "accounts?search=EVE@")["accounts"]] == ["eve"], "search")

        def ids(query: str) -> set[int]:
            result = self.admin("GET", f"accounts?{query}", cert=self.olga)
            check(result["count"] == len(result["accounts"]), f"{query}: count")
            return {a["id"] for a in result["accounts"]}

        ann_id, everybody, serial = ann_account["id"], ids(""), ann_account["valid_certificates"][0]
        valid = {a["id"] for a in accounts.values() if a["valid_certificates"]}
        check(ids(f"search={serial}") == ids(f"search={int(serial):x}") == {ann_id}, "serial number, decimal and hexadecimal")
        check(ids("status=WITH_CERTIFICATES") == valid and ids("status=WITHOUT_CERTIFICATES") == everybody - valid, "certificates")
        check(ids("status=BLOCKED") == {a["id"] for a in accounts.values() if a["blocked"]}, "blocked")
        check(ids("status=WITH_CERTIFICATES&status=WITHOUT_CERTIFICATES") == everybody, "two statuses")
        check(ids("provider=GitHub") == {a["id"] for a in accounts.values() if a["provider_name"] == "GitHub"}, "provider")
        check(ann_id in ids("blueprint=members") and ids("blueprint=no-such") == set(), "blueprint")
        check(set(self.admin("GET", "accounts?search=EVE@")["providers"]) == {a["provider_name"] for a in accounts.values()}, "providers")
        invitations = self.admin("GET", f"invitations?search={serial}", cert=self.olga)["invitations"]
        check([i["serial_no"] for i in invitations] == [serial], "invitation with this certificate")
        check(self.admin("GET", f"invitations?search=%23{invitations[0]['id']}")["invitations"] == invitations, "invitation's id")
        found = self.admin("GET", "invitations?search=ann@")["invitations"]
        check(serial in {i["serial_no"] for i in found}, "account of an invitation")
        ready = Browser(self.https)
        ready.sign_in(self.ann, "GitHub")
        self.admin("POST", f"accounts/{ann_account['id']}/block", 204, self.olga)
        check(self.admin("GET", "accounts?search=ann@")["accounts"][0]["valid_certificates"] == [], "revoked")
        status, content, _ = self.https.request("GET", "/api/me", cert=self.ann_cert)
        check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"revoked certificate: {status} {content[:200]!r}")
        check(code_of(ready.redeem("POST", "start", 403, blueprint="members")) == "ACCOUNT_BLOCKED", "signed in before")
        check("any more" in Browser(self.https).sign_in(self.ann, "GitHub")["error"], "signs in again")
        self.admin("POST", f"accounts/{ann_account['id']}/unblock", 204, self.olga)
        check(ready.sign_in(self.ann, "GitHub")["offers"][0]["problem"] is None, "unblocked")
        # between signing in and getting the certificate
        init = ready.redeem("POST", "start", blueprint="members")
        self.admin("POST", f"accounts/{ann_account['id']}/block", 204, self.olga)
        _, csr = new_csr(self.workdir, "late", "/CN=ann", "email:ann@e2e.test")
        check(ready.request("POST", "/public/api/redeem/client-side",
                            body={"token": init["token"], "csr": open(csr).read()})[0] == 403, "blocked in the meantime")
        check(serial_of(self.eve[0]) in next(a for a in self.admin("GET", "accounts")["accounts"]
                                             if a["username"] == "eve")["valid_certificates"], "others keep theirs")

        # revoking one certificate, together with the account that got it
        pia, browser = gh_user(50, "pia", "staff"), Browser(self.https)
        browser.sign_in(pia, "GitHub")
        first, second = (browser.collect(self.workdir, f"pia{n}", "/CN=pia", "email:pia@e2e.test", blueprint="members") for n in (1, 2))
        shown = self.admin("GET", f"x509/certs/{serial_of(first[0])}", cert=self.olga)["account"]
        check((shown["name"], shown["provider_name"], shown["blocked"]) == ("pia", "GitHub", False), f"{shown}")
        self.admin("POST", "x509/revoke", serial_no=serial_of(first[0]), reason="superseded")
        browser.sign_in(pia, "GitHub")
        check(browser.redeem("GET", "session")["offers"][0]["problem"] is None, "only revoked: another one is possible")
        check(self.admin("GET", "accounts?search=pia@")["accounts"][0]["valid_certificates"] == [serial_of(second[0])], "the other one")
        # also one that is revoked already
        both = {"serial_no": serial_of(first[0]), "reason": "superseded", "block_account": True}
        self.admin("POST", "x509/revoke", cert=self.olga, **both)
        account = self.admin("GET", "accounts?search=pia@")["accounts"][0]
        check((account["blocked"], account["valid_certificates"]) == (True, []), f"{account}")
        check("any more" in Browser(self.https).sign_in(pia, "GitHub")["error"], "blocked")
        check("no account" in self.admin("POST", "x509/revoke", 400, **{**both, "serial_no": serial_of(self.adm[0])})["error"]["message"],
              "a certificate without an account")

        self.admin("PUT", "admins/olga/role", 204, role="ADMIN")
        self.admin("GET", "admins", cert=self.olga)
        self.admin("PUT", "admins/olga/role", 204, role="OPERATOR")
        self.admin("GET", "admins", 403, self.olga)

    @step("deleting identity providers ends access through them")
    def deleting_identity_providers(self) -> None:
        def certificates(username: str) -> list[str]:
            return next(a for a in self.admin("GET", "accounts")["accounts"] if a["username"] == username)["valid_certificates"]

        def self_service_of(name: str):
            return next(b for b in self.admin("GET", "blueprints")["blueprints"] if b["name"] == name)["self_service"]

        path = "identity-providers/Work%20%2F%20SSO"
        zoe_browser = Browser(self.https)
        zoe_browser.sign_in(self.zoe, "Work / SSO")
        check(self.admin("GET", f"{path}/usage") == {"blueprints": ["it"], "pending_invitations": 0, "valid_certificates": 1,
                                                     "panel_certificates": 0}, "usage")
        self.admin("DELETE", path, 204)
        check(self_service_of("it") is None and self_service_of("members"), "only this provider's blueprint")
        check(len(certificates("zoe")) == 1, "certificates stay valid")
        zoe_browser.redeem("POST", "start", 403, blueprint="it")

        # a panel user's certificate, a certificate about to be issued, and an invitation that is half-way redeemed
        inv = self.invite("operators", **named("otto"), sign_in={"provider": "GitHub", "username": "otto"})
        browser = Browser(self.https)
        browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
        browser.sign_in(gh_user(9, "otto"))
        otto = browser.collect(self.workdir, "otto", "/CN=otto", "DNS:otto")
        late, half = Browser(self.https), Browser(self.https)
        late.sign_in(gh_user(10, "lea", "staff"), "GitHub")
        init = late.redeem("POST", "start", blueprint="members")
        half.redeem("POST", "init", redeem_code=self.invite("guests", **to_email("hal@e2e.test"), sign_in={
            "provider": "GitHub", "username": "hal"})["redeem_code"])
        check(half.sign_in(gh_user(11, "hal"))["error"] is None, "signed in")
        usage = self.admin("GET", "identity-providers/GitHub/usage")
        check(usage == {"blueprints": ["members"], "pending_invitations": 1, "valid_certificates": 1,
                        "panel_certificates": 1}, f"{usage}")
        self.admin("DELETE", "identity-providers/GitHub?revoke_certificates=true", 204)
        check(self_service_of("members") is None and self.admin("GET", "identity-providers")["providers"] == [], "deleted")
        check(certificates("eve") == [] and len(certificates("otto")) == 1, "revoked, except for panel users")
        check(self.https.json("GET", "/api/me", cert=otto)["role"] == "OPERATOR", "panel user")
        _, csr = new_csr(self.workdir, "lea", "/CN=lea", "email:lea@e2e.test")
        check(late.request("POST", "/public/api/redeem/client-side",
                           body={"token": init["token"], "csr": open(csr).read()})[0] == 403, "about to be issued")
        half.redeem("POST", "start", 403)
        check(Browser(self.https).redeem("GET", "providers") == {"providers": [], "invitations": True}, "no self-service")
        self.admin("DELETE", "identity-providers/GitHub", 404)

    def switches(self, *on: str, sign_in: tuple[str, ...] = ("OIDC", "OAUTH")) -> None:
        """Restart the webapp with these switches on and the others off, and with signing in by these protocols."""
        self.dc.env.update({f"TINYPKI_{name}": "true" if name in on else "" for name in SWITCHES})
        self.dc.env.update({f"TINYPKI_ENABLE_{name}": "true" if name in sign_in else "" for name in ("OIDC", "OAUTH")})
        self.dc("up", "-d", "--no-deps", "--wait", "webapp")
        wait_until(lambda: self.https.request("GET", "/public/healthz")[0] == 200, "the webapp", interval=0.5)

    def issue(self, browser: Browser, init: dict, name: str, subject: str, san: str, expect: int = 200) -> dict:
        _, csr = new_csr(self.workdir, name, subject, san)
        return browser.redeem("POST", "client-side", expect, token=init["token"], csr=open(csr).read())

    @step("switches: OpenID Connect and OAuth 2.0")
    def switch_sign_in(self) -> None:
        self.admin("POST", "identity-providers", 201, name="Hub", **GITHUB)
        self.admin("POST", "identity-providers", 201, name="SSO", **OIDC)
        self.hub = {**self.blueprint, "self_service": {**self.members, "provider": "Hub", "max_certificates": 9}}
        sso = {**self.blueprint, "self_service": {"provider": "SSO", "subject_alt_names": ["email:{email}"], "conditions": []}}
        self.admin("POST", "blueprints", 201, name="hub", **self.hub)
        self.admin("POST", "blueprints", 201, name="sso", **sso)
        check(self.admin("GET", "me")["disabled_features"] == [], "everything is on")

        # half-way when the switch is thrown: signed in, and with a token that only needs a CSR
        half, self.late = Browser(self.https), Browser(self.https)
        half.sign_in(employee(1), "SSO")
        self.late.sign_in(employee(2), "SSO")
        self.token = self.late.redeem("POST", "start", blueprint="sso")

        self.switches(sign_in=("OAUTH",))
        check(self.admin("GET", "me")["disabled_features"] == ["OIDC"], "shown in the panel")
        check(Browser(self.https).redeem("GET", "providers") == {"providers": ["Hub"], "invitations": True}, "only OAuth 2.0")
        refused(Browser(self.https).redeem("GET", "sign-in?provider=SSO", 403))
        check(not half.redeem("GET", "session")["active"], "signed in before")
        refused(half.redeem("POST", "start", 403, blueprint="sso"))
        refused(self.issue(self.late, self.token, "sw2", "/CN=sw2@e2e.test", "email:sw2@e2e.test", 403))
        refused(self.admin("POST", "identity-providers/SSO/test", 403))
        refused(self.admin("PUT", "identity-providers/SSO", 403, **OIDC))
        refused(self.admin("PUT", "identity-providers/Hub", 403, **OIDC))
        refused(self.admin("POST", "identity-providers", 403, name="More", **OIDC))
        refused(self.admin("POST", "blueprints", 403, name="more", **sso))
        self.admin("PUT", "blueprints/sso", **{**sso, "not_after": "20d"})  # what is there already may stay
        options = self.admin("GET", "invitation-options")
        check((options["identity_providers"], options["disabled_identity_providers"]) == (["Hub"], ["SSO"]), f"{options}")
        check(len(self.admin("GET", "identity-providers")["providers"]) == 2, "still listed")
        other = Browser(self.https)
        other.sign_in(gh_user(21, "sw21", "staff"), "Hub")
        other.collect(self.workdir, "sw21", "/CN=sw21", "email:sw21@e2e.test", blueprint="hub")

        self.late = Browser(self.https)
        self.late.sign_in(gh_user(22, "sw22", "staff"), "Hub")
        self.token = self.late.redeem("POST", "start", blueprint="hub")
        self.by_hub = self.invite("guests", **to_email("sw23@e2e.test"), sign_in={"provider": "Hub", "username": "sw23"})
        half = Browser(self.https)
        callback = half.to_provider(gh_user(24, "sw24", "staff"),
                                    half.request("GET", "/public/api/redeem/sign-in?provider=Hub")[2]["Location"])

        self.switches(sign_in=("OIDC",))
        check(Browser(self.https).redeem("GET", "providers") == {"providers": ["SSO"], "invitations": True}, "only OpenID Connect")
        refused(half.json("GET", callback, expect=403))
        refused(self.issue(self.late, self.token, "sw22", "/CN=sw22", "email:sw22@e2e.test", 403))
        refused(Browser(self.https).redeem("POST", "init", 403, redeem_code=self.by_hub["redeem_code"]))
        refused(self.admin("POST", "identity-providers/Hub/test", 403))
        other = Browser(self.https)
        other.sign_in(employee(3), "SSO")
        other.collect(self.workdir, "sw3", "/CN=sw3@e2e.test", "email:sw3@e2e.test", blueprint="sso")

    @step("switches: certificates without an invitation")
    def switch_self_service(self) -> None:
        self.switches("DISABLE_SELF_SERVICE")
        check(Browser(self.https).redeem("GET", "providers") == {"providers": [], "invitations": True}, "no buttons")
        for provider in ("Hub", "SSO", "missing"):
            refused(Browser(self.https).redeem("GET", f"sign-in?provider={provider}", 403))
        refused(self.issue(self.late, self.token, "sw22", "/CN=sw22", "email:sw22@e2e.test", 403))
        refused(self.late.redeem("POST", "start", 403, blueprint="hub"))
        refused(self.admin("POST", "blueprints", 403, name="more", **self.hub))
        # signing in still counts in addition to an invitation
        other = Browser(self.https)
        other.redeem("POST", "init", redeem_code=self.by_hub["redeem_code"])
        check(other.sign_in(gh_user(23, "sw23"))["error"] is None, "signed in")
        other.collect(self.workdir, "sw23", "/CN=sw23@e2e.test", "email:sw23@e2e.test")

    @step("switches: invitations")
    def switch_invitations(self) -> None:
        self.switches()
        opened, unused = (self.invite("guests", **to_email(f"{n}@e2e.test")) for n in ("opened", "unused"))
        guest = Browser(self.https)
        token = guest.redeem("POST", "init", redeem_code=opened["redeem_code"])
        self.switches("DISABLE_INVITATIONS")
        for code in (unused["redeem_code"], "AAAA-AAAA-AAAA-AAAA-AAAA"):
            refused(Browser(self.https).redeem("POST", "init", 403, redeem_code=code))
        refused(self.issue(guest, token, "opened", "/CN=opened@e2e.test", "email:opened@e2e.test", 403))
        check("turned off" in json.dumps(self.invite("guests", expect=403, **to_email("no@e2e.test"))), "creating")
        self.admin("GET", "invitations")
        self.admin("DELETE", f"invitations/{unused['id']}", 204)
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "admin-link", "second", check_rc=False)
        check(out.returncode == 1 and "TINYPKI_DISABLE_INVITATIONS" in out.stderr, out.stdout + out.stderr)
        other = Browser(self.https)
        other.sign_in(employee(4), "SSO")
        other.collect(self.workdir, "sw4", "/CN=sw4@e2e.test", "email:sw4@e2e.test", blueprint="sso")

        self.switches("DISABLE_INVITATIONS", sign_in=())
        # correct requests, or portal-dmz would refuse them first
        sent = {"token": "a.b.c.d.e"}
        step_ = {"step": "0" * 16}
        for method, path, body in (("POST", "init", {"redeem_code": "AAAA-AAAA-AAAA-AAAA-AAAA"}), ("POST", "start", {}),
                                   ("POST", "client-side", {**sent, "csr": open(new_csr(self.workdir, "off", "/CN=off.test", "DNS:off.test")[1]).read()}),
                                   ("POST", "server-side", sent), ("POST", "send-code", step_),
                                   ("POST", "verify-code", {**step_, "code": "000000"}), ("GET", "sign-in", {}), ("GET", "callback", {})):
            refused(Browser(self.https).redeem(method, path, 403, **body))
        check(Browser(self.https).redeem("GET", "providers") == {"providers": [], "invitations": False}, "nothing is left")

    @step("switches: services behind the reverse proxy")
    def switch_services(self) -> None:
        self.switches()
        self.admin("POST", "services", 201, name="Kept", hostname=SERVICE_HOST, upstream="http://echo_service:8000",
                   collaborators=["tinyadmin"])
        wait_until(lambda: self.service.request("GET", "/", cert=self.adm)[0] == 200, "the service", timeout=60)
        self.switches("DISABLE_GATEWAY")
        wait_until(lambda: not self.reachable(self.service), "Caddy to stop serving it", timeout=60)
        refused(self.admin("POST", "access-groups", 403, name="more", rules=[]))
        refused(self.admin("PUT", "services/Kept", 403, hostname=SERVICE_HOST, upstream="http://echo_service:8000"))
        # gateway-dmz has the switch too, for requests that still arrive
        self.dc("up", "-d", "--no-deps", "--wait", "gateway-dmz")
        ask = (f'wget -q -O- --header "X-TinyPKI-Proxy: $(cat /run/secrets/proxy/proxy_auth_token) x" '
               f'"http://gateway-dmz:8080/authorize?hostname={SERVICE_HOST}"')
        out = self.dc("exec", "-T", "gateway", "sh", "-c", ask, check_rc=False)
        check(" 403 " in out.stderr, f"gateway-dmz with the switch: {out.stdout} {out.stderr}")
        check(len(self.admin("GET", "services")["services"]) == 1, "still listed")
        self.admin("DELETE", "services/Kept", 204)

    @step("switches: a one-time code is always required")
    def switch_code_required(self) -> None:
        self.switches()
        late = Browser(self.https)
        late.sign_in(employee(5), "SSO")
        token = late.redeem("POST", "start", blueprint="sso")
        plain = self.invite("guests", **to_email("plain@e2e.test"))
        guest = Browser(self.https)
        guest_token = guest.redeem("POST", "init", redeem_code=plain["redeem_code"])
        self.switches("REQUIRE_CODE")
        check(self.admin("GET", "me")["code_required"] is True, "shown in the panel")
        # tokens and invitations from before
        refused(self.issue(late, token, "sw5", "/CN=sw5@e2e.test", "email:sw5@e2e.test", 403), "STEPS_MISSING")
        refused(self.issue(guest, guest_token, "plain", "/CN=plain@e2e.test", "email:plain@e2e.test", 403), "CODE_REQUIRED")
        refused(Browser(self.https).redeem("POST", "init", 403, redeem_code=plain["redeem_code"]), "CODE_REQUIRED")
        for sign_in in ({}, {"sign_in": {"provider": "Hub", "username": "x"}}):
            check("one-time code" in json.dumps(self.invite("guests", expect=403, **to_email("no@e2e.test"), **sign_in)), "no address")
        # the provider vouches for the address, and it still takes a code
        for user, provider, name, subject in ((employee(6), "SSO", "sw6", "/CN=sw6@e2e.test"), (gh_user(27, "sw27", "staff"), "Hub", "sw27", "/CN=sw27")):
            browser = Browser(self.https)
            offer = next(o for o in browser.sign_in(user, provider)["offers"])
            check([s["type"] for s in offer["steps"]] == ["EMAIL"], f"{offer}")
            refused(browser.redeem("POST", "start", 403, blueprint=offer["blueprint"]), "STEPS_MISSING")
            browser.confirm(offer["steps"][0], f"{name}@e2e.test")
            browser.collect(self.workdir, name, subject, f"email:{name}@e2e.test", blueprint=offer["blueprint"])
        # also if the address isn't in the certificate; an account without one gets nothing
        self.admin("POST", "blueprints", 201, name="usernames", **self.blueprint, self_service={
            "provider": "SSO", "common_name": "{username}", "subject_alt_names": ["dns:{username}.e2e.test"], "conditions": []})
        offers = {o["blueprint"]: o for o in Browser(self.https).sign_in(employee(7), "SSO")["offers"]}
        check([s["type"] for s in offers["usernames"]["steps"]] == ["EMAIL"], f"{offers}")
        check(offers["usernames"]["subject_alt_names"] == ["dns:sw7.e2e.test"], f"{offers}")
        # a username with a dot could be the name of any host, unless a domain follows
        dotted = {**employee(9), "claims": {"preferred_username": "intranet.corp"}}
        for template, names in (("dns:{username}", []), ("dns:{username}.test", []), ("dns:{id}.{username}", []),
                                ("dns:{username}.users.e2e.test", ["dns:intranet.corp.users.e2e.test"])):
            self.admin("PUT", "blueprints/usernames", **self.blueprint, self_service={
                "provider": "SSO", "common_name": "{username}", "subject_alt_names": [template], "conditions": []})
            offer = next(o for o in Browser(self.https).sign_in(dotted, "SSO")["offers"] if o["blueprint"] == "usernames")
            check((offer["subject_alt_names"], bool(offer["problem"])) == (names, not names), f"{template}: {offer}")
        self.admin("PUT", "blueprints/usernames", **self.blueprint, self_service={
            "provider": "SSO", "common_name": "{username}", "subject_alt_names": ["dns:{username}.e2e.test"], "conditions": []})
        browser = Browser(self.https)
        offers = browser.sign_in({"sub": "sw-8", "claims": {"preferred_username": "sw8"}, "userinfo": {}}, "SSO")["offers"]
        check([(o["blueprint"], bool(o["problem"]), o["steps"]) for o in offers] == [("usernames", True, [])], f"{offers}")
        refused(browser.redeem("POST", "start", 403, blueprint="usernames"), "CODE_REQUIRED")
        inv = self.invite("guests", **to_email("coded@e2e.test"), verify_phone="+48 700 100 200")
        browser = Browser(self.https)
        init = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
        check(init["token"] is None, "the code of the invitation isn't enough")
        browser.confirm(init["steps"][0], "+48700100200")
        browser.collect(self.workdir, "coded", "/CN=coded@e2e.test", "email:coded@e2e.test")
        link = ("exec", "-T", "webapp", "python", "-m", "app.cli", "admin-link", "second")
        out = self.dc(*link, check_rc=False)
        check(out.returncode == 1 and "--email" in out.stderr, out.stdout + out.stderr)
        out = self.dc(*link, "--email", "second@e2e.test", check_rc=False)
        check(out.returncode == 0 and "Enter the code" in out.stdout, out.stdout + out.stderr)

    @step("switches: a value that isn't clear stops the start")
    def unclear_switch(self) -> None:
        out = self.dc("run", "--rm", "--no-deps", "-e", "TINYPKI_ENABLE_OIDC=maybe", "webapp", "python", "-c", "import app.config",
                      check_rc=False)
        check(out.returncode != 0 and "TINYPKI_ENABLE_OIDC" in out.stderr, out.stdout + out.stderr)
        self.switches()

    @step("doctor, and the database's schema")
    def doctor_and_schema(self) -> None:
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
        check(out.returncode == 0 and "operator" in out.stdout and "accepts the connection" in out.stdout,
              out.stdout + out.stderr)
        events = [json.loads(line) for line in self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "audit").stdout.splitlines()]
        services = [e for e in events if e["event"] == "Service used"]
        check(services and len({(e["serial_no"], e["hostname"], e["time"][:13]) for e in services}) <= len(services) < 100, f"{services}")
        for event in ("Access to a service refused", "Account blocked", "Account blocked after too many wrong one-time codes",
                      "Certificate requested without an invitation", "Service created", "Role of a panel user changed"):
            check(any(e["event"] == event for e in events), f"no event: {event}")
        # the migrations create what the models describe
        out = self.dc("exec", "-T", "webapp", "alembic", "check", check_rc=False)
        check(out.returncode == 0, out.stdout + out.stderr)
