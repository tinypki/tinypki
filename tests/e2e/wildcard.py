"""
A bundle whose portal and services have wildcard certificates from TINYPKI_PUBLIC_ACME with dns-01 (Step CA again), against
mock_dns.py.
"""
import os

from common import (ADMIN_HOST, Certificate, Http, ROOT, Scenario, TinyPKI, WILDCARD_ADMIN_PORT, WILDCARD_DOMAIN,
                    WILDCARD_HOST, WILDCARD_HTTPS_PORT, WILDCARD_HTTP_PORT, WILDCARD_PROJECT, WILDCARD_SERVICES_PORT,
                    WILDCARD_SERVICE_HOST, check, check_gateway, invitation_code, log, no_answer, openssl, redeem_client_side,
                    redirected, run, server_cert, server_serial, step, wait_until)

_OVERRIDE = f"""
services:
  dns-mock:
    image: ghcr.io/tinypki/tinypki:${{TINYPKI_VERSION:-4}}
    command: ["python3", "/mock_dns.py"]
    volumes: ["{os.path.join(ROOT, 'tests', 'e2e', 'mock_dns.py')}:/mock_dns.py:ro"]
  ca:
    dns: ["${{MOCK_DNS:-127.0.0.1}}"]
  wildcard:
    dns: ["${{MOCK_DNS:-127.0.0.1}}"]
    networks: [wildcard, default]
    environment:
      LEGO_CA_CERTIFICATES: /ca/root.pem
      LEGO_DNS_PROPAGATION_WAIT: 1s
    volumes: ["portal-files:/ca:ro"]
"""


def names_and_key(port: int, host: str) -> tuple[str, str]:
    pem = server_cert(port, host)
    return (openssl("x509", "-noout", "-ext", "subjectAltName", input=pem).split("\n")[1].strip(),
            openssl("x509", "-noout", "-pubkey", input=pem))


class Wildcard(Scenario):
    adm: Certificate  # tinyadmin, the first administrator
    portal_key: str  # the public key in the portal's certificate

    def __init__(self, args, workdir: str):
        os.chmod(workdir, 0o755)
        credentials = os.path.join(workdir, "dns.env")
        open(credentials, "w").write("HTTPREQ_ENDPOINT=http://dns-mock:8000\nHTTPREQ_USERNAME=dns\nHTTPREQ_PASSWORD=e2e-dns-secret\n")
        os.chmod(credentials, 0o600)
        super().__init__(args, workdir, WILDCARD_PROJECT, {
            "TINYPKI_HOSTNAME": WILDCARD_HOST, "TINYPKI_PORTAL_PORT": str(WILDCARD_HTTPS_PORT), "STEPCA_PORT": "19002",
            "TINYPKI_HTTP_PORT": str(WILDCARD_HTTP_PORT), "TINYPKI_ADMIN_PORT": str(WILDCARD_ADMIN_PORT),
            "TINYPKI_SERVICES_PORT": str(WILDCARD_SERVICES_PORT), "TINYPKI_PORTAL_HSTS": "true", "COMPOSE_PROFILES": "dns-01",
            "TINYPKI_PUBLIC_ACME": "https://ca:9000/acme/public/directory", "TINYPKI_PUBLIC_ACME_CHALLENGE": "dns-01",
            "TINYPKI_WILDCARD_DOMAIN": WILDCARD_DOMAIN, "TINYPKI_DNS_PROVIDER": "httpreq",
            "TINYPKI_DNS_CREDENTIALS_FILE": credentials}, override=_OVERRIDE)
        self.https = TinyPKI(f"https://{WILDCARD_HOST}:{WILDCARD_HTTPS_PORT}", f"https://{ADMIN_HOST}:{WILDCARD_ADMIN_PORT}")

    def show_logs(self) -> None:
        for name in ("wildcard", "gateway", "caddy-portal", "ca", "webapp"):
            log(f"--- log of {name}\n" + self.dc.logs(name)[-2000:])

    def clean_up(self) -> None:
        self.dc("--profile", "tools", "--profile", "dns-01", "down", "-v", "--remove-orphans", check_rc=False)

    @step("the portal's certificate with dns-01")
    def portal_certificate(self) -> None:
        self.dc("up", "-d", *self.build, "dns-mock", timeout=1800)
        address = run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                       self.dc("ps", "-q", "dns-mock").stdout.strip()]).stdout.strip()
        self.dc.env["MOCK_DNS"] = address
        self.dc("up", "-d", *self.build, "--wait", "caddy-admin", timeout=1800)
        self.dc("exec", "-T", "ca", "step", "ca", "provisioner", "add", "public", "--type", "ACME", "--admin-subject", "step",
                "--admin-provisioner", "admin", "--admin-password-file", "/run/secrets/ca/password",
                "--ca-url", "https://localhost:9000", "--root", "/home/step/certs/root_ca.crt")
        self.dc("up", "-d", timeout=300)
        root = os.path.join(self.workdir, "wildcard-root.pem")
        open(root, "w").write(self.dc("exec", "-T", "ca", "cat", "/home/step/certs/root_ca.crt").stdout)
        self.https.cafile = root
        self.https.wait_ready("TinyPKI")
        names, self.portal_key = names_and_key(WILDCARD_HTTPS_PORT, WILDCARD_HOST)
        check(names == f"DNS:*.{WILDCARD_DOMAIN}", f"the portal's certificate: {names}")
        self.adm = redeem_client_side(self.https, self.workdir, invitation_code(self.dc.logs("bootstrap")), "wildcard-adm", "/CN=tinyadmin",
                                      "DNS:tinyadmin")

    @step("services")
    def services(self) -> None:
        def publish(name: str, hostname: str, expect: int = 201) -> dict:
            return self.https.json("POST", "/api/services", cert=self.adm, expect=expect, body={
                "name": name, "hostname": hostname, "upstream": "http://10.255.255.1:1", "collaborators": ["tinyadmin"]})

        service = Http(publish("App", WILDCARD_SERVICE_HOST)["url"], self.https.cafile)
        check(service.base == f"https://{WILDCARD_SERVICE_HOST}:{WILDCARD_SERVICES_PORT}", service.base)
        wait_until(lambda: service.request("GET", "/", cert=self.adm)[0] == 502, "Caddy (nothing answers behind it)", timeout=60)
        # only the portal's switch is on here
        for site, expected in ((Http(self.https.base, self.https.cafile), "max-age=31536000"), (self.https.panel, None), (service, None)):
            headers = site.request("GET", "/", cert=self.adm)[2]
            check(headers.get("Strict-Transport-Security") == expected, f"HSTS of {site.base}: {headers}")
        names, key = names_and_key(WILDCARD_SERVICES_PORT, WILDCARD_SERVICE_HOST)
        check(names == f"DNS:*.{WILDCARD_DOMAIN}" and key != self.portal_key, f"the service's certificate, with a key of its own: {names}")
        # what the certificate isn't for
        for hostname in (WILDCARD_DOMAIN, f"a.b.{WILDCARD_DOMAIN}", "app.other.test", f"x{WILDCARD_DOMAIN}", WILDCARD_HOST):
            publish("Other", hostname, 422)
        # nobody learns which services there are: not without a certificate, not from what was issued
        check(no_answer(service) and no_answer(service, hostname=f"no-such.{WILDCARD_DOMAIN}"), "without a certificate")
        issued = self.https.json("GET", f"/api/x509/certs?search={WILDCARD_SERVICE_HOST}", cert=self.adm)["result"]["count"]
        check(issued == 0, f"certificates with the service's name: {issued}")
        check_gateway(self.dc)
        check(redirected(Http(f"http://{WILDCARD_HOST}:{WILDCARD_HTTP_PORT}", None), "/.well-known/acme-challenge/x",
                         WILDCARD_SERVICES_PORT, WILDCARD_HOST), "plain HTTP")

    @step("who can read the DNS provider's credentials and the keys")
    def who_can_read_the_keys(self) -> None:
        for name in ("caddy-portal", "gateway", "caddy-http", "webapp", "dmz"):
            inspected = run(["docker", "inspect", self.dc("ps", "-q", name).stdout.strip()]).stdout
            check("dns.env" not in inspected and "e2e-dns-secret" not in inspected, f"{name} has the credentials")
            check(f"{WILDCARD_PROJECT}_wildcard:" not in inspected and (f"{WILDCARD_PROJECT}_wildcard-" in inspected)
                  == (name in ("caddy-portal", "gateway")), f"{name} has the wrong keys")

    @step("a renewed certificate is picked up")
    def renewed_certificate(self) -> None:
        sites = ((WILDCARD_HTTPS_PORT, WILDCARD_HOST), (WILDCARD_SERVICES_PORT, WILDCARD_SERVICE_HOST))
        old = [server_serial(*site) for site in sites]
        self.dc("exec", "-T", "wildcard", "sh", "-c", "rm -r /data/*/certificates")
        self.dc("restart", "-t", "5", "wildcard")
        for site, serial in zip(sites, old):
            wait_until(lambda: server_serial(*site) != serial, f"the new certificate at {site}", timeout=90)
