"""
An "existing" Step CA with PostgreSQL in its own network, database grants from docs/attach.md, TinyPKI started with
compose.attach.yml, existing certificates indexed, bootstrap, sign-in through Caddy, doctor --deep.
"""
import os
import re

from common import (ATTACH_ADMIN_PORT, ATTACH_HOST, ATTACH_HTTPS_PORT, ATTACH_HTTP_PORT, ATTACH_NETWORK, ATTACH_PROJECT,
                    ATTACH_SERVICES_PORT, ATTACH_SERVICE_HOST, Certificate, EXT_CA, EXT_DB, Http, POSTGRES_IMAGE, ROOT,
                    Scenario, TinyPKI, VERSION, check, check_server_key, crl_path, invitation_code, log, no_answer, redeem_client_side,
                    run, serial_of, step, wait_until)

_OVERRIDE = f"""
services:
  bootstrap:
    networks: [default, ext]
  webapp:
    networks: [default, ext]
  gateway-dmz:
    networks: [gateway-dmz, ext]
networks:
  ext:
    name: {ATTACH_NETWORK}
    external: true
"""


class Attach(Scenario):
    adm: Certificate  # tinyadmin, the first administrator

    def __init__(self, args, workdir: str):
        self.ca_password_file = os.path.join(workdir, "ca_pw")
        self.db_password_file = os.path.join(workdir, "stepca_db_pw")

        for path, password in ((self.ca_password_file, "ca-password-e2e-0123456789abcdef"), (self.db_password_file, "stepca-db-password-e2e")):
            open(path, "w").write(password + "\n")
            os.chmod(path, 0o644)

        super().__init__(args, workdir, ATTACH_PROJECT, {
            "TINYPKI_HOSTNAME": ATTACH_HOST, "TINYPKI_PORTAL_PORT": str(ATTACH_HTTPS_PORT),
            "TINYPKI_HTTP_PORT": str(ATTACH_HTTP_PORT), "TINYPKI_ADMIN_HOSTNAME": ATTACH_HOST,
            "TINYPKI_ADMIN_PORT": str(ATTACH_ADMIN_PORT), "TINYPKI_SERVICES_PORT": str(ATTACH_SERVICES_PORT),
            "STEPCA_URL": "https://ca.ext:9000",
            "STEPCA_DATABASE_URL": f"postgresql://tinypki:tinypki-db-e2e@{EXT_DB}:5432/stepca",
            "TINYPKI_DATABASE_URL": f"postgresql://tinypki:tinypki-db-e2e@{EXT_DB}:5432/tinypki",
            "TINYPKI_GATEWAY_DATABASE_URL": f"postgresql://tinypki_gateway:gateway-db-e2e@{EXT_DB}:5432/tinypki?sslmode=disable",
            "TINYPKI_BOOTSTRAP_PASSWORD_PATH": self.ca_password_file}, override=_OVERRIDE, attach=True)
        self.https = TinyPKI(f"https://{ATTACH_HOST}:{ATTACH_HTTPS_PORT}", f"https://{ATTACH_HOST}:{ATTACH_ADMIN_PORT}")

    def show_logs(self) -> None:
        log(run(["docker", "logs", EXT_CA], check_rc=False).stderr[-2000:])
        log(self.dc.logs("webapp")[-3000:])

    def clean_up(self) -> None:
        self.dc("--profile", "bootstrap", "down", "-v", check_rc=False)
        run(["docker", "rm", "-f", EXT_CA, EXT_DB], check_rc=False)
        run(["docker", "network", "rm", ATTACH_NETWORK], check_rc=False)

    @step("an existing Step CA with PostgreSQL")
    def existing_step_ca(self) -> None:
        run(["docker", "network", "create", ATTACH_NETWORK])
        run(["docker", "run", "-d", "--name", EXT_DB, "--network", ATTACH_NETWORK, "-e", "POSTGRES_PASSWORD=pg",
             # a locale in which the database only knows the case of A-Z
             "-e", "POSTGRES_INITDB_ARGS=--locale=C --encoding=UTF8",
             "--tmpfs", "/var/lib/postgresql", POSTGRES_IMAGE])
        wait_until(lambda: run(["docker", "exec", EXT_DB, "pg_isready", "-q", "-U", "postgres"],
                               check_rc=False).returncode == 0, "external PostgreSQL")
        wait_until(lambda: run(["docker", "exec", EXT_DB, "psql", "-q", "-U", "postgres", "-c",
                                "CREATE ROLE stepca LOGIN CREATEDB PASSWORD 'stepca-db-password-e2e'"],
                               check_rc=False).returncode == 0, "external PostgreSQL to accept roles")
        run(["docker", "exec", EXT_DB, "psql", "-q", "-U", "postgres", "-c", "CREATE DATABASE stepca OWNER stepca"])
        run(["docker", "run", "-d", "--name", EXT_CA, "--network", ATTACH_NETWORK, "--network-alias", "ca.ext",
             "-v", f"{self.ca_password_file}:/run/ca_pw:ro", "-v", f"{self.db_password_file}:/run/db_pw:ro",
             "-e", "STEPCA_PASSWORD_FILE=/run/ca_pw", "-e", f"STEPCA_DB_HOST={EXT_DB}",
             "-e", "STEPCA_DB_PASSWORD_FILE=/run/db_pw", "-e", "STEPCA_INIT_DNS_NAMES=localhost,ca.ext",
             "-e", f"STEPCA_CRL_IDP_URL=http://{ATTACH_HOST}/public/api/crl",
             f"ghcr.io/tinypki/tinypki-ca:{VERSION}"])
        wait_until(lambda: "Serving HTTPS" in run(["docker", "logs", EXT_CA], check_rc=False).stderr
                   + run(["docker", "logs", EXT_CA], check_rc=False).stdout, "external Step CA")
        run(["docker", "exec", EXT_CA, "step", "ca", "certificate", "existing.example", "/tmp/e.crt", "/tmp/e.key",
             "--provisioner", "admin", "--password-file", "/run/ca_pw"])
        fingerprint = run(["docker", "exec", EXT_CA, "step", "certificate", "fingerprint",
                           "/home/step/certs/root_ca.crt"]).stdout.strip()
        self.dc.env["STEPCA_FINGERPRINT"] = fingerprint
        root = os.path.join(self.workdir, "attach-root.pem")
        open(root, "w").write(run(["docker", "exec", EXT_CA, "cat", "/home/step/certs/root_ca.crt"]).stdout)
        self.https.cafile = root

    @step("database grants from docs/attach.md")
    def database_grants(self) -> None:
        sql = open(os.path.join(ROOT, "docs", "attach.md")).read()
        block = re.search(r"```sql\n(.*?)```", sql, re.S).group(1).replace("<long random password>", "tinypki-db-e2e")
        block = block.replace("<another long random password>", "gateway-db-e2e")
        run(["docker", "exec", "-i", EXT_DB, "psql", "-v", "ON_ERROR_STOP=1", "-q", "-U", "postgres"], input=block)

    @step("start TinyPKI, existing certificates are indexed")
    def existing_certificates_are_indexed(self) -> None:
        self.dc("up", "-d", "--wait", "webapp", timeout=1800)
        out = wait_until(lambda: (lambda o: o if "Index: x509_certs 1/1" in o or "x509_certs 1/1" in o else None)(
            self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout),
            "the existing certificate to be indexed", timeout=60)
        check("SELECT on the three indexed tables only" in out, out)

    @step("bootstrap and sign in through Caddy")
    def bootstrap_and_sign_in(self) -> None:
        # a name that bootstrap would use
        run(["docker", "exec", EXT_CA, "step", "ca", "provisioner", "add", "collaborators", "--type", "ACME", "--admin-subject", "step",
             "--admin-provisioner", "admin", "--admin-password-file", "/run/ca_pw", "--ca-url", "https://localhost:9000",
             "--root", "/home/step/certs/root_ca.crt"])
        boot = self.dc("--profile", "bootstrap", "run", "--rm", "bootstrap").stdout
        check("Created provisioner 'tinypki'" in boot and boot.count("WARNING") == 1, boot[-2000:])
        check("WARNING: Step CA has a provisioner 'collaborators' already" in boot, boot[-2000:])
        check("Replaced the P-256 key" not in boot, "keys of an existing Step CA must stay as they are")
        code = invitation_code(boot)
        self.dc("up", "-d", "--wait", timeout=600)
        self.https.wait_ready("Caddy")
        check_server_key(ATTACH_HTTPS_PORT, ATTACH_HOST)
        self.adm = redeem_client_side(self.https, self.workdir, code, "attach-adm", "/CN=tinyadmin", "DNS:tinyadmin")
        check(self.https.request("GET", "/api/admins", cert=self.adm)[0] == 200, "attach: admin sign-in")
        check(self.https.request("GET", crl_path(self.adm[0]))[0] == 200, "attach: the CRL")
        check(no_answer(self.https.panel, "/api/admins"), "attach: no certificate")
        certs = self.https.json("GET", "/api/x509/certs?search=existing", cert=self.adm)["result"]["data"]
        check([c["subject_name"] for c in certs] == ["CN=existing.example"], f"existing certs: {certs}")
        theirs = self.https.json("GET", "/api/step-ca/provisioners/collaborators", cert=self.adm)
        check((theirs["type"], theirs["registered"]) == ("ACME", False), f"somebody else's provisioner: {theirs}")
        blueprints = self.https.json("GET", "/api/blueprints", cert=self.adm)["blueprints"]
        check([b["name"] for b in blueprints] == ["admin"], f"no blueprint without the provisioner: {blueprints}")
        key = self.https.json("GET", "/api/step-ca/provisioners/admin", cert=self.adm)["jwk"]
        check(key["algorithm"] == "EC P-256", f"the existing provisioner's key: {key}")

    @step("an administrator's name with letters outside of ASCII")
    def name_outside_of_ascii(self) -> None:
        invitation = {"subject_mode": "DEFAULT",
                      "req_default": {"subject_common_name": "Żaneta Łoś", "subject_alt_names": ["dns:zaneta.lan"]}}
        code = self.https.json("POST", "/api/invitations/admin", cert=self.adm, body=invitation)["redeem_code"]
        cert = redeem_client_side(self.https, self.workdir, code, "zaneta", "/CN=Żaneta Łoś", "DNS:zaneta.lan")
        me = self.https.json("GET", "/api/me", cert=cert)
        check((me["identity"], me["common_name"]) == ("zaneta.lan", "Żaneta Łoś"), f"sign-in: {me}")
        admins = {a["identity"]: a["valid_certificates"] for a in self.https.json("GET", "/api/admins", cert=self.adm)["admins"]}
        check(admins["zaneta.lan"] == [serial_of(cert[0])], f"administrators: {admins}")
        self.https.json("DELETE", "/api/admins/zaneta.lan", cert=self.adm, expect=204)
        status, content, _ = self.https.request("GET", "/api/me", cert=cert)
        check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"removed: {status} {content[:200]!r}")

    @step("a service behind the reverse proxy")
    def published_service(self) -> None:
        service = Http(self.https.json("POST", "/api/services", cert=self.adm, expect=201, body={
            "name": "Service", "hostname": ATTACH_SERVICE_HOST, "upstream": "http://10.255.255.1:1",
            "collaborators": ["tinyadmin"]})["url"], self.https.cafile)
        wait_until(lambda: service.request("GET", "/", cert=self.adm)[0] == 502, "Caddy to take it over (nothing answers behind it)", timeout=60)
        check(no_answer(service), "nothing is said without a certificate")
        self.https.json("DELETE", "/api/services/Service", cert=self.adm, expect=204)

    @step("doctor --deep")
    def doctor(self) -> None:
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
        check(out.returncode == 0, out.stdout + out.stderr)

    @step("access is regained when no provisioner is allowed for signing in")
    def access_is_regained(self) -> None:
        def cli(*args: str):
            return self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", *args, check_rc=False)

        def sql(query: str) -> str:
            return run(["docker", "exec", EXT_DB, "psql", "-qAt", "-U", "postgres", "tinypki", "-c", query]).stdout.strip()

        sql("UPDATE tinyjwkprovisioner SET allows_sign_in = false")
        check(self.https.request("GET", "/api/admins", cert=self.adm)[0] == 401, "nothing is allowed")
        check("no provisioner is allowed" in cli("doctor").stdout, "doctor must notice")
        # bootstrap with an existing provisioner allows it, as nothing else is
        boot = self.dc("--profile", "bootstrap", "run", "--rm", "bootstrap", "python3", "-m", "app.cli", "bootstrap", "--provisioner",
                       "admin", "--provisioner-password-file", "/run/secrets/bootstrap/stepca_password").stdout
        check("Allowed signing in to TinyPKI with certificates of provisioner 'admin'" in boot, boot[-1500:])
        check(self.https.request("GET", "/api/admins", cert=self.adm)[0] == 401, "tinypki isn't allowed")
        # the only blueprint uses tinypki
        link = cli("admin-link", "tinyadmin")
        check(link.returncode == 1 and "allow-sign-in" in link.stderr, f"admin-link: {link.stdout}{link.stderr}")
        check(cli("allow-sign-in", "tinypki").returncode == 0, "allow-sign-in")
        check(self.https.request("GET", "/api/admins", cert=self.adm)[0] == 200, "tinypki is allowed again")
        check(cli("admin-link", "tinyadmin").returncode == 0, "admin-link works again")
