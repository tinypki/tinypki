"""
A bundle whose CA is replaced in three stages, with the commands from "Replacing the CA's certificates" in docs/setup-guide.md. Each CA
has a CRL at an address of its own.
"""
import os
import re

from common import (ADMIN_HOST, Certificate, HOST, Http, ROOT, ROTATION_ADMIN_PORT, ROTATION_HTTPS_PORT, ROTATION_HTTP_PORT, ROTATION_PROJECT,
                    ROTATION_SERVICES_PORT, Scenario, TinyPKI, check, crl_path, invitation_code, log, openssl, redeem_client_side, run,
                    serial_of, step, wait_until)


class Rotation(Scenario):
    old: Certificate  # tinyadmin's, from the first CA
    new: Certificate  # and from the second one

    def __init__(self, args, workdir: str):
        super().__init__(args, workdir, ROTATION_PROJECT, {
            "TINYPKI_PORTAL_PORT": str(ROTATION_HTTPS_PORT), "STEPCA_PORT": "19003", "TINYPKI_HTTP_PORT": str(ROTATION_HTTP_PORT),
            "TINYPKI_ADMIN_PORT": str(ROTATION_ADMIN_PORT), "TINYPKI_SERVICES_PORT": str(ROTATION_SERVICES_PORT)}, override="services: {}\n")
        self.https = TinyPKI(f"https://{HOST}:{ROTATION_HTTPS_PORT}", f"https://{ADMIN_HOST}:{ROTATION_ADMIN_PORT}")
        self.http = Http(f"http://{HOST}:{ROTATION_HTTP_PORT}", None)

    def show_logs(self) -> None:
        for name in ("bootstrap", "ca", "webapp"):
            log(f"--- log of {name}\n" + self.dc.logs(name)[-3000:])

    def documented_script(self, stage: int) -> None:
        """What the documentation runs inside of the container `ca`."""
        guide = open(os.path.join(ROOT, "docs", "setup-guide.md")).read()
        text = re.search(rf"^#### Stage {stage}:.*?(?=^###)", guide, re.S | re.M).group(0)
        script, = re.findall(r"docker compose exec -T ca sh -eu <<'EOF'\n(.*?)^ *EOF$", text, re.S | re.M)
        self.dc("exec", "-T", "ca", "sh", "-eu", input=script)

    def restart(self, *, with_bootstrap: bool = False) -> None:
        self.dc("down", timeout=120)
        if with_bootstrap:
            self.dc("up", "-d", "--wait", "ca", timeout=300)
            boot = self.dc("run", "--rm", "bootstrap", "python3", "-m", "app.cli", "bootstrap").stdout
            check("WARNING" not in boot and "CRL distribution point of provisioner 'collaborators'" in boot, boot)
        self.dc("up", "-d", "--wait", timeout=300)
        self.https.wait_ready("TinyPKI")
        out = self.dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
        check(out.returncode == 0, out.stdout + out.stderr)

    def signs_in(self, cert: Certificate) -> bool:
        return self.https.request("GET", "/api/admins", cert=cert)[0] == 200

    def verify(self, cert: Certificate) -> str:
        """With the CRL from the address in the certificate, as strict programs do it."""
        files = {name: os.path.join(self.workdir, f"rotation-{name}") for name in ("crl", "intermediates", "roots")}
        status, content, _ = self.http.request("GET", crl_path(cert[0]), headers={"Host": HOST})
        if status != 200:
            return f"HTTP {status}"
        open(files["crl"], "wb").write(content)
        for name in ("intermediates", "roots"):
            open(files[name], "wb").write(self.https.request("GET", f"/public/api/{name}.pem")[1])
        out = run(["openssl", "verify", "-CAfile", files["roots"], "-untrusted", files["intermediates"], "-crl_check",
                   "-CRLfile", files["crl"], cert[0]], check_rc=False)
        return "revoked" if "revoked" in out.stdout + out.stderr else "OK" if out.returncode == 0 else out.stdout + out.stderr

    @step("the first CA")
    def first_ca(self) -> None:
        self.dc("up", "-d", "--wait", timeout=1800)
        root = os.path.join(self.workdir, "rotation-root.pem")
        open(root, "w").write(self.dc("exec", "-T", "ca", "cat", "/home/step/certs/root_ca.crt").stdout)
        self.https.cafile = root
        self.https.wait_ready("TinyPKI")
        self.old = redeem_client_side(self.https, self.workdir, invitation_code(self.dc.logs("bootstrap")), "old", "/CN=tinyadmin", "DNS:tinyadmin")
        check(self.verify(self.old) == "OK", self.verify(self.old))

    @step("stage 1: a new root next to the old one")
    def add_root(self) -> None:
        self.documented_script(1)
        self.restart()
        roots = self.https.request("GET", "/public/api/roots.pem")[1]
        check(roots.count(b"BEGIN CERTIFICATE") == 2, "both roots")
        open(self.https.cafile, "wb").write(roots)
        check(self.signs_in(self.old) and self.verify(self.old) == "OK", "nothing else changes")

    @step("stage 2: the new CA issues, and has another address for its CRL")
    def issue_with_the_new_ca(self) -> None:
        self.documented_script(2)
        fingerprint = self.dc("exec", "-T", "ca", "step", "certificate", "fingerprint", "/home/step/certs/root_ca_2.crt").stdout.strip()
        setting = f"{{environment: {{STEPCA_FINGERPRINT: {fingerprint}}}}}"
        open(self.dc.files[-1], "w").write(f"services:\n  webapp: {setting}\n  bootstrap: {setting}\n")
        self.restart(with_bootstrap=True)
        check(self.signs_in(self.old), "the old certificate still signs in")
        code = self.https.json("POST", "/api/invitations/admin", cert=self.old, body={"subject_mode": "DEFAULT", "req_default": {
            "subject_common_name": "tinyadmin", "subject_alt_names": ["dns:tinyadmin"]}})["redeem_code"]
        self.new = redeem_client_side(self.https, self.workdir, code, "new", "/CN=tinyadmin", "DNS:tinyadmin")
        code = self.https.json("POST", "/api/invitations/collaborators", cert=self.new, body={
            "subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": "ula@e2e.test"}})["redeem_code"]
        ula = redeem_client_side(self.https, self.workdir, code, "ula", "/CN=ula@e2e.test", "email:ula@e2e.test")
        check("Intermediate CA 2" in openssl("x509", "-in", self.new[0], "-noout", "-issuer"), "the new CA")
        check(crl_path(self.new[0]) == crl_path(ula[0]) != crl_path(self.old[0]), f"addresses: {crl_path(self.new[0])}")
        check((self.signs_in(self.new), self.verify(self.new), self.verify(ula)) == (True, "OK", "OK"), self.verify(self.new))
        # never the CRL of the new one
        check(self.verify(self.old) == "HTTP 404", self.verify(self.old))
        self.https.json("POST", "/api/x509/revoke", cert=self.new, body={"serial_no": serial_of(ula[0]), "reason": "superseded"})
        wait_until(lambda: self.verify(ula) == "revoked", "the CRL to have the revoked certificate", timeout=60)

    @step("stage 3: without the old CA")
    def remove_the_old_ca(self) -> None:
        self.documented_script(3)
        self.restart()
        roots = self.https.request("GET", "/public/api/roots.pem")[1]
        check(roots.count(b"BEGIN CERTIFICATE") == 1, "one root")
        open(self.https.cafile, "wb").write(roots)
        self.https.wait_ready("certificates of the new CA")
        check(self.signs_in(self.new) and self.verify(self.new) == "OK", self.verify(self.new))
