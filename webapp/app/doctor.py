"""
`python -m app.cli doctor`: checks TinyPKI's configuration and its connections, and says what to fix.

Read-only, except with deep=True, which also authenticates to Step CA's admin API as TinyPKI's own admin
(issuing a short-lived certificate for it).
"""
import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Optional

import httpx
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from cryptography import x509
from sqlalchemy import func, text
from sqlalchemy.orm import aliased
from sqlmodel import Session, col, select

from .config import (REQUIRE_CODE, SMTP_HOST, SMTP_PORT, STEPCA_DATABASE_URL, STEPCA_FINGERPRINT, STEPCA_URL, TINYPKI_ADMIN_URL,
                     TINYPKI_CRL_URL, TINYPKI_DATABASE_URL, TINYPKI_MANAGED_PROVISIONER, TINYPKI_PUBLIC_URL, TWILIO_FROM)
from .dbmodels.index import Certificate, IndexErrorEntry, Revocation
from .dbmodels.tinypki import (AdminRole, IdentityProvider, InvitationStatus, Service, TinyAdmin, TinyBlueprint, TinyInvitation,
                               TinyJWKProvisioner)
from .dependencies import engine, stepca_engine
from .indexer import CERTIFICATE_DATA, CERTIFICATES, REVOCATIONS, SOURCE_TABLES
from .internal.admins import cert_identities, cert_names, certificates_by_identity, list_admins
from .internal.exc import TinyPKIError
from .internal.expiry_webhooks import read_authorities, read_pending
from .internal.features import DISABLED, Feature
from .internal.gateway import load_groups, matches_identity
from .internal.gateway_config import unpublished
from .internal.gateway_role import ROLE, role_exists
from .internal.identity import decrypt_client_secret
from .internal.messages import smtp_connect
from .internal.provisioner_store import decrypt_provisioner
from .internal.settings import SETTING_BOOTSTRAP, SETTING_STEPCA_ROOT, get_setting
from .internal.step_admin import tinypki_admin_client
from .internal.tls_trust import outbound_tls_context
from .internal.util import utc_now
from .internal.x509_template import crl_idp_urls
from .stepapi.ca_fingerprint import get_step_ca_verify

OK, WARN, FAIL, SKIP = "ok", "warn", "fail", "skip"

# replacing one takes time to prepare, and certificates are valid for up to two years by default
CA_EXPIRES_SOON = timedelta(days=730)


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""
    hint: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, status: str, detail: str = "", hint: str = "") -> Check:
        check = Check(name, status, detail, hint)
        self.checks.append(check)
        return check

    def add_error(self, name: str, error: Exception, hint: str = "") -> None:
        self.add(name, FAIL, f"{error.__class__.__name__}: {error}", hint)

    @property
    def failed(self) -> bool:
        return any(c.status == FAIL for c in self.checks)


@dataclass
class Facts:
    """What the checks found out so far, for the ones after them."""
    deep: bool
    # TinyPKI's own one answers
    database: bool = False
    # Step CA answers
    ca: bool = False
    # with the pinned root certificate
    ca_verified: bool = False
    # {"mode", "provisioner", "completed_at"}; None: not done
    bootstrap: Optional[dict] = None

    @property
    def managed(self) -> bool:
        return self.bootstrap is not None and self.bootstrap.get("mode") == "managed"


# --- databases ---

def _tinypki_database(report: Report, facts: Facts) -> None:
    head = ScriptDirectory.from_config(Config("alembic.ini")).get_current_head()

    with engine.connect() as conn:
        current = MigrationContext.configure(conn).get_current_revision()

    facts.database = True

    if current == head:
        report.add("TinyPKI database", OK, f"{TINYPKI_DATABASE_URL.render_as_string()} (schema {current})")
    else:
        report.add("TinyPKI database", FAIL, f"schema at {current}, expected {head}", "Run `alembic upgrade head`.")


def _stepca_database(report: Report, _facts: Facts) -> None:
    with stepca_engine.connect() as conn:
        privs = {}
        for table in SOURCE_TABLES:
            row = conn.execute(text(
                "SELECT to_regclass(:t) IS NOT NULL, "
                "CASE WHEN to_regclass(:t) IS NULL THEN false ELSE has_table_privilege(:t, 'SELECT') END, "
                "CASE WHEN to_regclass(:t) IS NULL THEN false ELSE "
                "has_table_privilege(:t, 'INSERT') OR has_table_privilege(:t, 'DELETE') END"), {"t": table}).one()
            privs[table] = row

        broader = conn.execute(text(
            "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema() AND tablename <> ALL(:t) "
            "AND has_table_privilege(format('%I.%I', schemaname, tablename), 'SELECT')"), {"t": list(SOURCE_TABLES)}).scalar_one()

    missing = [t for t, (exists, _, _) in privs.items() if not exists]
    unreadable = [t for t, (exists, sel, _) in privs.items() if exists and not sel]
    writable = [t for t, (_, _, w) in privs.items() if w]
    where = STEPCA_DATABASE_URL.render_as_string()

    if unreadable:
        report.add("Step CA database", FAIL, f"{where}: no SELECT on {', '.join(unreadable)}",
                   "GRANT SELECT ON x509_certs, x509_certs_data, revoked_x509_certs TO <TinyPKI's role>;")
    elif missing:
        report.add("Step CA database", WARN, f"{where}: tables {', '.join(missing)} don't exist yet",
                   "Step CA creates them on its first start.")
    elif writable or broader:
        report.add("Step CA database", WARN, f"{where}: readable, but the role has more rights than it needs "
                                             f"({'write access' if writable else f'SELECT on {broader} other tables'})",
                   "TinyPKI only needs SELECT on x509_certs, x509_certs_data and revoked_x509_certs.")
    else:
        report.add("Step CA database", OK, f"{where}: SELECT on the three indexed tables only")


def _index(report: Report, _facts: Facts) -> None:
    with stepca_engine.connect() as conn:
        source = {t: conn.execute(text(f"SELECT count(*) FROM {t}")).scalar_one() for t in SOURCE_TABLES}

    with Session(engine) as session:
        indexed = {
            CERTIFICATES.name: session.exec(select(func.count()).select_from(Certificate)).one(),
            CERTIFICATE_DATA.name: session.exec(select(func.count()).select_from(Certificate)
                                                .where(col(Certificate.issuance_data).is_not(None))).one(),
            REVOCATIONS.name: session.exec(select(func.count()).select_from(Revocation)).one(),
        }
        failed = session.exec(select(func.count()).select_from(IndexErrorEntry)).one()

    behind = {t: source[t] - indexed[t] for t in SOURCE_TABLES if source[t] - indexed[t] > 0}
    detail = ", ".join(f"{t} {indexed[t]}/{source[t]}" for t in SOURCE_TABLES)

    if failed:
        report.add("Index", WARN, f"{detail}; {failed} row(s) failed", "See the index_error table and the logs.")
    elif behind:
        report.add("Index", WARN, f"{detail}", "The indexer runs inside the webapp; check that it is running.")
    else:
        report.add("Index", OK, detail)


# --- Step CA ---

async def _stepca(report: Report, facts: Facts) -> None:
    async with httpx.AsyncClient(verify=False, timeout=5) as client:
        (await client.get(STEPCA_URL + "/health")).raise_for_status()

    facts.ca = True
    report.add("Step CA", OK, f"{STEPCA_URL} is healthy")


async def _stepca_root(report: Report, facts: Facts) -> None:
    pinned = STEPCA_FINGERPRINT or (get_setting(SETTING_STEPCA_ROOT) or {}).get("fingerprint")

    if not pinned:
        report.add("Step CA root", WARN, "not pinned yet",
                   "It is pinned on first use (bootstrap or the first request), or set STEPCA_FINGERPRINT.")
        return

    async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=5) as client:
        (await client.get(STEPCA_URL + "/health")).raise_for_status()

    facts.ca_verified = True
    source = "STEPCA_FINGERPRINT" if STEPCA_FINGERPRINT else "pinned on first use"
    report.add("Step CA root", OK, f"{pinned} ({source}); TLS verified")


def _bootstrap(report: Report, facts: Facts) -> None:
    facts.bootstrap = state = get_setting(SETTING_BOOTSTRAP)

    if not state:
        report.add("Bootstrap", WARN, "not done", "Run `python -m app.cli bootstrap`.")
    else:
        report.add("Bootstrap", OK, f"{state.get('mode')} mode, provisioner '{state.get('provisioner')}', "
                                    f"completed {state.get('completed_at')}")


async def _published_provisioners() -> list[dict]:
    """Like list_public_provisioners(), but also when the root certificate can't be verified, which is another check's result."""
    listed: list[dict] = []
    cursor = ""

    async with httpx.AsyncClient(verify=False, timeout=5) as client:
        while True:
            page = (await client.get(STEPCA_URL + "/provisioners", params={"cursor": cursor})).json()
            listed += page.get("provisioners") or []
            cursor = page.get("nextCursor")
            if not cursor:
                return listed


async def _provisioners(report: Report, facts: Facts) -> None:
    with Session(engine) as session:
        stored = session.exec(select(TinyJWKProvisioner)).all()

    if not stored:
        report.add("Provisioners", FAIL, "TinyPKI holds no provisioner", "Run bootstrap or add one in the panel.")
        return

    if not any(p.allows_sign_in for p in stored):
        report.add("Panel sign-in", FAIL, "no provisioner is allowed for signing in",
                   "Run `python -m app.cli allow-sign-in <provisioner>`.")

    listed = await _published_provisioners()

    for provisioner in stored:
        _provisioner(report, facts, provisioner, listed)


def _provisioner(report: Report, facts: Facts, p: TinyJWKProvisioner, listed: list[dict]) -> None:
    """One that TinyPKI holds the key of; `listed` are the ones in Step CA."""
    try:
        key = decrypt_provisioner(p.provisioner_jwe)
    except TinyPKIError:
        report.add(f"Provisioner '{p.name}'", FAIL, "can't be decrypted",
                   "TINYPKI_SECRET differs from the one the provisioner was stored with.")
        return

    in_step_ca = next((q for q in listed if q.get("type") == "JWK" and q.get("name") == p.name), {})

    if not (in_step_ca.get("claims") or {}).get("disableRenewal"):
        report.add(f"Renewal with '{p.name}'", WARN, "not turned off: whoever has a certificate can get more of them from Step CA "
                   "itself. Blocking an account or revoking the first certificate doesn't end those",
                   "Restart the webapp, which turns it off." if p.name == TINYPKI_MANAGED_PROVISIONER and facts.managed else
                   "Set disableRenewal in the provisioner's claims (\"Don't allow renewal\" in the panel), unless something "
                   "else renews its certificates.")

    notes = [n for n, on in (("default", p.is_default), ("panel sign-in", p.allows_sign_in)) if on]
    default = f" ({', '.join(notes)})" if notes else ""

    if (in_step_ca.get("key") or {}).get("kid") == key["jwk"]["kid"]:
        report.add(f"Provisioner '{p.name}'", OK, f"key matches Step CA{default}")
    else:
        report.add(f"Provisioner '{p.name}'", FAIL, f"not found in Step CA with the stored key{default}",
                   "Run bootstrap again (managed mode recreates it) or re-register the provisioner.")


async def _own_admin(report: Report, _facts: Facts) -> None:
    client = await tinypki_admin_client(validity="5m")

    if not client or not await client.get_provisioner(TINYPKI_MANAGED_PROVISIONER):
        raise RuntimeError("can't read its own provisioner")

    report.add("TinyPKI's Step CA admin", OK, "admin API access works")


async def _ca_certificates(report: Report, _facts: Facts) -> None:
    first = min(await read_authorities(), key=lambda a: a.not_after)
    detail = f"the first one to expire is the {first.label}, on {first.not_after:%Y-%m-%d}"

    if first.not_after - utc_now() < CA_EXPIRES_SOON:
        report.add("CA certificates", WARN, detail, "No certificate works longer than the CA's. See docs/setup-guide.md#ca-certificates.")
    else:
        report.add("CA certificates", OK, detail)


async def _webhooks(report: Report, _facts: Facts) -> None:
    pending = await read_pending()
    waiting = [f"{len(p.due)} for {p.key}" for p in pending if p.due]

    if waiting:
        report.add("Webhooks", WARN, f"certificates that expire soon and aren't reported yet: {', '.join(waiting)}",
                   "If it stays so for more than 10 minutes, the log of the webapp says why. The panel can send a test.")
    elif pending:
        report.add("Webhooks", OK, f"{len(pending)} told about expiring certificates")


async def _crl(report: Report, _facts: Facts) -> None:
    async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=5) as client:
        res = await client.get(STEPCA_URL + "/1.0/crl")

    if res.status_code != 200:
        report.add("CRL", WARN, f"Step CA doesn't serve a CRL (HTTP {res.status_code})", "Enable crl in ca.json.")
        return

    idp_urls = crl_idp_urls(res.content)

    if TINYPKI_CRL_URL and idp_urls and TINYPKI_CRL_URL not in idp_urls:
        report.add("CRL", WARN, f"IDP {', '.join(idp_urls)} differs from TINYPKI_CRL_URL {TINYPKI_CRL_URL}",
                   f"Set crl.idpURL in ca.json to {TINYPKI_CRL_URL} and run bootstrap again.")
    else:
        report.add("CRL", OK, f"IDP {', '.join(idp_urls) or '(none)'}")


# --- people ---

def _turned_off(report: Report, _facts: Facts) -> None:
    if DISABLED:
        report.add("Turned off", OK, f"{', '.join(sorted(f.value for f in DISABLED))} (see docs/feature-switches.md)")


def _administrators(report: Report, _facts: Facts) -> None:
    with Session(engine) as session:
        admins, operators = (session.exec(select(func.count()).select_from(TinyAdmin).where(TinyAdmin.role == role)).one()
                             for role in (AdminRole.ADMIN, AdminRole.OPERATOR))
        # invited isn't enough: with invitations turned off, nobody else gets a certificate
        can_sign_in = any(certificates_by_identity(session, [a.identity for a in list_admins(session)
                                                             if a.role is AdminRole.ADMIN], utc_now()).values())

    if not can_sign_in and Feature.INVITATIONS in DISABLED:
        report.add("Administrators", FAIL, "none has a valid certificate, and invitations are turned off",
                   "Unset TINYPKI_DISABLE_INVITATIONS until an administrator has redeemed an invitation.")
    elif admins:
        report.add("Administrators", OK, f"{admins} registered" + (f", and {operators} operator(s)" if operators else ""))
    else:
        report.add("Administrators", WARN, "none yet",
                   "Redeem the first administrator invitation, or create one with `python -m app.cli admin-link <name>`.")


def _names(report: Report, _facts: Facts) -> None:
    """Only alternative names count, which wasn't so before version 4.1."""
    by_common_name: dict[str, list[str]] = {}

    with Session(engine) as session:
        wanted = {a.identity for a in list_admins(session)}
        wanted |= {c for s in session.exec(select(Service)).all() for c in s.collaborators}
        wanted |= {i for rules in load_groups(session).values() for rule in rules for i in rule.identities}

        for serial_no, pem in session.exec(
                select(Certificate.serial_no, Certificate.cert_pem)
                .outerjoin(Revocation, col(Revocation.serial_no) == Certificate.serial_no)
                .where(col(Revocation.serial_no).is_(None), Certificate.time_not_after > utc_now())).all():
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
            identities, every = cert_identities(cert), cert_names(cert)

            for name in wanted:
                if matches_identity(name, every) and not matches_identity(name, identities):
                    by_common_name.setdefault(name, []).append(serial_no)

        blueprints = [b.name for b in session.exec(select(TinyBlueprint).order_by(TinyBlueprint.name)).all()
                      if b.self_service and not b.self_service.get("subject_alt_names")]
        invitations = [str(i.id) for i in session.exec(select(TinyInvitation).where(
            col(TinyInvitation.status).in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
            col(TinyInvitation.expires_at) > utc_now()).order_by(col(TinyInvitation.id))).all() if not i.subject_alt_names]

    for name, serials in sorted(by_common_name.items()):
        report.add(f"Name '{name}'", WARN, f"only the common name of {len(serials)} valid certificate(s), which gives no access: "
                                           f"{', '.join(serials[:5])}{', ...' if len(serials) > 5 else ''}",
                   "If its owner should have access, name the e-mail address or DNS name in the certificate, or issue one that "
                   "has this name as an alternative name.")

    if blueprints:
        report.add("Blueprints", WARN, f"self-service without an alternative name: {', '.join(blueprints)}",
                   "Nobody gets a certificate with them. Add an alternative name, e.g. email:{email}.")

    if invitations:
        report.add("Invitations", WARN, f"can't be redeemed, because they have no alternative name: {', '.join(invitations)}",
                   "Delete them and invite these people again.")

    if not (by_common_name or blueprints or invitations):
        report.add("Names", OK, "everybody is recognized by alternative names")


def _renewed(report: Report, _facts: Facts) -> None:
    """Certificates renewed past TinyPKI, before that was turned off."""
    ours = aliased(Certificate)

    with Session(engine) as session:
        serials = session.exec(
            select(Certificate.serial_no)
            .outerjoin(Revocation, col(Revocation.serial_no) == Certificate.serial_no)
            .where(col(Revocation.serial_no).is_(None), Certificate.time_not_after > utc_now(),
                   col(Certificate.provisioner_name).in_(select(TinyJWKProvisioner.name)),
                   ~select(TinyInvitation.id).where(TinyInvitation.serial_no == Certificate.serial_no).exists(),
                   select(ours.serial_no).join(TinyInvitation, col(TinyInvitation.serial_no) == ours.serial_no)
                   .where(ours.provisioner_name == Certificate.provisioner_name,
                          col(ours.subject_name).is_not_distinct_from(Certificate.subject_name),
                          ours.subject_alt_names == Certificate.subject_alt_names,
                          ours.time_not_before <= Certificate.time_not_before).exists())
            .order_by(col(Certificate.time_not_before))).all()

    if serials:
        report.add("Renewed certificates", WARN, f"{len(serials)} valid certificate(s) with the names of ones that TinyPKI issued, but "
                                                 f"not issued by it: {', '.join(serials[:5])}{', ...' if len(serials) > 5 else ''}",
                   "Somebody probably renewed them with Step CA. They don't belong to any account, so blocking it doesn't revoke "
                   "them. Look at them under \"Certificates\", and revoke the ones that shouldn't work.")


def _identity_providers(report: Report, _facts: Facts) -> None:
    with Session(engine) as session:
        providers = session.exec(select(IdentityProvider)).all()

    for provider in providers:
        name = f"Identity provider '{provider.name}'"

        try:
            decrypt_client_secret(provider)
            report.add(name, OK, "client secret can be decrypted")
        except Exception as e:
            report.add_error(name, e)


# --- messages ---

async def _email(report: Report, facts: Facts) -> None:
    if not SMTP_HOST:
        return

    if not facts.deep:
        report.add("E-mail", OK, f"{SMTP_HOST}:{SMTP_PORT} (not contacted without --deep)")
        return

    context = await outbound_tls_context()

    def connect() -> None:
        with smtp_connect(context) as server:
            server.noop()

    await asyncio.to_thread(connect)
    report.add("E-mail", OK, f"{SMTP_HOST}:{SMTP_PORT} accepts the connection")


def _sms(report: Report, _facts: Facts) -> None:
    if TWILIO_FROM:
        report.add("SMS", OK, f"Twilio, from {TWILIO_FROM} (not contacted)")


def _one_time_codes(report: Report, _facts: Facts) -> None:
    if not REQUIRE_CODE:
        return

    if SMTP_HOST or TWILIO_FROM:
        report.add("One-time codes", OK, "required for every certificate (TINYPKI_REQUIRE_CODE)")
    else:
        report.add("One-time codes", FAIL, "required for every certificate, but TinyPKI can't send any",
                   "Set TINYPKI_SMTP_... or TINYPKI_TWILIO_..., or unset TINYPKI_REQUIRE_CODE.")


# --- addresses ---

def _services(report: Report, _facts: Facts) -> None:
    enabled, missing = unpublished()

    if missing:
        report.add("Services", WARN, f"the reverse proxy doesn't get {', '.join(missing)}",
                   "The log of the webapp says why. Only the bundled reverse proxy can publish services.")
    elif enabled:
        report.add("Services", OK, f"{enabled} published through the reverse proxy")

    if not role_exists(engine):
        report.add("Services", WARN, f"the database has no role '{ROLE}', so gateway-dmz can't connect, and nobody can use a service",
                   "Create it: docs/attach.md#2-database-access-for-tinypki. Then restart the webapp.")


def _addresses(report: Report, _facts: Facts) -> None:
    if not TINYPKI_PUBLIC_URL:
        report.add("Public URL", WARN, "TINYPKI_PUBLIC_URL is not set", "Invitation links printed by the CLI are relative.")
    elif TINYPKI_ADMIN_URL == TINYPKI_PUBLIC_URL:
        report.add("Panel", WARN, "the panel has the same address as the extranet (TINYPKI_ADMIN_URL)",
                   "Give it an address of its own that can't be reached from the Internet: docs/setup-guide.md#panel-and-extranet")
    else:
        report.add("Panel", OK, f"at {TINYPKI_ADMIN_URL}, apart from the extranet at {TINYPKI_PUBLIC_URL}")


# --- all of them ---

@dataclass(frozen=True)
class _Step:
    name: str
    check: Callable[[Report, Facts], Awaitable[None] | None]
    # what to do if it fails with an exception
    hint: str = ""
    # whether it makes sense after what was found so far
    when: Callable[[Facts], bool] = lambda facts: facts.database


_STEPS = (
    _Step("TinyPKI database", _tinypki_database, "Check TINYPKI_DATABASE_URL and the database password.", when=lambda _: True),
    _Step("Step CA", _stepca, "Check STEPCA_URL and that Step CA is running."),
    _Step("Step CA root", _stepca_root, "The root served by Step CA doesn't match the pinned fingerprint, or STEPCA_URL's hostname "
                                        "isn't in Step CA's dnsNames.", when=lambda facts: facts.ca),
    _Step("Step CA database", _stepca_database, "Check STEPCA_DATABASE_URL and the database password."),
    _Step("Bootstrap", _bootstrap),
    _Step("Provisioners", _provisioners, when=lambda facts: facts.ca),
    _Step("TinyPKI's Step CA admin", _own_admin, "Run bootstrap again to recreate the admin.",
          when=lambda facts: facts.deep and facts.ca_verified and facts.managed),
    _Step("CA certificates", _ca_certificates, when=lambda facts: facts.ca_verified),
    _Step("CRL", _crl, when=lambda facts: facts.ca_verified),
    _Step("Index", _index),
    _Step("Turned off", _turned_off),
    _Step("Administrators", _administrators),
    _Step("Names", _names),
    _Step("Renewed certificates", _renewed),
    _Step("Identity providers", _identity_providers),
    _Step("E-mail", _email, "Check the TINYPKI_SMTP_... settings."),
    _Step("SMS", _sms),
    _Step("One-time codes", _one_time_codes),
    _Step("Webhooks", _webhooks, when=lambda facts: facts.database and facts.ca_verified),
    _Step("Services", _services),
    _Step("Panel", _addresses),
)


async def run_doctor(*, deep: bool = False) -> Report:
    report, facts = Report(), Facts(deep=deep)

    for step in _STEPS:
        if not step.when(facts):
            continue

        try:
            result = step.check(report, facts)

            if result is not None:
                await result
        except Exception as e:
            report.add_error(step.name, e, step.hint)

    return report


def print_report(report: Report) -> None:
    marks = {OK: "[ OK ]", WARN: "[WARN]", FAIL: "[FAIL]", SKIP: "[SKIP]"}

    for c in report.checks:
        print(f"{marks[c.status]} {c.name}: {c.detail}")
        if c.hint and c.status != OK:
            print(f"       -> {c.hint}")

    print()
    print("Problems found." if report.failed else "No problems found.")
