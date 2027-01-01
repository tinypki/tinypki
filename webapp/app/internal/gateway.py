"""
Services behind the reverse proxy: who can use them.

The reverse proxy verifies the client certificate during the TLS handshake and then asks gateway-dmz about every request, a
program of its own in the directory gateway-dmz/. The certificate has to be valid, exactly as for the panel (client_auth.py). It
also has to come from a provisioner that the service trusts: anybody who can get a certificate from another one, e.g. with ACME,
could choose a name that belongs to somebody else. Then the service has to name one of the certificate's identities, or a group
with a rule that the certificate meets. Everything else is refused.

The same rules are here for the panel, which shows what a certificate gives access to and why. Nobody gets in because of what
this module says. Both have to agree: tests/test_gateway_decisions.py and gateway-dmz/decide_test.go check the same examples.
"""
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Iterable, Optional

from cryptography import x509
from cryptography.x509.oid import NameOID
from pydantic import AfterValidator, BaseModel, Field, model_validator
from sqlmodel import Session, col, select

from .admins import allows_client_auth, cert_identities, normalize_identity, primary_name, sign_in_provisioners
from .exc import TinyPKIError, TinyPKIErrorReason
from .identity import provider_issuer
from .validators import NonEmptyStr
from ..config import TINYPKI_SERVICES_PORT
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import AccessGroup, Account, IdentityProvider, Service, TinyInvitation

# --- rules ---

def _identity_pattern(value: str) -> str:
    value = normalize_identity(value)

    if "*" in value and not (value.startswith("*@") and len(value) > 2 and "*" not in value[1:] and "@" not in value[2:]):
        raise ValueError("\"*\" can only stand for everything before the @ of an e-mail address, e.g. *@example.com")

    return value


IdentityPattern = Annotated[NonEmptyStr, AfterValidator(_identity_pattern)]


class Rule(BaseModel):
    """Everything that is given has to match; one of the values is enough for each."""
    identities: list[IdentityPattern] = Field(
        default=[], examples=[["*@example.com"]],
        description="A DNS SAN or an e-mail SAN of the certificate, never its CN; *@example.com for all addresses of a domain")
    blueprints: list[NonEmptyStr] = Field(
        default=[], examples=[["employees"]], description="Blueprint with which TinyPKI issued the certificate")
    identity_providers: list[NonEmptyStr] = Field(
        default=[], examples=[[]], description="Identity provider that its owner signed in with to get it")
    provisioners: list[NonEmptyStr] = Field(default=[], examples=[[]])
    organizations: list[NonEmptyStr] = Field(default=[], examples=[[]], description="O of the certificate's subject")
    organizational_units: list[NonEmptyStr] = Field(default=[], examples=[[]], description="OU of the certificate's subject")

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def check_not_empty(self):
        if not any(self.model_dump().values()):
            raise ValueError("a rule needs at least one condition")

        return self


@dataclass(frozen=True)
class Facts:
    """What rules can ask about a certificate."""
    serial_no: str
    common_name: Optional[str]
    # normalized SANs. The CN isn't one of them: it's only for showing
    identities: tuple[str, ...]
    email: Optional[str]
    organizations: tuple[str, ...]
    organizational_units: tuple[str, ...]
    provisioner: Optional[str]
    blueprint: Optional[str]
    identity_provider: Optional[str]

    @property
    def name(self) -> str:
        return primary_name(self.identities, self.serial_no)


def _subject_values(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> tuple[str, ...]:
    return tuple(a.value for a in cert.subject.get_attributes_for_oid(oid) if isinstance(a.value, str))


def facts_of(cert: x509.Certificate, *, provisioner: Optional[str], blueprint: Optional[str],
             identity_provider: Optional[str]) -> Facts:
    identities = tuple(cert_identities(cert))

    return Facts(
        serial_no=str(cert.serial_number),
        common_name=next(iter(_subject_values(cert, NameOID.COMMON_NAME)), None),
        identities=identities,
        email=next((i for i in identities if "@" in i), None),
        organizations=_subject_values(cert, NameOID.ORGANIZATION_NAME),
        organizational_units=_subject_values(cert, NameOID.ORGANIZATIONAL_UNIT_NAME),
        provisioner=provisioner, blueprint=blueprint, identity_provider=identity_provider,
    )


def certificate_facts(session: Session, indexed: Certificate) -> Facts:
    invitation = session.exec(select(TinyInvitation).where(TinyInvitation.serial_no == indexed.serial_no)).first()
    account = session.get(Account, invitation.account_id) if invitation and invitation.account_id else None
    provider = session.get(IdentityProvider, account.provider_name) if account else None
    return _indexed_facts(x509.load_pem_x509_certificate(indexed.cert_pem.encode("ascii")), indexed,
                          invitation.blueprint_name if invitation else None, account, provider)


def _indexed_facts(cert: x509.Certificate, indexed: Certificate, blueprint: Optional[str], account: Optional[Account],
                   provider: Optional[IdentityProvider]) -> Facts:
    return facts_of(
        cert, provisioner=indexed.provisioner_name, blueprint=blueprint,
        # another service may have got the provider's name since
        identity_provider=provider.name if provider and account and provider_issuer(provider) == account.issuer else None,
    )


def all_valid_facts(session: Session, now: datetime) -> list[tuple[Certificate, Facts]]:
    """Of every certificate that could give access to a service at the moment, by name."""
    query = select(Certificate, TinyInvitation.blueprint_name, Account, IdentityProvider) \
        .outerjoin(TinyInvitation, col(TinyInvitation.serial_no) == Certificate.serial_no) \
        .outerjoin(Account, col(Account.id) == TinyInvitation.account_id) \
        .outerjoin(IdentityProvider, col(IdentityProvider.name) == Account.provider_name) \
        .where(Certificate.time_not_after > now, Certificate.time_not_before <= now, col(Certificate.provisioner_name).is_not(None),
               col(Certificate.serial_no).not_in(select(Revocation.serial_no)))
    found = []

    for indexed, blueprint, account, provider in session.exec(query).all():
        cert = x509.load_pem_x509_certificate(indexed.cert_pem.encode("ascii"))

        if allows_client_auth(cert):
            found.append((indexed, _indexed_facts(cert, indexed, blueprint, account, provider)))

    return sorted(found, key=lambda f: (f[1].name, f[1].serial_no))


def matches_identity(pattern: str, identities: Iterable[str]) -> bool:
    if pattern.startswith("*@"):
        return any(i.count("@") == 1 and i.endswith(pattern[1:]) and len(i) > len(pattern) - 1 for i in identities)

    return pattern in identities


def meets(rule: Rule, facts: Facts) -> bool:
    def one_of(allowed: list[str], *values: Optional[str]) -> bool:
        return not allowed or any(v in allowed for v in values if v is not None)

    return ((not rule.identities or any(matches_identity(p, facts.identities) for p in rule.identities))
            and one_of(rule.blueprints, facts.blueprint)
            and one_of(rule.identity_providers, facts.identity_provider)
            and one_of(rule.provisioners, facts.provisioner)
            and one_of(rule.organizations, *facts.organizations)
            and one_of(rule.organizational_units, *facts.organizational_units))


# --- decisions ---

@dataclass(frozen=True)
class Decision:
    trusted: bool
    # the certificate's identities that the service names itself, and its groups that the certificate belongs to
    collaborators: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.trusted and bool(self.collaborators or self.groups)


def decide(service: Service, groups: dict[str, list[Rule]], default_provisioners: Iterable[str], facts: Facts) -> Decision:
    trusted = default_provisioners if service.provisioners is None else service.provisioners

    if facts.provisioner is None or facts.provisioner not in trusted:
        return Decision(trusted=False)

    return Decision(
        trusted=True,
        collaborators=tuple(i for i in dict.fromkeys(facts.identities) if i in service.collaborators),
        groups=tuple(g for g in service.groups if any(meets(rule, facts) for rule in groups.get(g, ()))),
    )


def load_groups(session: Session) -> dict[str, list[Rule]]:
    return {g.name: [Rule.model_validate(r) for r in g.rules] for g in session.exec(select(AccessGroup)).all()}


def groups_with(session: Session, field: str, name: str) -> list[str]:
    """Groups with a rule that names this blueprint or identity provider (a field of Rule)."""
    return [name_ for name_, rules in sorted(load_groups(session).items()) if any(name in getattr(r, field) for r in rules)]


def check_not_in_groups(session: Session, field: str, name: str) -> None:
    """Before deleting it: a new one with the same name would give access to everything that the old one did."""
    if groups := groups_with(session, field, name):
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES,
                           f"Access groups have rules with it: {', '.join(groups)}. Change them first.")


def decide_all(session: Session, facts: Facts) -> list[tuple[Service, Decision]]:
    """For every service, also the ones that are turned off."""
    groups, provisioners = load_groups(session), sign_in_provisioners(session)
    return [(s, decide(s, groups, provisioners, facts))
            for s in session.exec(select(Service).order_by(Service.name)).all()]


def service_address(service: Service) -> str:
    """As browsers have it in the Host header."""
    return service.hostname + (f":{TINYPKI_SERVICES_PORT}" if TINYPKI_SERVICES_PORT != 443 else "")


def service_url(service: Service) -> str:
    return f"https://{service_address(service)}"
