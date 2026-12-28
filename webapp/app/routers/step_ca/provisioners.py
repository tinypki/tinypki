"""Step CA's provisioners and their settings."""
import asyncio
import json
from dataclasses import dataclass
from typing import Annotated, Literal, Optional
from urllib.parse import quote

from fastapi import APIRouter, Body, Request
from jwcrypto.jwk import JWK
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from .common import (NOT_FOUND, NOT_MANAGED, UNSUPPORTED, ClientDep, ProvisionerPath, admin_type, audit_change, load_provisioner,
                     provisioner_id, provisioner_names, reverted_if_locked_out, step_errors, write_lock)
from ...config import STEPCA_URL, TINYPKI_ACME_URL, TINYPKI_MANAGED_PROVISIONER
from ...dbmodels.tinypki import TinyJWKProvisioner
from ...dependencies import SessionDep
from ...internal.api_examples import ENCRYPTED_KEY, PROVISIONER_JWK, X509_TEMPLATE, errors, examples
from ...internal.exc import TinyPKIError, TinyPKIErrorReason
from ...internal.provisioner_store import save_provisioner
from ...internal.server_cert import own_certificates
from ...internal.step_admin import tinypki_admin_client
from ...internal.step_ca_config import (
    DEFAULT_SSH_TEMPLATE, ACMESettings, CertificateUsage, Claims, GenerateKey, ImportKey, JWKInfo, ProvisionerName,
    SimpleX509Template, Template, UnpublishKey, WebhookOut, acme_from_step, acme_to_step, base_template, claims_from_step,
    claims_to_step, encode_base64, generate_key, jwk_from_step, parse_encrypted_key, parse_public_key, settings_revision,
    simple_template_from_step, simple_template_to_step, ssh_template_to_step, template_from_step, webhook_from_step,
    x509_template_to_step,
)
from ...stepapi.admin import StepAdminClient
from ...stepapi.provisioner import encrypt_jwk, list_public_provisioners

router = APIRouter()


class ProvisionerSummary(BaseModel):
    name: str = Field(examples=["office"])
    type: str = Field(examples=["JWK"])
    in_step_ca: bool = Field(examples=[True], description="False: registered in TinyPKI, but Step CA doesn't have it (any more)")
    registered: bool = Field(examples=[True], description="TinyPKI holds its key and can issue certificates through it")
    is_default: bool = Field(examples=[False], description="TinyPKI's default provisioner")
    allows_sign_in: bool = Field(examples=[False], description="Administrators can sign in to TinyPKI with certificates issued through it")
    is_own: bool = Field(examples=[False], description="Created by TinyPKI's bootstrap; TinyPKI manages Step CA through it")
    max_duration: Optional[str] = Field(examples=["2160h"], description="Longest X.509 certificate; null: inherited from the CA")
    step_admins: list[str] = Field(examples=[[]], description="Subjects of Step CA administrators who sign in with this provisioner")


class ListStepCAProvisionersResponse(BaseModel):
    provisioners: list[ProvisionerSummary]


class ProvisionerDetails(ProvisionerSummary):
    claims: Optional[Claims] = Field(description="null: everything is inherited from the CA's configuration")
    x509_template: Optional[Template] = Field(examples=[None], description="null: Step CA's default template")
    x509_simple: Optional[SimpleX509Template] = Field(
        description="null: the template was written by hand (here or with any other tool)")
    required_usages: list[CertificateUsage] = Field(examples=[[]], description="Can't be removed from x509_simple.usages")
    x509_base_template: str = Field(examples=[X509_TEMPLATE], description="The template without any simple settings, to start writing from")
    ssh_template: Optional[Template] = Field(examples=[None], description="null: Step CA's default template")
    ssh_base_template: str = Field(examples=[DEFAULT_SSH_TEMPLATE])
    revision: str = Field(examples=["5b0c9f1e7a3d2468"], description="For updates; changes with the settings")
    jwk: Optional[JWKInfo] = Field(description="null for ACME")
    acme: Optional[ACMESettings] = Field(examples=[None], description="null for JWK")
    acme_directory: Optional[str] = Field(
        examples=[None], description="The address for ACME clients. null for JWK")
    webhooks: list[WebhookOut]
    key_locked: bool = Field(examples=[False], description="The key can't be changed here")


class ProvisionerSettings(BaseModel):
    name: ProvisionerName = Field(examples=["office"])
    claims: Optional[Claims] = None
    x509_template: Optional[Template] = Field(default=None, description="null: Step CA's default template")
    x509_simple: Optional[SimpleX509Template] = Field(
        default=None, description="Instead of x509_template; refused if the provisioner has a template written by hand")
    ssh_template: Optional[Template] = Field(default=None, description="JWK only")
    acme: Optional[ACMESettings] = Field(default=None, description="Required for ACME")


class ProvisionerCreate(ProvisionerSettings):
    type: Literal["JWK", "ACME"]
    key: Optional[Annotated[GenerateKey | ImportKey, Field(discriminator="mode")]] = Field(
        default=None, description="Required for JWK")
    register_in_tinypki: bool = Field(default=False, description="Keep a generated key in TinyPKI, to issue certificates "
                                                                 "through the provisioner")


class ProvisionerUpdate(ProvisionerSettings):
    revision: Optional[str] = Field(
        default=None, description="The revision these settings are based on. The update is refused if the provisioner "
                                  "has been changed since; null: overwrite")
    key: Optional[Annotated[GenerateKey | ImportKey | UnpublishKey, Field(discriminator="mode")]] = Field(
        default=None, description="Replace a JWK provisioner's key; null keeps it")


_SETTINGS = {
    "name": "office",
    "claims": {"x509": {"min": "5m", "default": "24h", "max": "90d"}, "disable_renewal": False,
               "allow_renewal_after_expiry": False, "disable_smallstep_extensions": False, "ssh_enabled": False},
    "x509_simple": {"usages": ["server", "client"], "organization": "Example Ltd", "organizational_unit": "IT", "country": "PL",
                    "crl_url": "http://pki.example.com/public/api/crl/73efb6c8f421536e3757ab56219a0c03fe0fe51c.crl"},
}
_ACME_SETTINGS = {
    "name": "servers",
    "claims": {"x509": {"min": "1h", "default": "30d", "max": "90d"}},
    "acme": {"force_cn": True, "challenges": ["HTTP_01", "TLS_ALPN_01"], "website": "https://pki.example.com"},
}
_REVISION = {"revision": "5b0c9f1e7a3d2468"}
_GENERATED_KEY = {"mode": "generate", "algorithm": "EC P-384", "password": "choose-a-long-password"}

_CREATE_EXAMPLES = examples(
    jwk=("JWK, with a new key", {
        "type": "JWK", **_SETTINGS, "key": _GENERATED_KEY, "register_in_tinypki": True}),
    imported=("JWK, with a key created with Step CLI", {
        "type": "JWK", "name": "deployment",
        "key": {"mode": "import", "public_key": PROVISIONER_JWK, "encrypted_key": ENCRYPTED_KEY}}),
    acme=("ACME", {"type": "ACME", **_ACME_SETTINGS}),
)
_UPDATE_EXAMPLES = examples(
    settings=("Change the settings of a JWK provisioner", {**_SETTINGS, **_REVISION}),
    key=("Replace its key too", {**_SETTINGS, **_REVISION, "key": _GENERATED_KEY}),
    template=("Use a template written by hand", {
        "name": "office", "x509_template": {"template": X509_TEMPLATE, "data": ""}, **_REVISION}),
    acme=("Change an ACME provisioner", {**_ACME_SETTINGS, **_REVISION}),
)


def _summary(name: str, type_: str, registered: dict[str, TinyJWKProvisioner], *, max_duration: Optional[str] = None,
             step_admins: Optional[list[str]] = None, in_step_ca: bool = True) -> ProvisionerSummary:
    # only a JWK provisioner can be the one registered in TinyPKI
    stored = registered.get(name) if type_ == "JWK" else None

    return ProvisionerSummary(
        name=name, type=type_, in_step_ca=in_step_ca, registered=stored is not None,
        is_default=stored is not None and stored.is_default,
        allows_sign_in=stored is not None and stored.allows_sign_in,
        is_own=stored is not None and name == TINYPKI_MANAGED_PROVISIONER,
        max_duration=max_duration, step_admins=sorted(step_admins or []),
    )


def _registered(session: Session) -> dict[str, TinyJWKProvisioner]:
    return {p.name: p for p in session.exec(select(TinyJWKProvisioner)).all()}


@dataclass(frozen=True)
class _Dependents:
    """Who relies on a provisioner."""
    # TinyPKI has its key and issues certificates through it
    registered: bool
    # TinyPKI manages Step CA through it
    is_own: bool
    # Step CA's administrators who sign in with it
    admins: list[dict]

    @property
    def key_obstacle(self) -> Optional[str]:
        """Why its key can't be changed here."""
        if self.is_own:
            return "The key of TinyPKI's own provisioner can't be changed here."

        # whoever knows the key can act as these administrators, which TinyPKI's administrators aren't meant to do by
        # accident (it isn't a security boundary: docs/security-guidelines.md)
        if any(admin_type(a) == "SUPER_ADMIN" for a in self.admins):
            return "A super administrator of Step CA signs in with this provisioner. Change its key with Step CLI."

        return None

    @property
    def required_usages(self) -> list[CertificateUsage]:
        """What TinyPKI and Step CA need the provisioner's certificates for."""
        usages: list[CertificateUsage] = []

        # the reverse proxies' certificates
        if self.is_own and own_certificates():
            usages.append("server")

        # signing in to the panel and to Step CA's admin API
        if self.is_own or self.admins:
            usages.append("client")

        return usages


async def _find_dependents(client: StepAdminClient, session: Session, record: dict) -> _Dependents:
    # only a JWK provisioner can be the one registered in TinyPKI
    registered = record["type"] == "JWK" and session.get(TinyJWKProvisioner, record["name"]) is not None

    return _Dependents(
        registered=registered,
        is_own=registered and record["name"] == TINYPKI_MANAGED_PROVISIONER,
        admins=[a for a in await client.list_admins() if provisioner_id(a) == record["id"]],
    )


def _acme_directory(record: dict) -> Optional[str]:
    if record["type"] != "ACME":
        return None

    return f"{TINYPKI_ACME_URL or STEPCA_URL + '/acme'}/{quote(record['name'], safe='')}/directory"


async def _details(client: StepAdminClient, session: Session, record: dict) -> ProvisionerDetails:
    claims = claims_from_step(record.get("claims"))
    data = record.get("details") or {}
    is_jwk = record["type"] == "JWK"
    dependents = await _find_dependents(client, session, record)
    summary = _summary(record["name"], record["type"], _registered(session),
                       max_duration=claims.x509.max if claims else None, step_admins=[a["subject"] for a in dependents.admins])

    return ProvisionerDetails.model_construct(
        **summary.model_dump(),
        key_locked=not is_jwk or dependents.key_obstacle is not None,
        claims=claims,
        x509_template=template_from_step(record.get("x509Template")),
        x509_simple=simple_template_from_step(record.get("x509Template")),
        required_usages=dependents.required_usages,
        x509_base_template=base_template(record.get("x509Template")),
        ssh_base_template=DEFAULT_SSH_TEMPLATE,
        revision=settings_revision(record),
        ssh_template=template_from_step(record.get("sshTemplate")),
        jwk=jwk_from_step(data.get("JWK") or {}) if is_jwk else None,
        acme=None if is_jwk else acme_from_step(data.get("ACME") or {}),
        acme_directory=_acme_directory(record),
        webhooks=[webhook_from_step(w) for w in record.get("webhooks") or []],
    )


def _apply_settings(record: dict, body: ProvisionerSettings) -> dict:
    """A copy of the record with new settings. Everything TinyPKI doesn't know about stays as it is."""
    is_jwk = record["type"] == "JWK"

    if is_jwk and body.acme:
        raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, "A JWK provisioner has no ACME settings.")

    if not is_jwk and (not body.acme or body.ssh_template or (body.claims and body.claims.ssh_enabled)):
        raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR,
                           "An ACME provisioner needs its ACME settings and can't issue SSH certificates.")

    if body.x509_simple:
        if body.x509_template:
            raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, "Set either x509_simple or x509_template.")

        if not simple_template_from_step(record.get("x509Template")):
            raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_CHANGED,
                               "The certificate template was written by hand, so simple settings can't be applied to it.")

        x509_template = simple_template_to_step(body.x509_simple, record.get("x509Template"))
    else:
        x509_template = x509_template_to_step(body.x509_template)

    new = {**record, "name": body.name}

    for key, value in (("claims", claims_to_step(body.claims)), ("x509Template", x509_template),
                       ("sshTemplate", ssh_template_to_step(body.ssh_template))):
        new.pop(key, None)

        if value is not None:
            new[key] = value

    if body.acme:
        new["details"] = {"ACME": {**((record.get("details") or {}).get("ACME") or {}), **acme_to_step(body.acme)}}

    return new


def _new_key(key: GenerateKey | ImportKey) -> tuple[dict, Optional[JWK]]:
    """The JWK part of a provisioner's record, and the private key if it was generated here."""
    if isinstance(key, GenerateKey):
        private = generate_key(key.algorithm)
        public, encrypted = private.export_public(as_dict=True), encrypt_jwk(private, key.password) if key.password else ""
    else:
        private = None

        try:
            public = parse_public_key(key.public_key)
            encrypted = parse_encrypted_key(key.encrypted_key) if key.encrypted_key.strip() else ""
        except ValueError as e:
            raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, str(e))

    details = {"publicKey": encode_base64(json.dumps(public))}

    if encrypted:
        details["encryptedPrivateKey"] = encode_base64(encrypted)

    return details, private


def _register(session: Session, record: dict, private: JWK, *, replace: bool) -> None:
    save_provisioner(session, {
        "id": record.get("id"), "type": "JWK", "name": record["name"],
        "key": private.export_public(as_dict=True), "jwk": private.export_private(as_dict=True),
    }, make_default=False, replace=replace)


@router.get("/provisioners", summary="List all provisioners of Step CA")
async def route_list_provisioners(session: SessionDep) -> ListStepCAProvisionersResponse:
    """Works without managing Step CA too, but then Step CA's administrators aren't known."""
    async with step_errors():
        public, client = await list_public_provisioners(), await tinypki_admin_client()
        admins: dict[str, list[str]] = {}

        if client:
            names = await provisioner_names(client)

            for admin in await client.list_admins():
                if name := names.get(provisioner_id(admin)):
                    admins.setdefault(name, []).append(admin["subject"])

    registered = _registered(session)
    rows = [_summary(p["name"], p["type"], registered, step_admins=admins.get(p["name"]),
                     max_duration=(p.get("claims") or {}).get("maxTLSCertDuration")) for p in public]
    present = {p["name"] for p in public if p["type"] == "JWK"}
    rows += [_summary(name, "JWK", registered, in_step_ca=False) for name in registered if name not in present]

    return ListStepCAProvisionersResponse(provisioners=sorted(rows, key=lambda r: r.name.lower()))


@router.get("/provisioners/{name}", summary="A provisioner's settings",
            responses=errors(UNSUPPORTED, NOT_FOUND, NOT_MANAGED))
async def route_get_provisioner(name: ProvisionerPath, client: ClientDep, session: SessionDep) -> ProvisionerDetails:
    """Secrets of webhooks are never returned."""
    return await _details(client, session, await load_provisioner(client, name))


@router.post("/provisioners", status_code=201, summary="Create a JWK or ACME provisioner", responses=errors(
    (400, (TinyPKIErrorReason.STEPCA_ERROR, "A JWK provisioner needs a key.")),
    NOT_MANAGED,
    (409, TinyPKIErrorReason.PROVISIONER_ALREADY_EXISTS),
))
async def route_create_provisioner(body: Annotated[ProvisionerCreate, Body(openapi_examples=_CREATE_EXAMPLES)],
                                   request: Request, client: ClientDep, session: SessionDep) -> ProvisionerDetails:
    private = None
    record: dict = {"type": body.type, "details": {"ACME": {}}}

    if body.type == "JWK":
        if not body.key:
            raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, "A JWK provisioner needs a key.")

        details, private = await asyncio.to_thread(_new_key, body.key)
        record["details"] = {"JWK": details}

        if isinstance(body.key, GenerateKey) and not body.key.password and not body.register_in_tinypki:
            raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR,
                               "Set a password or keep the key in TinyPKI; otherwise nobody could use the provisioner.")

    if body.register_in_tinypki:
        if not private:
            raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, "Only a key generated here can be kept in TinyPKI.")

        if session.get(TinyJWKProvisioner, body.name):
            raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_ALREADY_EXISTS)

    async with write_lock:
        created = await client.create_provisioner(_apply_settings(record, body))

        if body.register_in_tinypki and private:
            try:
                _register(session, created, private, replace=False)
            except Exception:
                await client.delete_provisioner(body.name)
                raise

    audit_change(request, "provisioner created", name=body.name, type=body.type)
    return await _details(client, session, await load_provisioner(client, body.name))


def _check_dependents(dependents: _Dependents, name: str, body: ProvisionerUpdate) -> None:
    """Refuses settings that TinyPKI or Step CA's administrators couldn't use the provisioner with."""
    if body.x509_simple and (missing := set(dependents.required_usages) - set(body.x509_simple.usages)):
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                           f"TinyPKI or a Step CA administrator needs certificates of this provisioner for "
                           f"{' and '.join(sorted(missing))} authentication.")

    if dependents.is_own and not (body.claims and body.claims.disable_renewal):
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                           "Renewal has to stay off for TinyPKI's own provisioner: with it, collaborators could get certificates "
                           "that TinyPKI doesn't revoke when their account is blocked.")

    if body.name != name and (dependents.registered or dependents.admins):
        # Step CA finds administrators by the provisioner's old name until it's restarted
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                           "A provisioner registered in TinyPKI or used by Step CA administrators can't be renamed.")


async def _replace_key(old: dict, dependents: _Dependents,
                       key: GenerateKey | ImportKey | UnpublishKey) -> tuple[dict, Optional[JWK]]:
    """The new "details" of the provisioner's record, and the private key if it was generated here."""
    if old["type"] != "JWK":
        raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, "An ACME provisioner has no key.")

    if obstacle := dependents.key_obstacle:
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE, obstacle)

    if isinstance(key, UnpublishKey):
        if dependents.admins and not dependents.registered:
            raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                               "Step CA administrators need the published key to sign in.")

        return {"JWK": {"publicKey": old["details"]["JWK"]["publicKey"]}}, None

    details, private = await asyncio.to_thread(_new_key, key)

    if dependents.registered and not private:
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                           "TinyPKI would lose access to the provisioner. Generate the key here, or stop using "
                           "the provisioner in TinyPKI first.")

    if private and not details.get("encryptedPrivateKey") and (dependents.admins or not dependents.registered):
        raise TinyPKIError(400, TinyPKIErrorReason.STEPCA_ERROR, "Set a password; otherwise nobody could use the provisioner.")

    return {"JWK": details}, private


@router.put("/provisioners/{name}", summary="Update a provisioner", responses=errors(
    UNSUPPORTED,
    (400, (TinyPKIErrorReason.STEPCA_ERROR, "An ACME provisioner has no key.")),
    (400, TinyPKIErrorReason.STEPCA_CHANGE_REVERTED),
    NOT_FOUND,
    NOT_MANAGED,
    (409, TinyPKIErrorReason.PROVISIONER_CHANGED),
    (409, TinyPKIErrorReason.PROVISIONER_IN_USE),
))
async def route_update_provisioner(name: ProvisionerPath, body: Annotated[ProvisionerUpdate, Body(openapi_examples=_UPDATE_EXAMPLES)],
                                   request: Request, client: ClientDep, session: SessionDep) -> ProvisionerDetails:
    """
    Replaces all settings; webhooks have their own endpoints. Changes of TinyPKI's own provisioner are reverted if
    TinyPKI couldn't manage Step CA with them. Running TinyPKI's bootstrap again resets that provisioner's claims and
    template.
    """
    async with write_lock:
        old = await load_provisioner(client, name)

        if body.revision and body.revision != settings_revision(old):
            raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_CHANGED)

        dependents = await _find_dependents(client, session, old)
        new, private = _apply_settings(old, body), None
        _check_dependents(dependents, name, body)

        if body.key:
            new["details"], private = await _replace_key(old, dependents, body.key)

        await client.update_provisioner(name, new)

        if dependents.is_own:
            await reverted_if_locked_out(lambda: client.update_provisioner(body.name, old))

        if dependents.registered and private:
            try:
                _register(session, new, private, replace=True)
            except Exception:
                await client.update_provisioner(body.name, old)
                raise

    audit_change(request, "provisioner updated", name=name, new_name=body.name, key=body.key.mode if body.key else None)
    return await _details(client, session, await load_provisioner(client, body.name))


@router.delete("/provisioners/{name}", status_code=204, summary="Delete a provisioner from Step CA", responses=errors(
    UNSUPPORTED,
    NOT_FOUND,
    NOT_MANAGED,
    (409, (TinyPKIErrorReason.PROVISIONER_IN_USE, "TinyPKI issues certificates through this provisioner. Stop using it in TinyPKI first.")),
))
async def route_delete_provisioner(name: ProvisionerPath, request: Request, client: ClientDep, session: SessionDep):
    """
    Certificates issued through it stay valid, but can't be renewed. Not for provisioners registered in TinyPKI, or ones
    that Step CA administrators sign in with (Step CA would delete these administrators too).
    """
    async with write_lock:
        record = await load_provisioner(client, name)

        if record["type"] == "JWK" and session.get(TinyJWKProvisioner, name):
            raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                               "TinyPKI issues certificates through this provisioner. Stop using it in TinyPKI first.")

        if admins := (await _find_dependents(client, session, record)).admins:
            raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                               f"Step CA administrators sign in with this provisioner: "
                               f"{', '.join(a['subject'] for a in admins)}. Remove them first.")

        await client.delete_provisioner(name)

    audit_change(request, "provisioner deleted", name=name)
