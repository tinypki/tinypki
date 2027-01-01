import math
import traceback
from datetime import datetime
from enum import Enum
from typing import Annotated, Literal, Optional, List

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import APIRouter, Path, Query, Depends, Request
from pydantic import BaseModel, Field
from sqlmodel import Session, select, col

from ..config import CERTS_PER_PAGE
from ..dbmodels.index import Revocation, Certificate
from ..dbmodels.tinypki import Account, TinyInvitation
from ..dependencies import get_session, SessionDep
from ..internal.access import is_operator, operator_access
from ..internal.account_revocation import check_may_block, prevent_new_certificates, revoke_account_certificates
from ..internal.audit import audit
from ..internal.admins import invitation_identities, is_panel_certificate
from ..internal.api_examples import (CERT_PEM, EXPIRES_AT, FINGERPRINT, ISSUED_AT, PROVISIONER_ID, REVOKED_AT, ROOT_PEM,
                                     SERIAL_NO, errors)
from ..internal.cached_upstream import cached_upstream_request
from ..internal.exc import NoCertificateToRevoke, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from ..internal.exc import NoDefaultProvisioner
from ..internal.x509_list_query import CertificateStatus, common_list_x509_certificates
from ..internal.x509_revoke import common_revoke
from ..internal.x509_text import CertificateDetails, describe_certificate
from ..middleware import app_logger
from ..stepapi.revoke import RevocationReason, CertAlreadyRevokedError

router = APIRouter()


class PaginationInfo(BaseModel):
    page_no: int = Field(examples=[1])
    page_count: int = Field(examples=[1])
    page_size: int = Field(examples=[100])
    cursor: Optional[str] = Field(examples=["2026-02-26T14:44:10.454905"], description="null when nothing was found")


class RevocationOut(BaseModel):
    provisioner_id: str = Field(examples=[PROVISIONER_ID])
    reason_code: int = Field(examples=[1])
    reason: str = Field(examples=["keyCompromise"])
    revoked_at: datetime = Field(examples=[REVOKED_AT])
    expires_at: datetime = Field(examples=[EXPIRES_AT], description="When the certificate expires")
    token_id: str = Field(examples=["6f0c1f4c5d1b4f0e9b8a7c3d2e1f0a9b"], description="Id of the token used for the revocation")
    mtls: bool = Field(examples=[False], description="Requested with the certificate itself")
    acme: bool = Field(examples=[False], description="Requested through ACME")

    model_config = {"from_attributes": True}


class RevokedCertificateOut(RevocationOut):
    serial_no: str = Field(examples=[SERIAL_NO])


class CertificateOut(BaseModel):
    serial_no: str = Field(examples=[SERIAL_NO])
    subject_name: Optional[str] = Field(examples=[""])
    subject_alt_names: Optional[List[str]] = Field(examples=[["email:janusz@example.com"]])
    key_usage: Optional[List[str]] = Field(examples=[["digitalSignature"]])
    ext_key_usage: Optional[List[str]] = Field(examples=[["serverAuth", "clientAuth"]])
    issuer_name: str = Field(examples=["CN=TinyPKI Intermediate CA,O=TinyPKI"])
    fingerprint_sha256: str = Field(examples=[FINGERPRINT])
    time_not_before: datetime = Field(examples=[ISSUED_AT])
    time_not_after: datetime = Field(examples=[EXPIRES_AT])
    cert_pem: str = Field(examples=[CERT_PEM])
    provisioner_id: Optional[str] = Field(examples=[PROVISIONER_ID])
    provisioner_name: Optional[str] = Field(examples=["tinypki"])
    provisioner_type: Optional[str] = Field(examples=["JWK"])
    issuance_data: Optional[dict] = Field(
        examples=[{"provisioner": {"id": PROVISIONER_ID, "name": "tinypki", "type": "JWK"}}],
        description="Data recorded by Step CA when the certificate was issued")
    revocation: Optional[RevocationOut] = Field(examples=[None], description="null when the certificate isn't revoked")

    model_config = {"from_attributes": True}


class CertificateAccount(BaseModel):
    id: int = Field(examples=[7])
    name: str = Field(examples=["janusz"])
    provider_name: str = Field(examples=["GitHub"])
    blocked: bool = Field(examples=[False])


class CertificateInvitation(BaseModel):
    id: int = Field(examples=[42])
    blueprint_name: str = Field(examples=["employees"])
    self_service: bool = Field(examples=[False], description="There was no invitation: the account got it on its own")
    created_by: Optional[str] = Field(examples=["tinyadmin"], description="null: bootstrap, the command line or self-service")


class CertificateDetailsOut(CertificateOut):
    identities: list[str] = Field(examples=[["janusz@example.com"]], description="The names that decide about access, each of which "
                                                                               "`/api/people/{name}` can be asked about")
    invitation: Optional[CertificateInvitation] = Field(
        description="Where it's from. null: it wasn't issued with TinyPKI, or the record has been deleted")
    account: Optional[CertificateAccount] = Field(
        examples=[None], description="Who signed in with an identity provider to get it. null: nobody did")
    details: Optional[CertificateDetails] = Field(
        examples=[describe_certificate(x509.load_pem_x509_certificate(CERT_PEM.encode("ascii"))).model_dump()],
        description="Everything else the certificate contains, as in the output of `openssl x509 -text`; null if TinyPKI "
                    "can't read the certificate")


def _account_of(session: Session, serial_no: str) -> Optional[Account]:
    return session.exec(select(Account).join(TinyInvitation, col(TinyInvitation.account_id) == Account.id)
                        .where(TinyInvitation.serial_no == serial_no)).first()


def _describe(cert_pem: str, serial_no: str) -> Optional[CertificateDetails]:
    try:
        return describe_certificate(x509.load_pem_x509_certificate(cert_pem.encode("ascii")))
    except Exception as e:  # whatever is wrong with the certificate, the rest is worth showing
        app_logger.warning("Unable to describe a certificate", serial_no=serial_no, error=f"{e.__class__.__name__}: {e}")
        return None


class AuthorityOut(BaseModel):
    type: Literal["ROOT", "INTERMEDIATE"] = Field(examples=["ROOT"])
    serial_no: str = Field(description="Decimal")
    subject_name: str
    issuer_name: str
    fingerprint_sha256: str
    time_not_before: datetime
    time_not_after: datetime
    cert_pem: str
    details: Optional[CertificateDetails] = Field(
        description="Everything else the certificate contains; null if TinyPKI can't read it")

    @classmethod
    def of(cls, cert: x509.Certificate, type_: Literal["ROOT", "INTERMEDIATE"]) -> "AuthorityOut":
        pem = cert.public_bytes(Encoding.PEM).decode("ascii")
        serial_no = str(cert.serial_number)

        return cls(
            type=type_,
            serial_no=serial_no,
            subject_name=cert.subject.rfc4514_string(),
            issuer_name=cert.issuer.rfc4514_string(),
            fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
            # in UTC without saying so, as everywhere in the API
            time_not_before=cert.not_valid_before_utc.replace(tzinfo=None),
            time_not_after=cert.not_valid_after_utc.replace(tzinfo=None),
            cert_pem=pem,
            details=_describe(pem, serial_no),
        )


class AuthoritiesResponse(BaseModel):
    authorities: list[AuthorityOut] = Field(
        examples=[[AuthorityOut.of(x509.load_pem_x509_certificate(ROOT_PEM.encode("ascii")), "ROOT").model_dump(mode="json")]])


class CertificateListResult(BaseModel):
    count: int = Field(examples=[1])
    data: List[CertificateOut]


class CertificateListResponse(BaseModel):
    pages: PaginationInfo
    result: CertificateListResult


@router.get(
    "/api/x509/certs",
    response_model=CertificateListResponse,
    summary="List indexed X.509 certificates",
    responses={
        200: {"description": "Paginated list of X.509 certificates that were indexed from the Step CA"},
        # a wrong cursor is reported this way, other parameters as FastAPI's validation errors
        **errors((422, (TinyPKIErrorReason.INVALID_REQUEST, "cursor: expected an ISO date and time."))),
    }
)
@operator_access
def route_api_list_x509_certificates(
        search: Optional[str] = Query(
            None,
            description="Filter query (part of subject, part of subject alternative name, "
                        "full serial number or full sha256 fingerprint)"
        ),
        status: Annotated[list[CertificateStatus], Query(
            description="Only with one of these; may be repeated. EXPIRING: valid, for 30 days at most")] = [],  # noqa: B006
        blueprint: Annotated[list[str], Query(description="Only issued with one of these blueprints; may be repeated")] = [],  # noqa: B006
        page_no: int = Query(1, ge=1, description="Page number (indexed from 1)"),
        cursor: Optional[str] = Query(
            None,
            description="ISO date string; only certificates with \"not before\" date on or before this date are returned. "
                        "Pass the value from a previous response to keep pagination stable across requests."),
        session: Session = Depends(get_session)
):
    """
    Return a paginated list of X.509 certificates.

    Results are sorted by the certificate's "not before" date, newest first.

    Use `cursor` to anchor pagination — pass back the `cursor` value from the
    first response on subsequent page requests so new certificates issued in the
    meantime don't shift results.
    """
    cursor, count_certificates, certificates = common_list_x509_certificates(session, search, page_no, cursor, status, blueprint)

    return CertificateListResponse(
        pages=PaginationInfo(page_no=page_no, page_count=math.ceil(count_certificates / CERTS_PER_PAGE), page_size=CERTS_PER_PAGE,
                             cursor=cursor),
        result=CertificateListResult(count=count_certificates, data=[CertificateOut.model_validate(c) for c in certificates]),
    )


@router.get(
    "/api/x509/certs/{serial_no}",
    summary="Get an indexed X.509 certificate",
    responses=errors((404, TinyPKIErrorReason.OBJECT_NOT_FOUND))
)
@operator_access
def route_api_get_x509_certificate(
        serial_no: str = Path(description="Serial number, decimal", examples=[SERIAL_NO]),
        session: Session = Depends(get_session)
) -> CertificateDetailsOut:
    cert = session.get(Certificate, serial_no)

    if not cert:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    account = _account_of(session, serial_no)
    invitation = session.exec(select(TinyInvitation).where(TinyInvitation.serial_no == serial_no)).first()

    return CertificateDetailsOut(
        identities=[i for i in invitation_identities(cert.subject_alt_names or []) if not i.startswith("*.")],
        invitation=CertificateInvitation(id=invitation.id, blueprint_name=invitation.blueprint_name,
                                         self_service=invitation.self_service, created_by=invitation.created_by) if invitation else None,
        **CertificateOut.model_validate(cert).model_dump(), details=_describe(cert.cert_pem, serial_no),
        account=CertificateAccount(id=account.id, name=account.username or account.email or account.subject,
                                   provider_name=account.provider_name, blocked=account.blocked) if account else None)


@router.get("/api/x509/authorities", summary="Get the certificates of the CA",
            responses=errors((502, TinyPKIErrorReason.STEPCA_ERROR)))
@operator_access
async def route_api_list_x509_authorities() -> AuthoritiesResponse:
    """
    Step CA's root and intermediate certificates. Without signing in, they are available as
    `/public/api/roots.pem` and `/public/api/intermediates.pem`.
    """
    roots = x509.load_pem_x509_certificates((await cached_upstream_request("/roots.pem")).body)
    intermediates = x509.load_pem_x509_certificates((await cached_upstream_request("/intermediates.pem")).body)

    return AuthoritiesResponse(authorities=[AuthorityOut.of(cert, "ROOT") for cert in roots]
                               + [AuthorityOut.of(cert, "INTERMEDIATE") for cert in intermediates])


class RevocationReasonKey(str, Enum):
    """RFC 5280 certificate revocation reason codes."""
    unused = "unused"
    keyCompromise = "keyCompromise"
    cACompromise = "cACompromise"
    affiliationChanged = "affiliationChanged"
    superseded = "superseded"
    cessationOfOperation = "cessationOfOperation"
    certificateHold = "certificateHold"
    privilegeWithdrawn = "privilegeWithdrawn"
    aACompromise = "aACompromise"


class RevocationRequestData(BaseModel):
    serial_no: str = Field(
        description="Serial number of the certificate, decimal",
        examples=[SERIAL_NO]
    )
    reason: RevocationReasonKey = Field(
        description="RFC 5280 revocation reason. Use 'keyCompromise' for private key exposure, "
                    "'cessationOfOperation' for routine decommission.",
        examples=[RevocationReasonKey.keyCompromise]
    )
    block_account: bool = Field(
        default=False,
        description="Also block the account that obtained the certificate by signing in with an identity provider, and revoke all "
                    "of its other certificates (reason: affiliationChanged). Otherwise its owner can sign in and get another "
                    "one, if a blueprint is available to them without an invitation. If this fails, it can be repeated"
    )


class RevocationResponseData(BaseModel):
    status: str = Field(examples=["ok"])


@router.post(
    "/api/x509/revoke",
    response_model=RevocationResponseData,
    summary="Revoke an X.509 certificate",
    responses={
        200: {"description": "Certificate successfully revoked"},
        **errors(
            (400, TinyPKIErrorReason.REVOKE_ALREADY_REVOKED),
            (400, (TinyPKIErrorReason.INVALID_REQUEST, "Nobody signed in to get this certificate, so there is no account to block.")),
            (403, TinyPKIErrorReason.PANEL_USER_PROTECTED),
            (404, TinyPKIErrorReason.REVOKE_NO_CERT_FOUND),
            (404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER),
            (409, TinyPKIErrorReason.REVOKE_STILL_ISSUING),
            (500, TinyPKIErrorReason.REVOKE_REQ_STALLED),
            (500, TinyPKIErrorReason.REVOKE_GENERIC_ERR),
            (502, (TinyPKIErrorReason.STEPCA_ERROR, "Unable to reach Step CA (ConnectError).")),
        ),
    }
)
@operator_access
async def route_api_x509_revoke(
        data: RevocationRequestData,
        request: Request,
        session: Session = Depends(get_session)
):
    """
    Revoke a certificate by serial number. The request will be forwarded to the Step CA, which will
    mark the certificate as revoked. It will start appearing as revoked in the CRL, starting with the next
    re-generation. Operators can't revoke certificates of panel users.
    """
    cert = session.get(Certificate, data.serial_no)

    if cert and is_operator(request) and is_panel_certificate(session, cert):
        raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)

    account = _account_of(session, data.serial_no) if data.block_account else None

    if data.block_account:
        if not account:
            raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST,
                               "Nobody signed in to get this certificate, so there is no account to block.")

        check_may_block(session, account.id, operator=is_operator(request))
        # first, so that they can't get another one in the meantime
        await prevent_new_certificates(session, account)

    try:
        await common_revoke(session, data.serial_no, RevocationReason[data.reason.value])
    except CertAlreadyRevokedError:
        # with the account, this may be the second attempt
        if not account:
            raise TinyPKIError(400, TinyPKIErrorReason.REVOKE_ALREADY_REVOKED)
    except NoDefaultProvisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER)
    except NoCertificateToRevoke:
        raise TinyPKIError(404, TinyPKIErrorReason.REVOKE_NO_CERT_FOUND)
    except RevokeReqStalledError:
        raise TinyPKIError(500, TinyPKIErrorReason.REVOKE_REQ_STALLED)
    except TinyPKIError:
        raise
    except RuntimeError:
        traceback.print_exc()
        raise TinyPKIError(500, TinyPKIErrorReason.REVOKE_GENERIC_ERR)

    audit("Certificate revoked", by=request.state.auth_client_cert["identity"], serial_no=data.serial_no, reason=data.reason.value,
          subject=cert and cert.subject_name, alt_names=cert and cert.subject_alt_names)

    if account:
        account_id = account.id
        serials = await revoke_account_certificates(session, [account_id])
        audit("Account blocked", account_id=account_id, revoked_certificates=serials, by=request.state.auth_client_cert["identity"])

    return RevocationResponseData(status="ok")


@router.get(
    "/api/x509/revoked",
    summary="List all revoked certificates"
)
def route_api_x509_revoked(session: SessionDep) -> list[RevokedCertificateOut]:
    """
    List all revoked certificates.
    """
    return [RevokedCertificateOut.model_validate(r) for r in session.exec(select(Revocation)).all()]
