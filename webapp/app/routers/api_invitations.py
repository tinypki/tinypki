import re
from datetime import datetime
from enum import Enum
from typing import Annotated, Optional, List

from fastapi import APIRouter, Body, Depends, Path, Query, Request
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import ColumnElement, and_, any_, literal
from sqlmodel import Session, func, select, or_, col

from ..config import REQUIRE_CODE
from ..dbmodels.tinypki import (Account, AdminRole, IdentityProvider, InvitationStatus, KeygenFlow, SubjectMode, TinyBlueprint,
                                TinyInvitation)
from ..dependencies import get_session
from ..internal.access import is_operator, operator_access
from ..internal.audit import audit
from ..internal.api_examples import REDEEM_CODE, SERIAL_NO, errors, examples
from ..internal.features import Feature, check_code_required, check_provider_enabled, enabled_providers, needs_any
from ..internal.invitation_logic import Names, add_invitation, delete_invitation, get_deletable_invitation, prepare_invitation
from ..internal.messages import email_configured, sms_configured
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.san_utils import common_name_of
from ..internal.util import utc_now
from ..internal.x509_list_query import search_term, serial_numbers
from ..internal.validators import DNSNameStr, Duration, EmailStr, NonEmptyStr, PhoneNumber, SubjectAltName

router = APIRouter()


class ReqSimpleDNS(BaseModel):
    name: DNSNameStr = Field(examples=["server.example.com"])


class ReqSimpleEmail(BaseModel):
    name: EmailStr = Field(examples=["janusz@example.com"])


class ReqDefault(BaseModel):
    subject_common_name: str = Field(examples=["server.example.com"],
                                     description="May be empty. Only for showing: it gives access to nothing")
    subject_alt_names: list[SubjectAltName] = Field(
        examples=[["dns:server.example.com", "ip:10.0.0.15"]], description="At least one")


class RequiredSignIn(BaseModel):
    provider: str = Field(examples=["GitHub"], description="Identity provider that the recipient signs in with")
    username: Optional[NonEmptyStr] = Field(default=None, examples=["janusz"], description="Only with this username")
    email: Optional[EmailStr] = Field(
        default=None, examples=[None], description="Only with an account that has this e-mail address. If the provider "
                                                   "doesn't vouch for it, a code is sent to it")

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def check_account(self):
        if self.username and self.email:
            raise ValueError("either a username or an e-mail address, not both")

        return self


class InvitationCreateRequest(BaseModel):
    subject_mode: SubjectMode = Field(examples=[SubjectMode.SIMPLE_EMAIL], description="The blueprint's one")
    req_simple_dns: ReqSimpleDNS | None = Field(default=None, description="For SIMPLE_DNS")
    req_simple_email: ReqSimpleEmail | None = Field(default=None, description="For SIMPLE_EMAIL")
    req_default: ReqDefault | None = Field(default=None, description="For DEFAULT")

    not_after: Optional[Duration] = Field(
        default=None, description="How long the certificate will be valid after it's issued, e.g. 12h, 90d or 1y. "
                                  "null: the blueprint's default")
    invitation_validity: Optional[Duration] = Field(
        default=None, description="How long the invitation can be redeemed, e.g. 30m, 24h or 7d. "
                                  "null: the blueprint's default")

    verify_email: Optional[EmailStr] = Field(
        default=None, examples=[None], description="Besides the invitation code, the recipient needs a one-time code sent "
                                                   "to this address (or an account of a provider that vouches for it)")
    verify_phone: Optional[PhoneNumber] = Field(
        default=None, examples=[None], description="The same with an SMS, e.g. +48 123 456 789")
    sign_in: Optional[RequiredSignIn] = Field(
        default=None, description="Besides the invitation code, the recipient has to sign in with an identity provider")

    # a misspelled or outdated field must not silently turn into the blueprint's default
    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def check_names(self):
        field = {SubjectMode.SIMPLE_DNS: "req_simple_dns", SubjectMode.SIMPLE_EMAIL: "req_simple_email",
                 SubjectMode.DEFAULT: "req_default"}[self.subject_mode]

        if not getattr(self, field):
            raise ValueError(f"{field} is required for the subject mode {self.subject_mode.value}")

        if not self.names()[1]:
            raise ValueError(TinyPKIErrorReason.ALT_NAME_REQUIRED.value)

        return self

    def names(self) -> tuple[Optional[str], list[str]]:
        """The Common Name and the SANs."""
        match self.subject_mode:
            case SubjectMode.SIMPLE_DNS if self.req_simple_dns:
                san = f"dns:{self.req_simple_dns.name}"
                return common_name_of(san), [san]
            case SubjectMode.SIMPLE_EMAIL if self.req_simple_email:
                san = f"email:{self.req_simple_email.name}"
                return common_name_of(san), [san]
            case SubjectMode.DEFAULT if self.req_default:
                return self.req_default.subject_common_name.strip() or None, self.req_default.subject_alt_names

        return None, []


class InvitationCreateResponse(BaseModel):
    id: int = Field(examples=[42])
    subject_common_name: Optional[str] = Field(examples=["janusz@example.com"])
    subject_alt_names: list[str] = Field(examples=[["email:janusz@example.com"]])
    grants_role: Optional[AdminRole] = Field(examples=[None])
    redeem_code: str = Field(examples=[REDEEM_CODE], description="For the invited person; can't be read again")
    expires_at: str = Field(examples=["2026-03-05T14:40:02.118254"])


_CREATE_EXAMPLES = examples(
    email=("Blueprint with the subject mode SIMPLE_EMAIL", {
        "subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": "janusz@example.com"}}),
    dns=("SIMPLE_DNS, with other validity periods than the blueprint's", {
        "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "server.example.com"},
        "not_after": "90d", "invitation_validity": "12h"}),
    default=("DEFAULT: any names", {
        "subject_mode": "DEFAULT", "req_default": {
            "subject_common_name": "server.example.com",
            "subject_alt_names": ["dns:server.example.com", "ip:10.0.0.15", "uri:https://server.example.com"]}}),
    verified=("With a code sent by e-mail and an account at an identity provider", {
        "subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": "janusz@example.com"},
        "verify_email": "janusz@example.com", "sign_in": {"provider": "GitHub", "username": "janusz"}}),
    administrator=("An administrator (blueprint \"admin\")", {
        "subject_mode": "DEFAULT", "req_default": {
            "subject_common_name": "anna-admin", "subject_alt_names": ["dns:anna-admin"]}}),
)


class InvitationOut(BaseModel):
    id: int = Field(examples=[42])

    blueprint_name: str = Field(examples=["employees"])

    subject_common_name: Optional[str] = Field(examples=["janusz@example.com"])
    subject_alt_names: List[str] = Field(examples=[["email:janusz@example.com"]])
    not_after: str = Field(examples=["1y"], description="How long the certificate is valid after it's issued")
    grants_role: Optional[AdminRole] = Field(
        examples=[None], description="The invitation's identity became a user of the panel with this role; taken from the "
                                     "blueprint when the invitation was created")
    created_by: Optional[str] = Field(examples=["tinyadmin"], description="null: bootstrap, the command line or self-service")
    verify_email: Optional[str] = Field(examples=[None])
    verify_phone: Optional[str] = Field(examples=[None])
    sign_in: Optional[RequiredSignIn] = Field()
    self_service: bool = Field(examples=[False], description="There was no invitation: the account got the certificate "
                                                             "by signing in with an identity provider")
    account: Optional[str] = Field(default=None, examples=[None], description="Who redeemed it, if they signed in with an "
                                                                              "identity provider")

    status: InvitationStatus = Field(examples=[InvitationStatus.ISSUED])
    created_at: datetime = Field(examples=["2026-02-26T14:40:02.118254"])
    expires_at: datetime = Field(examples=["2026-03-05T14:40:02.118254"])

    serial_no: Optional[str] = Field(examples=[SERIAL_NO], description="The issued certificate; null before that")
    keygen_flow: Optional[KeygenFlow] = Field(examples=[KeygenFlow.CLIENT_SIDE], description="How the key was generated")
    error_message: Optional[str] = Field(examples=[None], description="Why the certificate couldn't be issued")

    model_config = {"from_attributes": True}


class ShownStatus(Enum):
    """What the panel shows: an invitation that nobody has redeemed in time doesn't get another status in the database."""
    CREATED = "CREATED"
    OPENED = "OPENED"
    LOCKED = "LOCKED"
    EXCEPTION = "EXCEPTION"
    ISSUED = "ISSUED"
    DELETED = "DELETED"
    EXPIRED = "EXPIRED"


def _is_shown_as(status: ShownStatus, now: datetime) -> ColumnElement[bool]:
    waiting = [InvitationStatus.CREATED, InvitationStatus.OPENED]

    if status is ShownStatus.EXPIRED:
        return and_(col(TinyInvitation.status).in_(waiting), col(TinyInvitation.expires_at) <= now)

    stored = InvitationStatus(status.value)
    has_status = col(TinyInvitation.status) == stored
    return and_(has_status, col(TinyInvitation.expires_at) > now) if stored in waiting else has_status


class ListInvitationsResponse(BaseModel):
    invitations: list[InvitationOut]
    creators: list[str] = Field(examples=[["tinyadmin"]], description="Everybody who created any, for the filter")


class InvitationOptionsResponse(BaseModel):
    identity_providers: list[str] = Field(examples=[["GitHub"]], description="For sign_in")
    disabled_identity_providers: list[str] = Field(
        examples=[[]], description="Can't be used, because their protocol is turned off in this installation")
    email: bool = Field(examples=[True], description="TinyPKI can send e-mails, for verify_email")
    phone: bool = Field(examples=[True], description="TinyPKI can send SMS, for verify_phone")


@router.get("/api/invitation-options", summary="What invitations can require besides their code")
@operator_access
def route_api_invitation_options(session: Session = Depends(get_session)) -> InvitationOptionsResponse:
    names, enabled = session.exec(select(IdentityProvider.name).order_by(IdentityProvider.name)).all(), enabled_providers(session)

    return InvitationOptionsResponse(
        identity_providers=[n for n in names if n in enabled],
        disabled_identity_providers=[n for n in names if n not in enabled],
        email=email_configured(), phone=sms_configured())


@router.get("/api/invitations", summary="List invitations")
@operator_access
def route_api_list_invitations(
        before_id: Optional[int] = Query(default=None, description="Only older ones than this id, for the next page"),
        subject: Optional[str] = Query(default=None, description="Exact Common Name, or a SAN with its type, "
                                                              "e.g. email:janusz@example.com"),
        search: Annotated[Optional[str], Query(
            description="Part of the Common Name, of a SAN, or of the username, name or e-mail address of the account that redeemed it; or "
                        "its whole id, or the certificate's whole serial number")] = None,
        status: Annotated[list[ShownStatus], Query(
            description="Only with one of these; may be repeated. EXPIRED: nobody has redeemed it in time")] = [],  # noqa: B006
        blueprint: Annotated[list[str], Query(description="Only with one of these blueprints; may be repeated")] = [],  # noqa: B006
        created_by: Annotated[list[str], Query(description="Only created by one of these panel users; may be repeated")] = [],  # noqa: B006
        session: Session = Depends(get_session)
) -> ListInvitationsResponse:
    """Up to 100 invitations, newest first. The codes are never returned."""
    query = select(TinyInvitation, Account) \
        .outerjoin(Account, col(Account.id) == TinyInvitation.account_id) \
        .order_by(col(TinyInvitation.id).desc())

    if before_id is not None:
        query = query.where(TinyInvitation.id < before_id)

    if subject is not None:
        query = query.where(or_(
            TinyInvitation.subject_common_name == subject,
            literal(subject) == any_(col(TinyInvitation.subject_alt_names)),
        ))

    if term := search_term(search):
        query = query.where(or_(
            *(column.icontains(term, autoescape=True) for column in (
                col(TinyInvitation.subject_common_name), func.array_to_string(TinyInvitation.subject_alt_names, " "),
                col(Account.username), col(Account.name), col(Account.email))),
            col(TinyInvitation.serial_no).in_(serial_numbers(term)),
            # as the panel shows it, #12; more digits are no id, and too many for the database
            *([col(TinyInvitation.id) == int(term.removeprefix("#"))] if re.fullmatch(r"#?[0-9]{1,9}", term) else []),
        ))

    if status:
        now = utc_now()
        query = query.where(or_(*(_is_shown_as(s, now) for s in status)))

    if blueprint:
        query = query.where(col(TinyInvitation.blueprint_name).in_(blueprint))

    if created_by:
        query = query.where(col(TinyInvitation.created_by).in_(created_by))

    invitations = []

    for invitation, account in session.exec(query.limit(100)).all():
        out = InvitationOut.model_validate({
            **invitation.model_dump(), "account": account and f"{account.username or account.email or account.subject} "
                                                              f"({account.provider_name})"})
        invitations.append(out)

    creators = session.exec(select(TinyInvitation.created_by).where(col(TinyInvitation.created_by).is_not(None))
                            .distinct().order_by(TinyInvitation.created_by)).all()

    return ListInvitationsResponse(invitations=invitations, creators=[c for c in creators if c])


def _check_verification(session: Session, body: InvitationCreateRequest) -> None:
    """Whether the recipient will be able to prove what the invitation asks for."""
    check_code_required(email=body.verify_email, phone=body.verify_phone, sign_in=body.sign_in.model_dump() if body.sign_in else None)

    # with REQUIRE_CODE, a code is sent even if the provider vouches for the account's address
    needs_email = body.verify_email or (REQUIRE_CODE and body.sign_in and body.sign_in.email)

    if (needs_email and not email_configured()) or (body.verify_phone and not sms_configured()):
        raise TinyPKIError(400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED)

    if body.sign_in:
        if not session.get(IdentityProvider, body.sign_in.provider):
            raise TinyPKIError(400, TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER)

        check_provider_enabled(session, body.sign_in.provider)


@router.post("/api/invitations/{blueprint_name:path}", summary="Create an invitation",
             dependencies=[Depends(needs_any(Feature.INVITATIONS))], responses=errors(
    (403, TinyPKIErrorReason.FEATURE_DISABLED),
    (403, TinyPKIErrorReason.CODE_REQUIRED),
    (400, (TinyPKIErrorReason.INVALID_REQUEST, "Blueprint 'employees' requires subject_mode SIMPLE_EMAIL")),
    (400, TinyPKIErrorReason.NAME_RESERVED),
    (400, TinyPKIErrorReason.NAME_IS_ADMIN),
    (400, (TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION,
           f"{TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION.value} It allows 5m to 8760h.")),
    (400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED),
    (403, TinyPKIErrorReason.BLUEPRINT_NOT_FOR_OPERATORS),
    (403, TinyPKIErrorReason.PANEL_USER_PROTECTED),
    (404, (TinyPKIErrorReason.OBJECT_NOT_FOUND, "Blueprint not found.")),
    (409, TinyPKIErrorReason.BLUEPRINT_ARCHIVED),
    (409, TinyPKIErrorReason.PANEL_NAME_OF_ANOTHER),
    (409, TinyPKIErrorReason.PANEL_ROLE_DIFFERS),
    (409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES),
))
@operator_access
async def api_create_invitation(
    blueprint_name: Annotated[str, Path(examples=["employees"])],
    body: Annotated[InvitationCreateRequest, Body(openapi_examples=_CREATE_EXAMPLES)],
    request: Request,
    session: Session = Depends(get_session),
) -> InvitationCreateResponse:
    """
    The blueprint decides whether the invitation gives access to the panel. If it does, the invitation's identity (its
    first DNS or e-mail SAN) becomes a user of the panel, and the certificate can sign in to it.
    The code is returned only once. A panel user's name can only be used with a blueprint whose provisioner can't sign in to the panel,
    and not by operators.
    """
    blueprint = session.get(TinyBlueprint, blueprint_name)

    if not blueprint:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND, "Blueprint not found.")

    if is_operator(request) and not (blueprint.available_to_operators and not blueprint.grants_role):
        raise TinyPKIError(403, TinyPKIErrorReason.BLUEPRINT_NOT_FOR_OPERATORS)

    _check_verification(session, body)

    if body.subject_mode != blueprint.subject_mode:
        raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST,
                           f"Blueprint '{blueprint_name}' requires subject_mode {blueprint.subject_mode.value}")

    cn, sans = body.names()
    names = Names.BY_OPERATOR if is_operator(request) else Names.BY_ADMINISTRATOR
    invitation, redeem_code = await prepare_invitation(session, blueprint, cn, sans, names, not_after=body.not_after,
                                                       validity=body.invitation_validity)
    invitation.created_by = request.state.auth_client_cert["identity"]
    invitation.verify_email = body.verify_email
    invitation.verify_phone = body.verify_phone
    invitation.sign_in = body.sign_in.model_dump() if body.sign_in else None
    add_invitation(session, invitation)

    audit("Invitation created", by=invitation.created_by, invitation_id=invitation.id, blueprint=blueprint_name,
          subject=invitation.subject_common_name, alt_names=invitation.subject_alt_names,
          grants_role=invitation.grants_role and invitation.grants_role.value)
    return InvitationCreateResponse(
        id=invitation.id,
        subject_common_name=invitation.subject_common_name,
        subject_alt_names=invitation.subject_alt_names,
        grants_role=invitation.grants_role,
        redeem_code=redeem_code,
        expires_at=invitation.expires_at.isoformat(),
    )


@router.delete("/api/invitations/{invitation_id}", status_code=204, summary="Delete an invitation", responses=errors(
    (400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES),
    (403, TinyPKIErrorReason.PANEL_USER_PROTECTED),
    (404, TinyPKIErrorReason.OBJECT_NOT_FOUND),
))
@operator_access
async def api_delete_invitation(
    invitation_id: Annotated[int, Path(examples=[42])],
    request: Request,
    session: Session = Depends(get_session),
):
    """Its code stops working. Invitations whose certificate was issued can't be deleted.
    Operators can't delete invitations to the panel."""
    if is_operator(request) and get_deletable_invitation(session, invitation_id).grants_role:
        raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)

    delete_invitation(session, invitation_id)
