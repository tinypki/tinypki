"""What somebody has access with, whatever it came from, and ending all of it."""
from datetime import datetime
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Path, Request
from pydantic import BaseModel, Field
from sqlmodel import Session, col, select

from ..dbmodels.tinypki import AdminRole, TinyInvitation
from ..dependencies import get_session
from ..internal.access import is_operator, operator_access
from ..internal.account_revocation import REVOCATION_ERRORS
from ..internal.admins import is_panel_certificate, sign_in_provisioners, taking_access
from ..internal.api_examples import EXPIRES_AT, SERIAL_NO, errors
from ..internal.audit import audit
from ..internal.exc import TinyPKIErrorReason
from ..internal.people import check_may_end_access, end_access, find_person
from ..internal.util import utc_now

router = APIRouter()


class PersonCertificate(BaseModel):
    serial_no: str = Field(examples=[SERIAL_NO])
    subject_alt_names: list[str] = Field(examples=[["email:janusz@example.com"]])
    provisioner_name: Optional[str] = Field(examples=["collaborators"])
    blueprint: Optional[str] = Field(examples=["employees"])
    time_not_after: datetime = Field(examples=[EXPIRES_AT])
    panel: bool = Field(examples=[False], description="Gives access to the panel")


class PersonAccount(BaseModel):
    id: int = Field(examples=[7])
    name: str = Field(examples=["janusz"])
    provider_name: str = Field(examples=["GitHub"])
    blocked: bool = Field(examples=[False])


class PersonInvitation(BaseModel):
    id: int = Field(examples=[42])
    blueprint_name: str = Field(examples=["employees"])
    expires_at: datetime = Field(examples=[EXPIRES_AT])
    panel: bool = Field(examples=[False], description="To the panel")


class PersonOut(BaseModel):
    name: str = Field(examples=["janusz@example.com"])
    panel_role: Optional[AdminRole] = Field(examples=[None])
    certificates: list[PersonCertificate] = Field(description="Valid ones with this name, and others that the accounts obtained")
    accounts: list[PersonAccount] = Field(description="Of identity providers: with this e-mail address, or that obtained a certificate "
                                                      "with this name")
    invitations: list[PersonInvitation] = Field(description="That haven't been redeemed")


PersonName = Annotated[str, Path(examples=["janusz@example.com"], description="An e-mail address or a DNS name")]


@router.get("/api/people/{name:path}", summary="What somebody has access with")
@operator_access
def route_api_person(name: PersonName, session: Session = Depends(get_session)) -> PersonOut:
    """
    Found by an alternative name of certificates, never by their Common Name. Everything is empty for somebody without access.
    """
    person, sign_in = find_person(session, name, utc_now()), sign_in_provisioners(session)
    blueprints = dict(session.exec(select(TinyInvitation.serial_no, TinyInvitation.blueprint_name).where(
        col(TinyInvitation.serial_no).in_([c.serial_no for c in person.certificates]))).all())

    return PersonOut(
        name=person.name, panel_role=person.panel_user.role if person.panel_user else None,
        certificates=[PersonCertificate(
            serial_no=c.serial_no, subject_alt_names=c.subject_alt_names or [], provisioner_name=c.provisioner_name,
            blueprint=blueprints.get(c.serial_no), time_not_after=c.time_not_after,
            panel=c.provisioner_name in sign_in and is_panel_certificate(session, c)) for c in person.certificates],
        accounts=[PersonAccount(id=a.id, name=a.username or a.email or a.subject, provider_name=a.provider_name, blocked=a.blocked)
                  for a in person.accounts],
        invitations=[PersonInvitation(id=i.id, blueprint_name=i.blueprint_name, expires_at=i.expires_at, panel=i.grants_role is not None)
                     for i in person.invitations])


@router.post("/api/people/{name:path}/end-access", status_code=204, summary="End all access of somebody", responses=errors(
    (400, TinyPKIErrorReason.LAST_ADMIN), (403, TinyPKIErrorReason.PANEL_USER_PROTECTED), *REVOCATION_ERRORS))
@operator_access
async def route_api_end_access(name: PersonName, request: Request, session: Session = Depends(get_session)):
    """
    For somebody who has left: blocks their accounts, deletes their invitations, revokes their certificates (reason:
    affiliationChanged) and removes them from the panel's users; everything that `GET /api/people/{name}` shows. If it fails, it can
    be repeated. Operators can't do this to panel users.
    """
    if is_operator(request):
        check_may_end_access(session, find_person(session, name, utc_now()))

    async with taking_access:
        ended = await end_access(session, name)

    audit("Access of somebody ended", name=name, revoked_certificates=ended.revoked_certificates,
          blocked_accounts=ended.blocked_accounts, deleted_invitations=ended.deleted_invitations,
          by=request.state.auth_client_cert["identity"])
