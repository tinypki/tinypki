from datetime import datetime
from enum import Enum
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import ColumnElement
from sqlmodel import Session, func, or_, select, col

from ..dbmodels.tinypki import Account, TinyInvitation
from ..dependencies import get_session
from ..internal.access import is_operator, operator_access
from ..internal.audit import audit
from ..internal.account_revocation import (REVOCATION_ERRORS, check_may_block, prevent_new_certificates,
                                           revoke_account_certificates)
from ..internal.api_examples import ISSUED_AT, SERIAL_NO, errors
from ..internal.util import utc_now
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.self_service import account_certificates, with_valid_certificates
from ..internal.x509_list_query import search_term, serial_numbers

router = APIRouter()

ACCOUNTS_PER_PAGE = 100


class AccountOut(BaseModel):
    id: int = Field(examples=[7])
    provider_name: str = Field(examples=["GitHub"])
    subject: str = Field(examples=["583231"], description="The provider's id of the user, which never changes")
    username: Optional[str] = Field(examples=["janusz"])
    name: Optional[str] = Field(examples=["Janusz Kowalski"])
    email: Optional[str] = Field(examples=["janusz@example.com"])
    blocked: bool = Field(examples=[False])
    wrong_codes: int = Field(examples=[0], description="Wrong one-time codes entered without an invitation. 5 of them block the "
                                                       "account, without revoking its certificates")
    created_at: datetime = Field(examples=[ISSUED_AT])
    last_sign_in_at: datetime = Field(examples=[ISSUED_AT])
    valid_certificates: list[str] = Field(examples=[[SERIAL_NO]], description="Serial numbers of the unexpired, unrevoked "
                                                                              "certificates that the account obtained")


class AccountStatus(Enum):
    WITH_CERTIFICATES = "WITH_CERTIFICATES"
    WITHOUT_CERTIFICATES = "WITHOUT_CERTIFICATES"
    BLOCKED = "BLOCKED"


def _has_status(status: AccountStatus, now: datetime) -> ColumnElement[bool]:
    if status is AccountStatus.BLOCKED:
        return col(Account.blocked).is_(True)

    valid = col(Account.id).in_(with_valid_certificates(now))
    return valid if status is AccountStatus.WITH_CERTIFICATES else ~valid


class ListAccountsResponse(BaseModel):
    count: int = Field(examples=[1], description="All that match, not only the ones on this page")
    accounts: list[AccountOut]
    providers: list[str] = Field(examples=[["GitHub"]], description="All that accounts are from, also deleted ones, for the filter")


@router.get("/api/accounts", summary="List accounts of identity providers that got certificates or entered one-time codes")
@operator_access
def route_api_list_accounts(
        search: Annotated[Optional[str], Query(
            description="Part of the username, name or e-mail address; or the provider's whole id of the user, or the whole serial number "
                        "of a certificate that the account obtained")] = None,
        status: Annotated[list[AccountStatus], Query(
            description="Only with one of these; may be repeated. Certificates count if they are valid")] = [],  # noqa: B006
        provider: Annotated[list[str], Query(description="Only from one of these providers; may be repeated")] = [],  # noqa: B006
        blueprint: Annotated[list[str], Query(
            description="Only ones that obtained a certificate, valid or not, with one of these blueprints; may be repeated")] = [],  # noqa: B006
        page_no: Annotated[int, Query(ge=1, description="100 accounts per page")] = 1,
        session: Session = Depends(get_session)) -> ListAccountsResponse:
    """The ones that signed in last come first. The names and addresses are from that sign-in."""
    query, now = select(Account), utc_now()
    obtained = select(TinyInvitation.account_id).where(
        col(TinyInvitation.serial_no).is_not(None), col(TinyInvitation.account_id).is_not(None))

    if term := search_term(search):
        query = query.where(or_(
            *(col(column).icontains(term, autoescape=True) for column in (Account.username, Account.name, Account.email)),
            col(Account.subject) == term,
            col(Account.id).in_(obtained.where(col(TinyInvitation.serial_no).in_(serial_numbers(term))))))

    if status:
        query = query.where(or_(*(_has_status(s, now) for s in status)))

    if provider:
        query = query.where(col(Account.provider_name).in_(provider))

    if blueprint:
        query = query.where(col(Account.id).in_(obtained.where(col(TinyInvitation.blueprint_name).in_(blueprint))))

    count = session.exec(select(func.count()).select_from(query.subquery())).one()
    accounts = session.exec(query.order_by(col(Account.last_sign_in_at).desc(), col(Account.id))
                            .offset((page_no - 1) * ACCOUNTS_PER_PAGE).limit(ACCOUNTS_PER_PAGE)).all()
    certificates = account_certificates(session, [a.id for a in accounts], now)

    providers = session.exec(select(Account.provider_name).distinct().order_by(Account.provider_name)).all()

    return ListAccountsResponse(count=count, providers=list(providers), accounts=[
        AccountOut(**a.model_dump(), valid_certificates=[c.serial_no for c in certificates[a.id]]) for a in accounts])


def _get_account(session: Session, account_id: int) -> Account:
    account = session.get(Account, account_id)

    if not account:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return account


AccountId = Annotated[int, Path(examples=[7])]


@router.post("/api/accounts/{account_id}/block", status_code=204, summary="Block an account and revoke its certificates",
             responses=errors(
                 (403, TinyPKIErrorReason.PANEL_USER_PROTECTED),
                 (404, TinyPKIErrorReason.OBJECT_NOT_FOUND),
                 *REVOCATION_ERRORS))
@operator_access
async def route_api_block_account(account_id: AccountId, request: Request, session: Session = Depends(get_session)):
    """
    For collaborators who have left: deleting their account at the identity provider doesn't affect certificates that exist. The
    account can't get new ones, and all of its valid certificates are revoked (reason: affiliationChanged). If that fails, it
    stays blocked and the request can be repeated. Operators can't block accounts that have certificates of panel users.
    """
    account = _get_account(session, account_id)
    check_may_block(session, account_id, operator=is_operator(request))
    # first, so that no certificate is issued after the existing ones have been looked up
    await prevent_new_certificates(session, account)
    serials = await revoke_account_certificates(session, [account_id])
    audit("Account blocked", account_id=account_id, revoked_certificates=serials,
          by=request.state.auth_client_cert["identity"])


@router.post("/api/accounts/{account_id}/unblock", status_code=204, summary="Let an account get certificates again",
             responses=errors((404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
@operator_access
def route_api_unblock_account(account_id: AccountId, request: Request, session: Session = Depends(get_session)):
    """Certificates that were revoked stay revoked. Wrong one-time codes are counted from zero again."""
    account = _get_account(session, account_id)
    account.blocked, account.wrong_codes = False, 0
    session.add(account)
    session.commit()
    audit("Account unblocked", account_id=account_id, by=request.state.auth_client_cert["identity"])
