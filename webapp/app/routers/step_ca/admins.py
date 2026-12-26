"""Step CA's administrators, who manage it with Step CLI. Unrelated to TinyPKI's own (routers/api_admins.py)."""
import asyncio
from typing import Annotated, Literal, Optional

import httpx
from fastapi import APIRouter, Path, Request
from pydantic import BaseModel, Field

from .common import NOT_FOUND, NOT_MANAGED, ClientDep, admin_type, audit_change, provisioner_id, provisioner_names, write_lock
from ...config import TINYPKI_STEP_ADMIN_SUBJECT
from ...dependencies import SessionDep
from ...internal.admins import check_step_admin_name
from ...internal.api_examples import errors
from ...internal.exc import ProvisionerNotFound, TinyPKIError, TinyPKIErrorReason, WrongProvisionerPassword
from ...internal.reserved_names import forget_reserved_names
from ...internal.util import utc_now
from ...internal.validators import NonEmptyStr
from ...middleware import app_logger
from ...stepapi.admin import ADMIN_TYPE_ADMIN, ADMIN_TYPE_SUPER_ADMIN, StepAdminClient, StepAdminError, issue_admin_identity
from ...stepapi.provisioner import get_provisioner_jwk
from ...stepapi.sign import StepSignError

router = APIRouter()

AdminId = Annotated[str, Path(examples=["9d8c1a52-6f0e-4b57-8a35-0c1f7e2b4d96"])]


class StepAdminOut(BaseModel):
    id: str = Field(examples=["9d8c1a52-6f0e-4b57-8a35-0c1f7e2b4d96"])
    subject: str = Field(examples=["anna"])
    provisioner: Optional[str] = Field(examples=["admin"])
    type: Literal["ADMIN", "SUPER_ADMIN"] = Field(examples=["ADMIN"])
    is_own: bool = Field(examples=[False], description="TinyPKI's own administrator")


class ListStepAdminsResponse(BaseModel):
    admins: list[StepAdminOut]


class SuperAdminLogin(BaseModel):
    """
    TinyPKI's own Step CA administrator deliberately isn't a super administrator, so changing administrators needs
    the password of one. It's used for this request only and never stored.

    This guards against mistakes; it isn't a security boundary. An administrator of TinyPKI who writes certificate
    templates can obtain a certificate that Step CA accepts as a super administrator's (docs/security-guidelines.md).
    """
    subject: NonEmptyStr = Field(default="step", examples=["step"])
    provisioner: NonEmptyStr = Field(default="admin", examples=["admin"], description="A JWK provisioner")
    password: str = Field(min_length=1, examples=["the-provisioner-password"])


class SuperAdminRequest(BaseModel):
    login: SuperAdminLogin


class StepAdminCreate(SuperAdminRequest):
    subject: NonEmptyStr = Field(examples=["anna"])
    provisioner: NonEmptyStr = Field(examples=["admin"])
    type: Literal["ADMIN", "SUPER_ADMIN"] = "ADMIN"


class StepAdminUpdate(SuperAdminRequest):
    type: Literal["ADMIN", "SUPER_ADMIN"] = Field(examples=["SUPER_ADMIN"])


_ADMIN_CHANGE_ERRORS = errors(
    (403, TinyPKIErrorReason.STEPCA_LOGIN_FAILED),
    NOT_FOUND,
    NOT_MANAGED,
    (409, (TinyPKIErrorReason.PROVISIONER_IN_USE, "TinyPKI manages Step CA as this administrator.")),
    (409, (TinyPKIErrorReason.LAST_ADMIN, "The last super administrator of Step CA can't be removed.")),
)

ADMIN_TYPES = {"ADMIN": ADMIN_TYPE_ADMIN, "SUPER_ADMIN": ADMIN_TYPE_SUPER_ADMIN}


async def _super_admin(login: SuperAdminLogin, client: StepAdminClient) -> StepAdminClient:
    failed = TinyPKIError(403, TinyPKIErrorReason.STEPCA_LOGIN_FAILED)

    try:
        provisioner = await get_provisioner_jwk(login.provisioner, password=login.password)
        identity = await issue_admin_identity(provisioner, login.subject)
        signed_in = StepAdminClient(identity)
        await signed_in.list_admins()
    except (ProvisionerNotFound, WrongProvisionerPassword, KeyError, StepAdminError) as e:
        app_logger.info("Step CA super administrator login failed", error=e.__class__.__name__)
        raise failed
    except StepSignError as e:
        # the password is right, but e.g. a webhook or the provisioner's settings prevent it
        raise TinyPKIError(403, TinyPKIErrorReason.STEPCA_LOGIN_FAILED,
                           f"Step CA didn't issue a certificate for this super administrator: {e}")

    record = await client.get_provisioner(login.provisioner)
    is_super = record is not None and any(a["subject"] == login.subject and provisioner_id(a) == record["id"]
                   and admin_type(a) == "SUPER_ADMIN" for a in await client.list_admins())

    if not is_super:
        raise failed

    return signed_in


async def _find_admin(client: StepAdminClient, admin_id: str, *, removes_super: bool) -> dict:
    admins = await client.list_admins()
    admin = next((a for a in admins if a["id"] == admin_id), None)

    if not admin:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if admin["subject"] == TINYPKI_STEP_ADMIN_SUBJECT:
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE, "TinyPKI manages Step CA as this administrator.")

    # Step CA's own count is wrong after a type was changed with Step CLI, until it's restarted
    supers = [a for a in admins if admin_type(a) == "SUPER_ADMIN"]

    if removes_super and [a["id"] for a in supers] == [admin_id]:
        raise TinyPKIError(409, TinyPKIErrorReason.LAST_ADMIN, "The last super administrator of Step CA can't be removed.")

    return admin


@router.get("/admins", summary="List Step CA's administrators", responses=errors(NOT_MANAGED))
async def route_list_step_admins(client: ClientDep) -> ListStepAdminsResponse:
    """They manage Step CA with Step CLI. This is unrelated to TinyPKI's administrators (`/api/admins`)."""
    admins, names = await asyncio.gather(client.list_admins(), provisioner_names(client))

    return ListStepAdminsResponse(admins=sorted((
        StepAdminOut(id=a["id"], subject=a["subject"], provisioner=names.get(provisioner_id(a)), type=admin_type(a),
                     is_own=a["subject"] == TINYPKI_STEP_ADMIN_SUBJECT) for a in admins
    ), key=lambda a: a.subject))


@router.post("/admins", status_code=201, summary="Add a Step CA administrator", responses=errors(
    (403, TinyPKIErrorReason.STEPCA_LOGIN_FAILED),
    NOT_MANAGED,
    (409, TinyPKIErrorReason.STEP_ADMIN_NAME_HAS_CERTIFICATES),
))
async def route_create_step_admin(body: StepAdminCreate, request: Request, client: ClientDep,
                                  session: SessionDep) -> StepAdminOut:
    """
    Refused while unexpired certificates with this name exist from the same provisioner, revoked or not: Step CA would
    accept them as the administrator's.
    """
    async with write_lock:
        now = utc_now()
        await asyncio.to_thread(check_step_admin_name, session, body.subject, body.provisioner, now)
        signed_in = await _super_admin(body.login, client)
        created = await signed_in.create_admin(body.subject, body.provisioner, ADMIN_TYPES[body.type])

    forget_reserved_names()
    audit_change(request, "administrator added", subject=body.subject, type=body.type, login=body.login.subject)
    return StepAdminOut(id=created["id"], subject=body.subject, provisioner=body.provisioner, type=body.type, is_own=False)


@router.post("/admins/{admin_id}/type", status_code=204, summary="Change a Step CA administrator's type",
             responses=_ADMIN_CHANGE_ERRORS)
async def route_update_step_admin(admin_id: AdminId, body: StepAdminUpdate, request: Request, client: ClientDep):
    """
    The administrator is removed and added again, with a new id, because Step CA miscounts its super administrators
    after changing a type.
    """
    async with write_lock:
        admin = await _find_admin(client, admin_id, removes_super=body.type == "ADMIN")

        if admin_type(admin) == body.type:
            return

        provisioner = (await provisioner_names(client))[provisioner_id(admin)]

        if (admin["subject"], provisioner) == (body.login.subject, body.login.provisioner):
            raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                               "Sign in as another super administrator to change this one.")

        signed_in = await _super_admin(body.login, client)
        await signed_in.delete_admin(admin_id)

        try:
            await signed_in.create_admin(admin["subject"], provisioner, ADMIN_TYPES[body.type])
        except (StepAdminError, httpx.HTTPError):
            await signed_in.create_admin(admin["subject"], provisioner, ADMIN_TYPES[admin_type(admin)])
            raise

    audit_change(request, "administrator changed", subject=admin["subject"], type=body.type, login=body.login.subject)


@router.post("/admins/{admin_id}/remove", status_code=204, summary="Remove a Step CA administrator",
             responses=_ADMIN_CHANGE_ERRORS)
async def route_remove_step_admin(admin_id: AdminId, body: SuperAdminRequest, request: Request, client: ClientDep):
    async with write_lock:
        admin = await _find_admin(client, admin_id, removes_super=True)
        await (await _super_admin(body.login, client)).delete_admin(admin_id)

    forget_reserved_names()
    audit_change(request, "administrator removed", subject=admin["subject"], login=body.login.subject)
