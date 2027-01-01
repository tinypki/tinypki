import asyncio
from datetime import datetime
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Path, Request
from pydantic import BaseModel, Field
from sqlmodel import Session

from ..dbmodels.tinypki import AdminRole
from ..dependencies import get_session
from ..internal.account_revocation import REVOCATION_ERRORS, revoke_all, wait_until_issued
from ..internal.audit import audit
from ..internal.admins import (list_admins, remove_admin, admin_certificates, certificates_by_identity,
                               get_removable_admin, invitation_identities, set_role, taking_access)
from ..internal.api_examples import errors
from ..internal.exc import TinyPKIErrorReason
from ..internal.invitation_logic import cancel_admin_invitations
from ..internal.util import utc_now
from ..stepapi.revoke import RevocationReason

router = APIRouter()


class AdminOut(BaseModel):
    identity: str = Field(examples=["tinyadmin"])
    role: AdminRole = Field(examples=[AdminRole.ADMIN], description="ADMIN: everything; OPERATOR: only certificates and "
                                                                    "invitations")
    created_at: datetime = Field(examples=["2026-01-05T09:12:44.302118"])
    created_by: Optional[str] = Field(examples=[None], description="Administrator who created the invitation; "
                                                                   "null for the one created by bootstrap")
    valid_certificates: list[str] = Field(examples=[["209605517770359823154247719758652479602"]],
                                         description="Serial numbers of the administrator's unexpired, "
                                                      "unrevoked certificates")


class ListAdminsResponse(BaseModel):
    admins: list[AdminOut]


@router.get("/api/admins", summary="List panel users")
def route_api_list_admins(session: Session = Depends(get_session)) -> ListAdminsResponse:
    """New ones are added with invitations whose blueprint has a `grants_role`."""
    now = utc_now()
    admins = list_admins(session)
    certificates = certificates_by_identity(session, [a.identity for a in admins], now)

    return ListAdminsResponse(admins=[
        AdminOut(
            identity=a.identity,
            role=a.role,
            created_at=a.created_at,
            created_by=a.created_by,
            valid_certificates=[c.serial_no for c in certificates[a.identity]],
        )
        for a in admins
    ])


class RoleRequest(BaseModel):
    role: AdminRole = Field(examples=[AdminRole.OPERATOR])


@router.put("/api/admins/{identity:path}/role", status_code=204, summary="Change the role of a panel user",
            responses=errors((400, TinyPKIErrorReason.LAST_ADMIN), (404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
async def route_api_set_role(identity: Annotated[str, Path(examples=["anna-admin"])], body: RoleRequest, request: Request,
                             session: Session = Depends(get_session)):
    """
    Takes effect at once, also for certificates issued before. The last administrator with a valid certificate can't
    become an operator.
    """
    async with taking_access:
        admin = await asyncio.to_thread(set_role, session, identity, body.role, utc_now())

    audit("Role of a panel user changed", identity=admin.identity, role=admin.role.value,
          by=request.state.auth_client_cert["identity"])


@router.delete("/api/admins/{identity:path}", status_code=204, summary="Remove a panel user",
               responses=errors(
                   (400, TinyPKIErrorReason.LAST_ADMIN),
                   (404, TinyPKIErrorReason.OBJECT_NOT_FOUND),
                   *REVOCATION_ERRORS,
               ))
async def route_api_remove_admin(identity: Annotated[str, Path(examples=["anna-admin"])],
                                 request: Request, session: Session = Depends(get_session)):
    """
    Their valid certificates for the panel are revoked (reason: privilegeWithdrawn), so that they can't come back to life if the
    same name is invited again. Invitations to the panel with their name that haven't been redeemed are deleted for the
    same reason. Certificates with their name from provisioners that aren't allowed for signing in stay valid: see
    `POST /api/people/{name}/end-access` for ending all access. The last administrator with a valid certificate can't be removed.
    """
    async with taking_access:
        now = utc_now()
        name = get_removable_admin(session, identity, now).identity
        # first, so that no certificate is issued after the existing ones have been looked up
        cancelled = cancel_admin_invitations(session, name, now)
        await wait_until_issued(session, lambda i: i.grants_role is not None and name in invitation_identities(i.subject_alt_names))
        serials = [c.serial_no for c in admin_certificates(session, name, now)]

        # before the removal: if a certificate can't be revoked, the administrator stays and it can be tried again
        await revoke_all(session, serials, RevocationReason.privilegeWithdrawn)
        remove_admin(session, name, now)

    audit("Panel user removed", identity=name, revoked_certificates=serials,
          deleted_invitations=cancelled,
          by=request.state.auth_client_cert["identity"])
