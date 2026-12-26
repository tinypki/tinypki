"""What Step CA is, and its CRL."""
import asyncio
from typing import Optional

import httpx
from fastapi import APIRouter
from pydantic import BaseModel, Field

from .common import step_errors
from ...config import STEPCA_URL, TINYPKI_CRL_URL
from ...internal.step_admin import tinypki_admin_client
from ...internal.x509_template import crl_idp_urls
from ...stepapi.ca_fingerprint import get_step_ca_verify

router = APIRouter()


class StepCAStatus(BaseModel):
    version: str = Field(examples=["0.31.0"])
    managed: bool = Field(examples=[True], description="TinyPKI can change Step CA's configuration")
    ssh_enabled: bool = Field(examples=[True], description="Step CA has SSH CA keys")
    url: str = Field(examples=["https://ca:9000"], description="How TinyPKI reaches Step CA")


@router.get("", summary="Step CA's version and capabilities")
async def route_status() -> StepCAStatus:
    async with step_errors():
        async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=10) as http:
            version, ssh = await asyncio.gather(http.get(STEPCA_URL + "/version"), http.get(STEPCA_URL + "/ssh/roots"))
            version.raise_for_status()

        return StepCAStatus(
            version=version.json()["version"],
            managed=await tinypki_admin_client() is not None,
            ssh_enabled=ssh.status_code == 200,
            url=STEPCA_URL,
        )


class CRLStatus(BaseModel):
    available: bool = Field(examples=[True], description="Step CA serves a CRL")
    url: Optional[str] = Field(examples=["https://pki.example.com/public/api/crl"],
                               description="Where this TinyPKI publishes the CRL")
    idp_urls: list[str] = Field(examples=[["https://pki.example.com/public/api/crl"]],
                                description="Issuing Distribution Points named by the CRL. If there are any, clients "
                                            "refuse the CRL for certificates that point to another address")


@router.get("/crl", summary="Addresses of Step CA's CRL")
async def route_crl() -> CRLStatus:
    async with step_errors():
        async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=10) as http:
            res = await http.get(STEPCA_URL + "/1.0/crl")

    available = res.status_code == 200
    return CRLStatus(available=available, url=TINYPKI_CRL_URL, idp_urls=crl_idp_urls(res.content) if available else [])
