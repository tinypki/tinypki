"""Configuration of Step CA itself, through its admin API (remote provisioner management)."""
from fastapi import APIRouter

from . import admins, overview, policy, provisioners, webhooks
from .common import UNREACHABLE
from ...internal.api_examples import errors

router = APIRouter()

for module in (overview, provisioners, webhooks, policy, admins):
    router.include_router(module.router, prefix="/api/step-ca", responses=errors(UNREACHABLE))
