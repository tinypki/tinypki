import asyncio
from contextlib import asynccontextmanager, suppress

from asgi_correlation_id import CorrelationIdMiddleware
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

from .middleware import StructLogMiddleware, app_logger
from .custom_logger import setup_logging
from .config import LOG_JSON_FORMAT, LOG_LEVEL
from .config import UNSAFE_OVERRIDE_CLIENT_CN, TINYPKI_ACME_DIR, TINYPKI_ADMIN_DIR, TINYPKI_GATEWAY_DIR, TINYPKI_PORTAL_DIR
from .dbmodels.tinypki import AdminRole
from .indexer import indexer
from .internal.access import GATEWAY_PATH, ME_PATH, check_proxy, check_role, is_public_path
from .internal.api_examples import AUTH_ERRORS, VALIDATION_ERROR
from .internal.client_auth import authenticate_client_cert
from .internal.cross_site import is_cross_site
from .internal.expiry_webhooks import keep_reporting_expiring
from .internal.gateway_config import keep_services_published
from .internal.portal import admission, needs_admission
from .internal.proxy import client_address, forwarded_client_cert
from .internal.server_cert import keep_server_certs, own_certificates, try_ensure_server_cert
from .internal.audit import audit, audit_hourly, keep_audit_short
from .internal.step_admin import keep_renewal_off
from .stepapi.ca_fingerprint import StepCARootMismatch, is_root_mismatch, write_ca_bundle
from .internal.exc import TinyPKIError, TinyPKIErrorReason, describe_validation_errors, http_error_response
from .routers import public_api_proxy, public_api_redeem, api_x509, api_blueprints, api_invitations, api_admins, \
    api_accounts, api_identity_providers, api_provisioners, api_services, api_session, api_webhooks, gateway, public_docs, step_ca
from .version import VERSION


setup_logging(json_logs=LOG_JSON_FORMAT, log_level=LOG_LEVEL)


@asynccontextmanager
async def app_lifespan(_app: FastAPI):
    if directories := [d for d in (TINYPKI_ADMIN_DIR, TINYPKI_PORTAL_DIR, TINYPKI_GATEWAY_DIR, TINYPKI_ACME_DIR) if d]:
        for _attempt in range(10):
            try:
                for directory in directories:
                    await write_ca_bundle(directory)

                app_logger.info("Wrote Step CA certificates for the reverse proxies", directories=directories)
                break
            except Exception as e:
                if is_root_mismatch(e):
                    # signing in would go on working, and nobody would notice until somebody needs a certificate
                    raise StepCARootMismatch(
                        "Step CA's root certificate isn't the one that TinyPKI trusts. If you replaced it, set STEPCA_FINGERPRINT to the "
                        "fingerprint of the new one, for webapp and bootstrap (docs/setup-guide.md, \"Replacing the CA's certificates\"). "
                        "If you didn't, something else may be answering at STEPCA_URL."
                    ) from e

                app_logger.warning("Unable to write Step CA certificates, retrying", error=f"{e.__class__.__name__}: {e}")
                await asyncio.sleep(3)

    tasks = [asyncio.create_task(indexer.run_forever()), asyncio.create_task(keep_renewal_off()),
             asyncio.create_task(keep_audit_short()), asyncio.create_task(keep_reporting_expiring())]

    if certificates := own_certificates():
        # before the application is ready, so that the reverse proxies start with their certificates
        for directory, hostname in certificates:
            await try_ensure_server_cert(directory, hostname)

        tasks.append(asyncio.create_task(keep_server_certs()))

    if TINYPKI_GATEWAY_DIR:
        tasks.append(asyncio.create_task(keep_services_published()))

    yield

    for task in tasks:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title="TinyPKI",
    description="API of TinyPKI, a self-hosted mTLS gateway with its own certificate authority, based on Step CA: certificates and their "
                "revocation, invitations and self-service, access to published services, and Step CA's configuration.",
    version=VERSION,
    # served by routers/public_docs.py, from files in the image
    docs_url=None,
    redoc_url=None,
    lifespan=app_lifespan,
    dependencies=[Depends(check_role)],
)


@app.exception_handler(TinyPKIError)
async def tinypkierror_exception_handler(_request: Request, exc: TinyPKIError):
    return exc.to_response()


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError):
    return TinyPKIError(422, TinyPKIErrorReason.INVALID_REQUEST, describe_validation_errors(exc.errors())).to_response()


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException):
    return http_error_response(exc.status_code, exc.detail, exc.headers)


@app.middleware("http")
async def check_client_cert(request: Request, call_next):
    request.state.is_debug = False
    request.state.auth_client_cert = None

    try:
        check_proxy(request)
    except TinyPKIError as e:
        app_logger.warning("Request refused", reason=e.reason.name, path=request.scope["path"], client=client_address(request))
        return e.to_response()

    if not needs_admission(request):
        return await authenticate(request, call_next)

    try:
        with admission.place(client_address(request)):
            return await authenticate(request, call_next)
    except TinyPKIError as e:
        app_logger.warning("Request refused", reason=e.reason.name, path=request.scope["path"], client=client_address(request))
        return e.to_response()


async def authenticate(request: Request, call_next):
    # the gateway asks about collaborators who mostly have no access to the panel
    if is_public_path(request) or request.scope["path"] == GATEWAY_PATH:
        return await call_next(request)

    try:
        if UNSAFE_OVERRIDE_CLIENT_CN:
            request.state.is_debug = True
            cn = UNSAFE_OVERRIDE_CLIENT_CN.get("Common Name")
            role = UNSAFE_OVERRIDE_CLIENT_CN.get("Role", "ADMIN")
            request.state.auth_client_cert = {"identity": cn, "Common Name": cn, "serial_no": None,
                                              "role": AdminRole(role) if role else None}
        else:
            cert_der = forwarded_client_cert(request)

            if not cert_der:
                raise TinyPKIError(401, TinyPKIErrorReason.AUTH_NO_CLIENT_CERT)

            client = await authenticate_client_cert(cert_der)

            if client.refusal and request.scope["path"] != ME_PATH:
                raise client.refusal

            request.state.auth_client_cert = client.as_state()
    except TinyPKIError as e:
        app_logger.warning("Request refused", reason=e.reason.name, client=client_address(request))

        return e.to_response()

    app_logger.info("Client authenticated", client=request.state.auth_client_cert)

    if is_cross_site(request):
        app_logger.warning("Cross-site request refused", origin=request.headers.get("origin"))
        return TinyPKIError(403, TinyPKIErrorReason.CROSS_SITE_REQUEST).to_response()

    try:
        response = await call_next(request)
    except Exception:
        # something may have been changed before
        await _remember(request, 500)
        raise

    await _remember(request, response.status_code)
    return response


async def _remember(request: Request, status: int) -> None:
    """That somebody used the panel, and everything they changed or tried to. What exactly, the endpoints say themselves."""
    client = request.state.auth_client_cert

    if not client["role"]:
        return

    who = {"by": client["identity"], "client": client_address(request)}

    if request.method in ("GET", "HEAD", "OPTIONS"):
        await audit_hourly((client["serial_no"], who["client"]), "Panel used", **who, serial_no=client["serial_no"])
    else:
        await asyncio.to_thread(audit, "Panel request", **who, serial_no=client["serial_no"], method=request.method,
                                path=request.scope["path"], status=status)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({
        "Cross-Origin-Opener-Policy": "same-origin",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    })
    # the API serves data only; the documentation page sets its own policy
    response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response


# Added last, so that they are the outermost ones: requests refused by the middleware above are in the access log
# too, with their request id.
app.add_middleware(StructLogMiddleware)
app.add_middleware(CorrelationIdMiddleware)


class IndexHealth(BaseModel):
    state: str = Field(examples=["healthy"], description="starting, waiting_for_stepca, indexing, healthy or error")
    stale: bool = Field(examples=[False], description="The index hasn't been updated recently")


class HealthResponse(BaseModel):
    status: str = Field(examples=["ok"], description="ok or degraded")
    index: IndexHealth


@app.get("/public/healthz", summary="Health check", response_model=HealthResponse, responses={
    503: {"model": HealthResponse, "description": "The index isn't up to date", "content": {"application/json": {
        "example": {"status": "degraded", "index": {"state": "error", "stale": True}}}}},
})
def route_healthz():
    """
    Liveness of the TinyPKI web application and the state of the certificate index.
    Returns 503 when the index has not been successfully updated recently.
    """
    st = indexer.status_view()
    healthy = st["state"] in ("healthy", "indexing") and not st["stale"]
    return JSONResponse(
        {"status": "ok" if healthy else "degraded", "index": {"state": st["state"], "stale": st["stale"]}},
        status_code=200 if healthy else 503
    )


# endpoints starting with /public/ are available without authentication
public_docs.install(app)
app.include_router(public_api_proxy.router)
app.include_router(public_api_redeem.progress_router)
app.include_router(public_api_redeem.router)

app.include_router(gateway.router)

# API for authenticated users
for module in (api_x509, api_blueprints, api_invitations, api_admins, api_accounts, api_identity_providers,
               api_provisioners, api_services, api_session, api_webhooks, step_ca):
    app.include_router(module.router, responses=AUTH_ERRORS)


def openapi() -> dict:
    """FastAPI's schema, with TinyPKI's format of validation errors and a note at the endpoints that operators can use."""
    if not app.openapi_schema:
        schema = FastAPI.openapi(app)

        for name in ("HTTPValidationError", "ValidationError"):
            del schema["components"]["schemas"][name]

        for route in app.routes:
            if not isinstance(route, APIRoute) or not route.include_in_schema:
                continue

            for method in route.methods:
                operation = schema["paths"][route.path_format][method.lower()]

                # the others say themselves what it is
                if "HTTPValidationError" in str(operation["responses"].get("422")):
                    operation["responses"]["422"] = VALIDATION_ERROR

                if getattr(route.endpoint, "operator_access", False):
                    operation["description"] = "\n\n".join(
                        filter(None, [operation.get("description"), "**Available to operators.**"]))

        app.openapi_schema = schema

    return app.openapi_schema


app.openapi = openapi  # type: ignore[method-assign]
