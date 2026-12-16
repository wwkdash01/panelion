from .interfaces.scim import router as scim_router
from fastapi.staticfiles import StaticFiles
from .interfaces.login_ui import UI_ROOT
from .interfaces.oauth import router as oauth_router
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from .configuration import FORM_TARGETS
from .infrastructure.persistence import connect
from .infrastructure.cryptography import now
from .interfaces.oidc import router


@asynccontextmanager
async def lifespan(app):
    with connect() as db:
        db.execute("SELECT id FROM identity_account LIMIT 1")
        for table in [
            "identity_session",
            "identity_code",
            "identity_token",
            "identity_oidc_refresh",
        ]:
            db.execute("DELETE FROM " + table + " WHERE expires_at<%s", (now(),))
        db.execute("DELETE FROM identity_attempt WHERE window_start<%s", (now() - 300,))
    yield


app = FastAPI(
    title="hqit-IdP-OIDC", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
)


@app.exception_handler(HTTPException)
async def protocol_error(request, error):
    if request.url.path.startswith("/scim/"):
        return JSONResponse(
            {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": str(error.status_code),
                "detail": str(error.detail),
            },
            status_code=error.status_code,
            media_type="application/scim+json",
        )

    if request.url.path.startswith("/oauth/"):
        return JSONResponse(
            {"error": str(error.detail).lower()},
            status_code=error.status_code,
            headers=error.headers,
        )
    if request.url.path in ("/token", "/revoke", "/introspect"):
        code = {
            "INVALID_CLIENT": "invalid_client",
            "INVALID_GRANT": "invalid_grant",
            "INVALID_SCOPE": "invalid_scope",
            "UNSUPPORTED_GRANT_TYPE": "unsupported_grant_type",
        }.get(str(error.detail), "invalid_request")
        headers = {"WWW-Authenticate": 'Basic realm="hqit IdP"'} if code == "invalid_client" else {}
        return JSONResponse({"error": code}, status_code=error.status_code, headers=headers)
    if request.url.path == "/userinfo" and error.status_code == 401:
        return JSONResponse(
            {"error": "invalid_token"},
            status_code=401,
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    return JSONResponse(
        {"detail": error.detail}, status_code=error.status_code, headers=error.headers
    )


@app.middleware("http")
async def headers(request, call_next):
    if request.method in ("POST", "PUT", "PATCH"):
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 32768:
                return JSONResponse({"detail": "REQUEST_TOO_LARGE"}, 413)
        request._body = bytes(body)
    response = await call_next(request)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self' "
            + FORM_TARGETS
            + "; frame-ancestors 'none'",
        }
    )
    return response


app.include_router(router)

app.include_router(scim_router)

app.mount("/identity-ui", StaticFiles(directory=str(UI_ROOT), check_dir=False), name="identity-ui")

app.include_router(oauth_router)
