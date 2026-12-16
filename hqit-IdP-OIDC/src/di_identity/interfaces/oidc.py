import hashlib
import re
import secrets
from urllib.parse import urlencode, urlsplit
import jwt
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from ..configuration import (
    CLIENTS,
    INTROSPECTORS,
    COOKIE,
    CSRF_COOKIE,
    ISSUER,
    KEY,
    KID,
    PUBLIC,
    SECURE,
)
from ..infrastructure.persistence import connect
from ..infrastructure.cryptography import b64, digest, now, number
from ..accounts.application import authenticate
from ..authentication.client import (
    client_auth,
    auth_request,
    origin,
    api_grant_allowed,
    requested_audience,
    basic_auth,
)
from .login_ui import page

router = APIRouter()


@router.get("/health/ready")
def health():
    with connect() as db:
        db.execute("SELECT 1")
    return {"status": "UP"}


@router.get("/.well-known/openid-configuration")
def discovery():
    return dict(
        issuer=ISSUER,
        authorization_endpoint=ISSUER + "/authorize",
        token_endpoint=ISSUER + "/token",
        revocation_endpoint=ISSUER + "/revoke",
        revocation_endpoint_auth_methods_supported=sorted(
            {c.get("token_endpoint_auth_method", "client_secret_basic") for c in CLIENTS.values()}
            - {"none"}
        ),
        end_session_endpoint=ISSUER + "/end-session",
        userinfo_endpoint=ISSUER + "/userinfo",
        jwks_uri=ISSUER + "/jwks",
        response_types_supported=["code"],
        grant_types_supported=["authorization_code", "refresh_token"],
        code_challenge_methods_supported=["S256"],
        scopes_supported=[
            "openid",
            "profile",
            *sorted({scope for c in CLIENTS.values() for scope in c.get("api_scopes", [])}),
        ],
        introspection_endpoint=ISSUER + "/introspect",
        introspection_endpoint_auth_methods_supported=["client_secret_basic"],
        subject_types_supported=["public"],
        id_token_signing_alg_values_supported=["RS256"],
        token_endpoint_auth_methods_supported=sorted(
            {c.get("token_endpoint_auth_method", "client_secret_basic") for c in CLIENTS.values()}
        ),
    )


@router.get("/jwks")
def jwks():
    n = PUBLIC.public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": KID,
                "n": number(n.n),
                "e": number(n.e),
            }
        ]
    }


def issue_code(account, q, sid):
    code = secrets.token_urlsafe(32)
    with connect() as db:
        db.execute(
            "INSERT INTO identity_code(digest,account_id,client_id,redirect_uri,challenge,nonce,scope,expires_at,sid,api_audience) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                digest(code),
                account["id"],
                q["client_id"],
                q["redirect_uri"],
                q["code_challenge"],
                q["nonce"],
                q["scope"],
                now() + 120,
                sid,
                requested_audience(CLIENTS[q["client_id"]], q["scope"]),
            ),
        )
    return RedirectResponse(
        q["redirect_uri"]
        + ("&" if "?" in q["redirect_uri"] else "?")
        + urlencode({"code": code, "state": q["state"]}),
        302,
    )


@router.get("/authorize")
def authorize(request: Request):
    q = auth_request(request.query_params)
    with connect() as db:
        account = db.execute(
            """SELECT a.*,s.sid FROM identity_account a JOIN identity_session s ON a.id=s.account_id
          WHERE s.digest=%s AND s.expires_at>%s AND a.enabled""",
            (digest(request.cookies.get(COOKIE, "")), now()),
        ).fetchone()
    if account and q.get("prompt") != "login":
        return issue_code(account, q, account["sid"])
    if q.get("prompt") == "none":
        return RedirectResponse(
            q["redirect_uri"]
            + ("&" if "?" in q["redirect_uri"] else "?")
            + urlencode({"error": "login_required", "state": q["state"]}),
            302,
        )
    return page(q)


@router.post("/login")
async def login(request: Request):
    origin(request)
    form = dict(await request.form())
    csrf = form.pop("csrf", "")
    if not csrf or not secrets.compare_digest(csrf, request.cookies.get(CSRF_COOKIE, "")):
        raise HTTPException(403, "CSRF_INVALID")
    username, password = form.pop("username", ""), form.pop("password", "")
    q = auth_request(form)
    try:
        account = authenticate(username, password)
    except HTTPException as error:
        if error.status_code not in (401, 429):
            raise
        return page(
            q,
            error="LOGIN_THROTTLED" if error.status_code == 429 else "INVALID_CREDENTIALS",
            status=error.status_code,
        )
    cookie = secrets.token_urlsafe(32)
    sid = secrets.token_urlsafe(32)
    with connect() as db:
        revoke_cookie(db, request)
        db.execute(
            "INSERT INTO identity_session(digest,account_id,expires_at,sid) VALUES(%s,%s,%s,%s)",
            (digest(cookie), account["id"], now() + 28800, sid),
        )
    response = issue_code(account, q, sid)
    response.set_cookie(COOKIE, cookie, httponly=True, secure=SECURE, samesite="lax", max_age=28800)
    response.delete_cookie(CSRF_COOKIE)
    return response


@router.post("/token")
async def token(request: Request):
    form = await request.form()
    client_id, _ = client_auth(request, form)
    if form.get("grant_type") == "refresh_token":
        return refresh(client_id, form)
    if form.get("grant_type") != "authorization_code":
        raise HTTPException(400, "UNSUPPORTED_GRANT_TYPE")
    verifier = str(form.get("code_verifier", ""))
    if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier):
        raise HTTPException(400, "INVALID_GRANT")
    with connect() as db:
        row = db.execute(
            """DELETE FROM identity_code WHERE digest=%s AND client_id=%s AND redirect_uri=%s
          AND challenge=%s AND expires_at>%s RETURNING *""",
            (
                digest(str(form.get("code", ""))),
                client_id,
                str(form.get("redirect_uri", "")),
                b64(hashlib.sha256(verifier.encode()).digest()),
                now(),
            ),
        ).fetchone()
        if not row:
            raise HTTPException(400, "INVALID_GRANT")
        if (
            not row["sid"]
            or not db.execute(
                "SELECT 1 FROM identity_session WHERE sid=%s AND account_id=%s AND expires_at>%s",
                (row["sid"], row["account_id"], now()),
            ).fetchone()
        ):
            raise HTTPException(400, "INVALID_GRANT")
        account = db.execute(
            "SELECT * FROM identity_account WHERE id=%s AND enabled", (row["account_id"],)
        ).fetchone()
        if not account:
            raise HTTPException(400, "INVALID_GRANT")
        access = issue_access(db, row, form)
        refresh_token = (
            secrets.token_urlsafe(48)
            if CLIENTS[client_id].get("token_endpoint_auth_method") != "none"
            else None
        )
        if refresh_token:
            db.execute(
                "INSERT INTO identity_oidc_refresh(digest,account_id,client_id,sid,scope,api_audience,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                (
                    digest(refresh_token),
                    account["id"],
                    client_id,
                    row["sid"],
                    row["scope"],
                    row["api_audience"],
                    now() + 28800,
                ),
            )
        claims = {
            "iss": ISSUER,
            "sub": account["id"],
            "aud": client_id,
            "iat": now(),
            "exp": now() + 300,
            "sid": row["sid"],
            "nonce": row["nonce"],
            "name": account["username"],
            "preferred_username": account["username"],
        }
        encoded = jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": KID})
    result = {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": encoded,
        "scope": row["scope"],
    }
    if refresh_token:
        result["refresh_token"] = refresh_token
    return result


@router.get("/userinfo")
def userinfo(request: Request):
    bearer = request.headers.get("authorization", "")
    if not bearer.startswith("Bearer "):
        raise HTTPException(401, "INVALID_TOKEN")
    with connect() as db:
        account = db.execute(
            """SELECT a.* FROM identity_account a JOIN identity_token t ON a.id=t.account_id
          WHERE t.digest=%s AND t.expires_at>%s AND a.enabled AND EXISTS(SELECT 1 FROM identity_session s WHERE s.sid=t.sid AND s.expires_at>%s)""",
            (digest(bearer[7:]), now(), now()),
        ).fetchone()
    if not account:
        raise HTTPException(401, "INVALID_TOKEN")
    return {
        "sub": account["id"],
        "name": account["username"],
        "preferred_username": account["username"],
    }


def revoke_cookie(db, request):
    session = db.execute(
        "DELETE FROM identity_session WHERE digest=%s RETURNING sid",
        (digest(request.cookies.get(COOKIE, "")),),
    ).fetchone()
    if session:
        for table in ("identity_code", "identity_token", "identity_oidc_refresh"):
            db.execute("DELETE FROM " + table + " WHERE sid=%s", (session["sid"],))


def logout_parameters(raw):
    # Only an exactly registered redirect is ever used, including error paths.
    q = {
        k: str(raw.get(k, ""))
        for k in ("id_token_hint", "client_id", "post_logout_redirect_uri", "state")
    }
    client_id = q["client_id"]
    claims = None
    if q["id_token_hint"]:
        try:
            claims = jwt.decode(
                q["id_token_hint"],
                PUBLIC,
                algorithms=["RS256"],
                issuer=ISSUER,
                options={
                    "verify_exp": False,
                    "verify_aud": False,
                    "require": ["iss", "sub", "aud", "sid"],
                },
            )
        except jwt.PyJWTError as error:
            raise HTTPException(400, "INVALID_LOGOUT_HINT") from error
        audience = claims["aud"]
        if not isinstance(audience, str) or (client_id and client_id != audience):
            raise HTTPException(400, "INVALID_CLIENT")
        client_id = audience
    client = CLIENTS.get(client_id)
    if not client:
        raise HTTPException(400, "INVALID_CLIENT")
    if q["post_logout_redirect_uri"] not in client.get("post_logout_redirect_uris", []):
        raise HTTPException(400, "INVALID_LOGOUT_REDIRECT")
    if len(q["state"]) > 512:
        raise HTTPException(400, "INVALID_STATE")
    q["client_id"] = client_id
    return q, claims


@router.get("/end-session")
def end_session_prompt(request: Request):
    q, _ = logout_parameters(request.query_params)
    return page(q, mode="logout")


@router.post("/end-session")
async def end_session(request: Request):
    origin(request)
    form = dict(await request.form())
    csrf = form.pop("csrf", "")
    if not csrf or not secrets.compare_digest(csrf, request.cookies.get(CSRF_COOKIE, "")):
        raise HTTPException(403, "CSRF_INVALID")
    q, claims = logout_parameters(form)
    with connect() as db:
        current = db.execute(
            "SELECT sid,account_id FROM identity_session WHERE digest=%s",
            (digest(request.cookies.get(COOKIE, "")),),
        ).fetchone()
        # A hint from another browser must never end that other browser's session.
        if (
            current
            and claims
            and (current["sid"] != claims["sid"] or current["account_id"] != claims["sub"])
        ):
            raise HTTPException(400, "LOGOUT_SESSION_MISMATCH")
        revoke_cookie(db, request)
    target = q["post_logout_redirect_uri"]
    if q["state"]:
        parts = urlsplit(target)
        # Registered callback fragments are allowed; state belongs to the URI query.
        from urllib.parse import urlunsplit

        target = urlunsplit(
            (
                parts.scheme,
                parts.netloc,
                parts.path,
                parts.query + ("&" if parts.query else "") + urlencode({"state": q["state"]}),
                parts.fragment,
            )
        )
    response = RedirectResponse(target, 303)
    response.delete_cookie(COOKIE)
    response.delete_cookie(CSRF_COOKIE)
    return response


@router.post("/logout")
def logout(request: Request):
    origin(request)
    with connect() as db:
        revoke_cookie(db, request)
    response = JSONResponse({"loggedOut": True})
    response.delete_cookie(COOKIE)
    return response


def refresh(client_id, form):
    with connect() as db:
        row = db.execute(
            "SELECT * FROM identity_oidc_refresh WHERE digest=%s AND client_id=%s AND expires_at>%s FOR UPDATE",
            (digest(str(form.get("refresh_token", ""))), client_id, now()),
        ).fetchone()
        if not row:
            raise HTTPException(400, "INVALID_GRANT")
        active = db.execute(
            "SELECT 1 FROM identity_account a JOIN identity_session s ON a.id=s.account_id WHERE a.id=%s AND a.enabled AND s.sid=%s AND s.expires_at>%s",
            (row["account_id"], row["sid"], now()),
        ).fetchone()
        if not active:
            raise HTTPException(400, "INVALID_GRANT")
        access = issue_access(db, row, form)
        renewal = str(form["refresh_token"])
        public = CLIENTS[client_id].get("token_endpoint_auth_method") == "none"
        if public:
            db.execute("DELETE FROM identity_oidc_refresh WHERE digest=%s", (row["digest"],))
            renewal = secrets.token_urlsafe(48)
        if public:
            db.execute(
                "INSERT INTO identity_oidc_refresh(digest,account_id,client_id,sid,scope,api_audience,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                (
                    digest(renewal),
                    row["account_id"],
                    client_id,
                    row["sid"],
                    row["scope"],
                    row["api_audience"],
                    row["expires_at"],
                ),
            )
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 300,
        "refresh_token": renewal,
        "scope": row["scope"],
    }


@router.post("/revoke")
async def revoke(request: Request):
    form = dict(await request.form())
    client_id, client = client_auth(request, form)
    if client.get("token_endpoint_auth_method") == "none":
        raise HTTPException(401, "INVALID_CLIENT")
    token = form.get("token")
    if not isinstance(token, str) or not token:
        raise HTTPException(400, "INVALID_REQUEST")
    # Hints are optional; lookup always covers the supported refresh token type.
    with connect() as db:
        row = db.execute(
            "DELETE FROM identity_oidc_refresh WHERE digest=%s AND client_id=%s RETURNING account_id,sid",
            (digest(token), client_id),
        ).fetchone()
        if row:
            # Bound to this client's account and OP session, never the OP session itself.
            db.execute(
                "DELETE FROM identity_token WHERE account_id=%s AND client_id=%s AND sid=%s",
                (row["account_id"], client_id, row["sid"]),
            )
    return Response(status_code=200)


def issue_access(db, row, form):
    client = CLIENTS[row["client_id"]]
    if not api_grant_allowed(client, row["scope"], row["api_audience"]):
        raise HTTPException(400, "INVALID_GRANT")
    if "api_audience" in client:
        if "resource" in form or "audience" in form:
            raise HTTPException(400, "INVALID_REQUEST")
        if "scope" in form and set(str(form["scope"]).split()) != set(row["scope"].split()):
            raise HTTPException(400, "INVALID_SCOPE")
    access = secrets.token_urlsafe(32)
    db.execute(
        """INSERT INTO identity_token(digest,account_id,client_id,expires_at,sid,scope,api_audience)
           VALUES(%s,%s,%s,%s,%s,%s,%s)""",
        (
            digest(access),
            row["account_id"],
            row["client_id"],
            now() + 300,
            row["sid"],
            row["scope"],
            row["api_audience"],
        ),
    )
    return access


@router.post("/introspect")
async def introspect(request: Request):
    _, caller = basic_auth(request.headers.get("authorization", ""), INTROSPECTORS)
    form = await request.form()
    token = form.get("token")
    if not isinstance(token, str) or not token or len(form.getlist("token")) != 1:
        raise HTTPException(400, "INVALID_REQUEST")
    with connect() as db:
        row = db.execute(
            """SELECT t.account_id,t.sid,t.client_id,t.scope,t.api_audience,t.expires_at
               FROM identity_token t
               JOIN identity_account a ON a.id=t.account_id AND a.enabled
               JOIN identity_session s ON s.sid=t.sid AND s.account_id=t.account_id
               WHERE t.digest=%s AND t.api_audience=%s AND t.expires_at>%s AND s.expires_at>%s""",
            (digest(token), caller["api_audience"], now(), now()),
        ).fetchone()
    if not row or not api_grant_allowed(
        CLIENTS.get(row["client_id"], {}), row["scope"] or "", row["api_audience"]
    ):
        return {"active": False}
    return dict(
        active=True,
        iss=ISSUER,
        sub=row["account_id"],
        sid=row["sid"],
        aud=row["api_audience"],
        client_id=row["client_id"],
        scope=row["scope"],
        exp=row["expires_at"],
    )
