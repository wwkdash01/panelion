import os
import json
import hashlib
from pathlib import Path
from urllib.parse import urlsplit
from cryptography.hazmat.primitives import serialization

ISSUER = os.environ["IDP_ISSUER"].rstrip("/")
CLIENTS = (
    json.loads(Path(os.environ["IDP_CLIENTS_FILE"]).read_text())
    if os.environ.get("IDP_CLIENTS_FILE")
    else json.loads(os.environ["IDP_CLIENTS_JSON"])
)
FORM_TARGETS = " ".join(
    sorted(
        {
            urlsplit(uri).scheme + "://" + urlsplit(uri).netloc
            for client in CLIENTS.values()
            for uri in client["redirect_uris"]
        }
    )
)
COOKIE = os.environ.get("IDP_SESSION_COOKIE", "hqit_idp_sid")
CSRF_COOKIE = os.environ.get("IDP_CSRF_COOKIE", "hqit_idp_csrf")
KEY = serialization.load_pem_private_key(
    Path(os.environ["IDP_SIGNING_KEY_FILE"]).read_bytes(), password=None
)
PUBLIC = KEY.public_key()
KID = hashlib.sha256(
    PUBLIC.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
).hexdigest()[:24]
SECURE = ISSUER.startswith("https://")
if not SECURE and os.environ.get("IDP_ALLOW_LOCAL_HTTP") != "true":
    raise RuntimeError("HTTPS issuer required")

LOGIN_SCOPES = {"openid", "profile"}
INTROSPECTORS = (
    json.loads(Path(os.environ["IDP_INTROSPECTORS_FILE"]).read_text())
    if os.environ.get("IDP_INTROSPECTORS_FILE")
    else json.loads(os.environ.get("IDP_INTROSPECTORS_JSON", "{}"))
)


def validate_api_clients(clients, introspectors):
    import re

    def valid(value):
        return isinstance(value, str) and bool(re.fullmatch(r"[!-~]+", value))

    for client in clients.values():
        if "api_audience" not in client and "api_scopes" not in client:
            continue
        scopes = client.get("api_scopes")
        if not (
            client.get("token_endpoint_auth_method", "client_secret_basic")
            in ("client_secret_basic", "client_secret_post")
            and valid(client.get("secret"))
            and valid(client.get("api_audience"))
            and isinstance(scopes, list)
            and scopes
            and all(valid(s) and '"' not in s and chr(92) not in s for s in scopes)
            and LOGIN_SCOPES.isdisjoint(scopes)
        ):
            raise ValueError("Invalid OIDC API client configuration")

    secrets = [client.get("secret") for client in clients.values()]
    for name, client in introspectors.items():
        if not (
            valid(name)
            and name not in clients
            and set(client) == {"secret", "api_audience"}
            and valid(client["api_audience"])
            and valid(client["secret"])
            and client["secret"] not in secrets
        ):
            raise ValueError("Invalid introspection client configuration")
        secrets.append(client["secret"])


validate_api_clients(CLIENTS, INTROSPECTORS)
