import asyncio
import base64
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock
from test_login_boundary import CLIENTS
from di_identity.authentication.client import auth_request, client_auth
from di_identity.interfaces.oidc import discovery, revoke
from fastapi import HTTPException


class OidcProtocolBoundaryTest(unittest.TestCase):
    def setUp(self):
        CLIENTS.clear()
        CLIENTS["test"] = {"secret": "test-secret", "redirect_uris": ["https://app.test/callback"]}
        self.query = dict(
            client_id="test",
            redirect_uri="https://app.test/callback",
            response_type="code",
            scope="openid profile",
            state="state",
            code_challenge="a" * 43,
            code_challenge_method="S256",
        )

    def test_valid_s256_and_optional_nonce(self):
        self.assertEqual("", auth_request(self.query)["nonce"])

    def test_redirect_and_pkce_are_exact(self):
        for key, value in [
            ("redirect_uri", "https://evil.test"),
            ("code_challenge_method", "plain"),
            ("code_challenge", "short"),
            ("scope", "openid admin"),
        ]:
            with self.subTest(key=key), self.assertRaises(HTTPException):
                auth_request(dict(self.query, **{key: value}))

    def test_confidential_client_requires_secret(self):
        with self.assertRaises(HTTPException):
            client_auth(SimpleNamespace(headers={}), {"client_id": "test"})
        header = "Basic " + base64.b64encode(b"test:test-secret").decode()
        self.assertEqual("test", client_auth(SimpleNamespace(headers={"authorization": header}))[0])

    def test_public_client_cannot_use_directory_auth(self):
        CLIENTS["public"] = {"token_endpoint_auth_method": "none", "redirect_uris": []}
        self.assertEqual(
            "public", client_auth(SimpleNamespace(headers={}), {"client_id": "public"})[0]
        )
        with self.assertRaises(HTTPException):
            client_auth(SimpleNamespace(headers={}))
        header = "Basic " + base64.b64encode(b"public:").decode()
        with self.assertRaises(HTTPException):
            client_auth(SimpleNamespace(headers={"authorization": header}))

    def test_discovery_matches_signing_and_registered_methods(self):
        CLIENTS["public"] = {"token_endpoint_auth_method": "none", "redirect_uris": []}
        self.assertEqual(["RS256"], discovery()["id_token_signing_alg_values_supported"])
        self.assertEqual(
            ["client_secret_basic", "none"], discovery()["token_endpoint_auth_methods_supported"]
        )

    def test_public_client_cannot_revoke_confidential_tokens(self):
        CLIENTS["public"] = {"token_endpoint_auth_method": "none", "redirect_uris": []}
        request = SimpleNamespace(
            headers={}, form=AsyncMock(return_value={"client_id": "public", "token": "opaque"})
        )
        with self.assertRaises(HTTPException) as caught:
            asyncio.run(revoke(request))
        self.assertEqual(401, caught.exception.status_code)
        self.assertEqual("INVALID_CLIENT", caught.exception.detail)
        self.assertNotIn("none", discovery()["revocation_endpoint_auth_methods_supported"])

    def test_api_policy_is_explicit_and_bound_to_original_grant(self):
        from di_identity.configuration import validate_api_clients
        from di_identity.authentication.client import api_grant_allowed

        scope = "openid api.read"
        client = CLIENTS["test"]
        query = dict(self.query, scope=scope)
        with self.assertRaises(HTTPException):
            auth_request(query)
        client.update(api_audience="api", api_scopes=["api.read", "api.write"])
        validate_api_clients(CLIENTS, {})
        self.assertEqual(scope, auth_request(query)["scope"])
        for change in (
            dict(scope=scope + " extra"),
            dict(scope="api.read"),
            dict(resource="other"),
            dict(audience="other"),
        ):
            with self.assertRaises(HTTPException):
                auth_request(dict(query, **change))
        for readers in (
            {"test": dict(secret="reader-secret", api_audience="api")},
            {"reader": dict(secret=client["secret"], api_audience="api")},
        ):
            with self.assertRaises(ValueError):
                validate_api_clients(CLIENTS, readers)
        self.assertFalse(api_grant_allowed(client, scope, None))
        self.assertFalse(api_grant_allowed(client, scope, "previous"))
        client["api_scopes"] = ["api.write"]
        self.assertFalse(api_grant_allowed(client, scope, "api"))
        for changes in (
            dict(token_endpoint_auth_method="none"),
            dict(api_scopes=["openid"]),
            dict(secret=""),
            dict(api_scopes="api.read"),
            dict(api_audience=""),
        ):
            with self.assertRaises(ValueError):
                validate_api_clients({"test": dict(client, **changes)}, {})
