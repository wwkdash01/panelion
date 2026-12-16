"""Run only on a disposable local IdP with the consent browser fixture."""

import os
import secrets
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit


@unittest.skipUnless(os.getenv("IDP_TEST_BROWSER_PASSWORD"), "requires local browser fixture")
class ConsentBrowserTest(unittest.TestCase):
    def test_native_submitter_and_logout(self):
        from playwright.sync_api import sync_playwright

        issuer = os.environ["IDP_TEST_ISSUER"]
        self.assertEqual(urlsplit(issuer).hostname, "127.0.0.1")
        callback = issuer + "/health/ready"
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel=os.getenv("IDP_TEST_CHROMIUM_CHANNEL"))
            page = browser.new_page()
            page.set_default_timeout(8000)
            registration = page.request.post(
                issuer + "/oauth/register", data={"redirect_uris": [callback]}
            )
            self.assertTrue(registration.ok)
            client = registration.json()["client_id"]
            for action in ("allow", "deny", None):
                state = secrets.token_urlsafe()
                query = urlencode(
                    dict(
                        client_id=client,
                        redirect_uri=callback,
                        response_type="code",
                        code_challenge="A" * 43,
                        code_challenge_method="S256",
                        scope="test.read",
                        resource="https://resource.test/mcp",
                        state=state,
                    )
                )
                page.goto(issuer + "/oauth/authorize?" + query)
                if action == "allow":
                    page.locator("#identity-username").fill("click")
                    page.locator("#identity-password").fill(os.environ["IDP_TEST_BROWSER_PASSWORD"])
                    page.locator("form[action='/oauth/login'] button[type='submit']").click()
                form = page.locator("form[action='/oauth/consent']")
                with page.expect_request(issuer + "/oauth/consent") as event:
                    if action:
                        form.locator(f"button[value='{action}']").click()
                    else:
                        form.evaluate("form => form.requestSubmit()")
                decision = parse_qs(event.value.post_data).get("decision")
                self.assertEqual(decision, [action] if action else None)
                page.wait_for_url(callback + "?*")
                params = parse_qs(urlsplit(page.url).query)
                self.assertEqual(params.pop("state"), [state])
                if action == "allow":
                    self.assertEqual(set(params), {"code"})
                else:
                    self.assertEqual(params, {"error": ["access_denied"]})
            logout = (
                issuer
                + "/end-session?"
                + urlencode(dict(client_id="console", post_logout_redirect_uri=callback))
            )

            def logged_in():
                return any(c["name"] == "hqit_idp_sid" for c in page.context.cookies())

            page.goto(logout)
            page.locator("a.cancel").click()
            page.wait_for_url(callback)
            self.assertTrue(logged_in())
            page.goto(logout)
            page.locator("form[action='/end-session'] button[type='submit']").click()
            page.wait_for_url(callback)
            self.assertFalse(logged_in())
            browser.close()
