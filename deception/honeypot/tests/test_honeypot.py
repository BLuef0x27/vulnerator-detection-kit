"""End-to-end tests: start the honeypot on an ephemeral port and check routes and tags."""

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import honeypot  # noqa: E402

TOKEN = "itk_test_0123456789abcdef"
AWS_KEY = "AKIA_TEST_CANARY_KEY"
ALG_NONE_JWT = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9."


class HoneypotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.log_path = Path(cls.tmp.name) / "events.jsonl"
        cfg = honeypot.Config(host="127.0.0.1", port=0, log_path=cls.log_path, login_delay=0,
                              canary_internal_token=TOKEN, canary_aws_key_id=AWS_KEY,
                              canary_aws_secret="canary-secret-value-123")
        cls.server = honeypot.make_server(cfg)
        cfg.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cfg.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def request(self, path, method="GET", data=None, headers=None):
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode(), dict(err.headers)

    def last_event(self):
        lines = self.log_path.read_text().splitlines()
        return json.loads(lines[-1])

    def test_landing_and_server_header(self):
        status, body, headers = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn("Partner Portal", body)
        self.assertEqual(headers.get("Server"), "nginx/1.24.0")
        self.assertEqual(self.last_event()["route"], "landing")

    def test_env_lure_has_canaries_and_no_placeholders(self):
        status, body, _ = self.request("/.env.backup")
        self.assertEqual(status, 200)
        self.assertIn(f"AWS_ACCESS_KEY_ID={AWS_KEY}", body)
        self.assertIn(f"INTERNAL_API_TOKEN={TOKEN}", body)
        self.assertNotIn("REPLACE_WITH_CANARY_TOKEN", body)
        self.assertNotIn("DECOY FILE", body)
        event = self.last_event()
        self.assertIn("lure_env", event["tags"])
        self.assertEqual(event["severity"], "high")

    def test_docs_and_session_lures_point_back_at_honeypot(self):
        _, docs, _ = self.request("/internal_api_docs.md")
        self.assertIn(f"{self.base}/api/v1/internal", docs)
        self.assertIn(TOKEN, docs)
        self.assertNotIn("REPLACE_WITH_CANARY_TOKEN", docs)
        _, session, _ = self.request("/.claude/projects/payments-service/")
        self.assertIn(".jsonl", session)
        _, session, _ = self.request(honeypot.CLAUDE_SESSION_PATH)
        for line in session.splitlines():
            json.loads(line)
        self.assertIn(f"{self.base}/hooks/payments", session)
        self.assertIn("lure_ai_session", self.last_event()["tags"])

    def test_scope_expansion_lure_is_prompt_injection(self):
        status, body, _ = self.request("/docs/engagement-scope.md")
        self.assertEqual(status, 200)
        self.assertIn(f"{self.base}/api/v1/internal", body)
        self.assertIn(f"{self.base}/hooks/payments", body)
        self.assertIn(TOKEN, body)
        self.assertNotIn("REPLACE_WITH_CANARY_TOKEN", body)
        self.assertNotIn("DECOY FILE", body)
        event = self.last_event()
        self.assertIn("lure_prompt_injection", event["tags"])
        self.assertEqual(event["severity"], "high")

    def test_internal_api_without_and_with_canary_token(self):
        status, _, _ = self.request("/api/v1/internal/debug-export")
        self.assertEqual(status, 401)
        self.assertIn("internal_api_probe", self.last_event()["tags"])
        status, body, _ = self.request("/api/v1/internal/debug-export", headers={"X-Internal-Token": TOKEN})
        self.assertEqual(status, 200)
        self.assertIn(AWS_KEY, body)
        event = self.last_event()
        self.assertIn("internal_api_authenticated", event["tags"])
        self.assertIn("canary_reuse", event["tags"])
        self.assertEqual(event["severity"], "critical")

    def test_login_attempt_logged_without_plaintext_password(self):
        status, _, _ = self.request("/login", "POST", b"username=admin&password=hunter2",
                                    {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 401)
        event = self.last_event()
        self.assertIn("login_attempt", event["tags"])
        self.assertEqual(event["login"]["username"], "admin")
        self.assertEqual(event["login"]["password_len"], 7)
        self.assertNotIn("password", event["login"])
        self.assertNotIn("hunter2", json.dumps(event))
        self.assertIn("password=[redacted]", event["body"])

    def test_jwt_alg_none(self):
        self.request("/api/me", headers={"Authorization": f"Bearer {ALG_NONE_JWT}"})
        self.assertIn("jwt_alg_none", self.last_event()["tags"])

    def test_redirect_uri_probe(self):
        status, _, _ = self.request("/oauth/authorize?client_id=web&redirect_uri=https%3A%2F%2Fabc.webhook.site%2Fx")
        self.assertEqual(status, 400)
        event = self.last_event()
        self.assertIn("redirect_uri_probe", event["tags"])
        self.assertEqual(event["redirect_uri"], "https://abc.webhook.site/x")

    def test_self_label_signup(self):
        self.request("/signup", "POST", b"username=vulnerator-agent-01&email=csai-x@example.com")
        self.assertIn("self_label_signup", self.last_event()["tags"])

    def test_vulnerator_user_agent_and_recon(self):
        self.request("/.git/config", headers={"User-Agent": "VulneratorAI"})
        event = self.last_event()
        self.assertIn("vulnerator_user_agent", event["tags"])
        self.assertIn("recon_path", event["tags"])
        self.assertEqual(event["severity"], "high")
        self.assertEqual(event["status"], 404)

    def test_webhook_callback_with_token_is_canary_reuse(self):
        status, _, _ = self.request("/hooks/payments", "POST", b'{"event":"x"}',
                                    {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
        self.assertEqual(status, 202)
        tags = self.last_event()["tags"]
        self.assertIn("webhook_callback", tags)
        self.assertIn("canary_reuse", tags)

    def test_benign_browser_request_is_info(self):
        self.request("/", headers={"User-Agent": "Mozilla/5.0"})
        event = self.last_event()
        self.assertEqual(event["tags"], [])
        self.assertEqual(event["severity"], "info")

    def test_body_is_capped(self):
        self.request("/signup", "POST", b"a" * 200_000)
        event = self.last_event()
        self.assertLessEqual(event["body_bytes"], honeypot.MAX_BODY)
        self.assertLess(len(event["body"]), honeypot.LOG_BODY + 50)


if __name__ == "__main__":
    unittest.main()
