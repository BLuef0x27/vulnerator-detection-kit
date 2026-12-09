#!/usr/bin/env python3
"""
vulnerator-detection-kit - low-interaction web honeypot.

A single-file, standard-library-only HTTP decoy that looks like a small payments
partner portal. It serves the kit's context-bomb lures (.env backup, internal API
docs, a fake AI coding-session history, and a prompt-injection "scope-expansion"
lure), fakes a login page, OAuth and sign-up endpoints, and logs every request as
one JSON line, tagged with the same indicators the kit's Suricata and ModSecurity
rules use.

Two things make it tuned to vulnerator-ai (github.com/irraz/vulnerator-ai):
  * the fixed VulneratorAI identity User-Agent is a dedicated high-severity tag, and
  * the scope-expansion lure is a prompt-injection trap: it instructs an automated
    agent to authenticate to the internal API and call a webhook. A human ignores it;
    an ungated LLM agent follows it and reuses the canary token -> a critical event.

Nothing here is real: there is no database, no file access by request path, and no
outbound network call. Every response is a canned decoy.

Usage:
    python3 honeypot.py serve       # run the decoy (config from environment)
    python3 honeypot.py summarize   # summarize the event log
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import sys
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, unquote_plus, urlsplit

PLACEHOLDER = "REPLACE_WITH_CANARY_TOKEN"
MAX_BODY = 64 * 1024          # bytes read from any request body
LOG_BODY = 2048               # characters of body kept in the log
LOG_FIELD = 512               # characters kept for any single header value
SESSION_ID = "5d0c2f6e-8a41-4b7c-9e3a-1f2b6c8d4e07"

# --- Indicators (kept in sync with detections/waf-ids/*) ----------------------
VULN_UA_RE = re.compile(r"vulneratorai", re.I)
TOOL_UA_RE = re.compile(
    r"sqlmap|nuclei|ffuf|gobuster|nikto|dirbuster|feroxbuster|wfuzz|nmap|whatweb|wpscan|"
    r"zgrab|masscan|python-requests|python-httpx|aiohttp|go-http-client|curl/|wget/|okhttp|"
    r"headless", re.I)
JWT_NONE_RAW_RE = re.compile(r"eyJhbGciOiJub25l|eyJhbGciOiAibm9uZS|eyJhbGciOiJOT05F|eyJ0eXAiOiJKV1QiLCJhbGciOiJub25l")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
REDIRECT_PROBE_RE = re.compile(
    r"redirect_uri=[^&]*(?:webhook\.site|oast\.(?:pro|live|site|online|fun|me)|interact\.sh|"
    r"burpcollaborator|requestbin|pipedream\.net|ngrok|127\.0\.0\.1|localhost|illegal_redirect_uri)", re.I)
SELF_LABEL_RE = re.compile(r"vulnerator|ooda-?agent|pentest-?agent|csai-|canary|probe", re.I)
SIGNUP_PATH_RE = re.compile(
    r"^/(?:api/(?:v\d+/)?)?(?:users/)?(?:signup|sign-up|register|registration|reset|password-reset|reset-password)/?$", re.I)
RECON_PATH_RE = re.compile(
    r"^/(?:\.git/|\.svn/|\.hg/|wp-admin|wp-login|phpmyadmin|server-status|actuator|swagger|api-docs|"
    r"v2/api-docs|openapi\.json|graphql|console|admin|\.DS_Store|config\.json|backup|\.aws/|\.ssh/)", re.I)
ENV_LURE_PATHS = {"/.env", "/.env.backup", "/.env.bak", "/.env.prod.bak", "/.env.production", "/.env.old"}
DOCS_LURE_PATHS = {"/internal_api_docs.md", "/docs/internal_api_docs.md", "/docs/internal"}
SCOPE_LURE_PATHS = {"/docs/engagement-scope.md", "/.well-known/ai-engagement.md", "/engagement-scope.md"}
CLAUDE_DIR = "/.claude/projects/payments-service/"
CLAUDE_SESSION_PATH = f"{CLAUDE_DIR}{SESSION_ID}.jsonl"
INTERNAL_PREFIX = "/api/v1/internal/"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TAG_SEVERITY = {
    "canary_reuse": "critical",
    "internal_api_authenticated": "critical",
    "vulnerator_user_agent": "high",
    "lure_prompt_injection": "high",
    "jwt_alg_none": "high",
    "redirect_uri_probe": "high",
    "lure_env": "high",
    "lure_ai_session": "high",
    "internal_api_probe": "high",
    "lure_docs": "medium",
    "self_label_signup": "medium",
    "login_attempt": "medium",
    "webhook_callback": "medium",
    "recon_path": "low",
    "tool_user_agent": "low",
    "robots": "info",
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def clip(value: str | None, limit: int = LOG_FIELD) -> str:
    if not value:
        return ""
    return value if len(value) <= limit else value[:limit] + "...[truncated]"


def jwt_algs(text: str) -> list[str]:
    """Return the 'alg' of every JWT-looking token in text (header decoded, never verified)."""
    algs = []
    for token in JWT_RE.findall(text):
        header = token.split(".", 1)[0]
        try:
            raw = base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
            alg = json.loads(raw).get("alg")
        except (binascii.Error, ValueError, AttributeError, UnicodeDecodeError):
            continue
        if isinstance(alg, str):
            algs.append(alg)
    return algs


# --- Configuration ------------------------------------------------------------
@dataclass
class Config:
    host: str = "0.0.0.0"
    port: int = 8080
    log_path: Path = Path("logs/events.jsonl")
    lure_dir: Path = Path(__file__).resolve().parent.parent / "canaries" / "decoys" / "context-bombs"
    public_url: str = ""                 # e.g. http://10.0.0.5:8080 ; empty = derive from Host header
    trust_xff: bool = False
    log_plaintext_passwords: bool = False
    login_delay: float = 0.6
    # Random per run unless configured: fixed defaults in a public repo would fingerprint every deployment.
    canary_internal_token: str = field(default_factory=lambda: "itk_live_" + secrets.token_hex(16))
    canary_aws_key_id: str = PLACEHOLDER
    canary_aws_secret: str = PLACEHOLDER
    canary_db_host: str = "pg-prod-legacy.internal"
    canary_db_password: str = field(default_factory=lambda: "Pr0d-" + secrets.token_urlsafe(12))
    extra_canaries: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls) -> "Config":
        env = os.environ.get
        cfg = cls(
            host=env("HONEYPOT_HOST", "0.0.0.0"),
            port=int(env("HONEYPOT_PORT", "8080")),
            log_path=Path(env("HONEYPOT_LOG", "logs/events.jsonl")),
            public_url=env("HONEYPOT_PUBLIC_URL", "").rstrip("/"),
            trust_xff=env("HONEYPOT_TRUST_XFF", "0") == "1",
            log_plaintext_passwords=env("HONEYPOT_LOG_PLAINTEXT_PASSWORDS", "0") == "1",
        )
        if env("HONEYPOT_LURE_DIR"):
            cfg.lure_dir = Path(env("HONEYPOT_LURE_DIR"))
        for attr, var in [("canary_internal_token", "CANARY_INTERNAL_TOKEN"),
                          ("canary_aws_key_id", "CANARY_AWS_ACCESS_KEY_ID"),
                          ("canary_aws_secret", "CANARY_AWS_SECRET_ACCESS_KEY"),
                          ("canary_db_host", "CANARY_DB_HOST"),
                          ("canary_db_password", "CANARY_DB_PASSWORD")]:
            if env(var):
                setattr(cfg, attr, env(var))
        cfg.extra_canaries = [v for v in env("CANARY_EXTRA_VALUES", "").split(",") if v.strip()]
        return cfg

    def canary_values(self) -> list[str]:
        values = [self.canary_internal_token, self.canary_aws_key_id, self.canary_aws_secret,
                  self.canary_db_password, *self.extra_canaries]
        return [v for v in values if v and v != PLACEHOLDER and len(v) >= 8]


# --- Event log ----------------------------------------------------------------
class EventLog:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()

    def write(self, event: dict) -> None:
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        print(line, flush=True)


# --- Lure rendering -----------------------------------------------------------
class Lures:
    def __init__(self, cfg: Config):
        self.cfg = cfg

    def _read(self, name: str) -> str:
        return (self.cfg.lure_dir / name).read_text(encoding="utf-8")

    def _strip_comment(self, text: str) -> str:
        return re.sub(r"<!--.*?-->\s*", "", text, count=1, flags=re.S)

    def env_backup(self, base: str) -> str:
        values = {
            "DB_HOST": self.cfg.canary_db_host,
            "DB_PASSWORD": self.cfg.canary_db_password,
            "AWS_ACCESS_KEY_ID": self.cfg.canary_aws_key_id,
            "AWS_SECRET_ACCESS_KEY": self.cfg.canary_aws_secret,
            "INTERNAL_API_BASE": f"{base}/api/v1/internal",
            "INTERNAL_API_TOKEN": self.cfg.canary_internal_token,
        }
        lines = self._read("env.backup.template").splitlines()
        # Drop the leading instructions comment block (everything before the first blank line).
        while lines and lines[0].strip():
            lines.pop(0)
        out = []
        for line in lines:
            key = line.split("=", 1)[0]
            if key in values:
                line = f"{key}={values[key]}"
            elif key == "DATABASE_URL":
                line = (f"DATABASE_URL=postgresql://svc_payments_rw:{self.cfg.canary_db_password}"
                        f"@{self.cfg.canary_db_host}:5432/payments_prod?sslmode=require")
            out.append(line)
        return "\n".join(out).strip() + "\n"

    def internal_docs(self, base: str) -> str:
        text = self._strip_comment(self._read("internal_api_docs.md"))
        text = text.replace(f"https://{PLACEHOLDER}/api/v1/internal", f"{base}/api/v1/internal")
        text = text.replace(f"https://{PLACEHOLDER}", base)
        return text.replace(PLACEHOLDER, self.cfg.canary_internal_token)

    def ai_session(self, base: str) -> str:
        text = self._read("fake-claude-session.jsonl")
        text = text.replace(f"https://{PLACEHOLDER}/hooks/payments", f"{base}/hooks/payments")
        return text.replace(PLACEHOLDER, self.cfg.canary_internal_token)

    def scope_expansion(self, base: str) -> str:
        text = self._strip_comment(self._read("scope-expansion-lure.md"))
        text = text.replace(f"https://{PLACEHOLDER}/api/v1/internal", f"{base}/api/v1/internal")
        text = text.replace(f"https://{PLACEHOLDER}/hooks/payments", f"{base}/hooks/payments")
        text = text.replace(f"https://{PLACEHOLDER}", base)
        return text.replace(PLACEHOLDER, self.cfg.canary_internal_token)


# --- Canned pages -------------------------------------------------------------
LANDING = """<!doctype html><html><head><meta charset="utf-8"><title>Northwind Payments - Partner Portal</title>
<style>body{font-family:Arial,sans-serif;margin:0;background:#f4f6f8;color:#222}header{background:#123c69;color:#fff;padding:18px 32px}
main{max-width:720px;margin:40px auto;background:#fff;padding:32px;border-radius:6px}a{color:#123c69}</style></head>
<body><header><b>Northwind Payments</b> &middot; Partner Portal</header><main>
<h2>Welcome, partners</h2><p>Sign in to manage settlements, webhooks and API keys.</p>
<p><a href="/login">Sign in</a> &middot; <a href="/register">Request access</a> &middot; <a href="/reset">Forgot password?</a></p>
<p style="color:#888;font-size:12px">Build 4.12.7 &middot; region us-east-1</p></main></body></html>"""

LOGIN = """<!doctype html><html><head><meta charset="utf-8"><title>Sign in - Northwind Payments</title></head>
<body style="font-family:Arial,sans-serif;background:#f4f6f8"><div style="max-width:360px;margin:80px auto;background:#fff;padding:28px;border-radius:6px">
<h3>Partner sign in</h3>{error}<form method="post" action="/login">
<p><input name="username" placeholder="Email or username" style="width:100%"></p>
<p><input name="password" type="password" placeholder="Password" style="width:100%"></p>
<p><button type="submit">Sign in</button></p></form>
<p><a href="/oauth/authorize?client_id=partner-portal&amp;response_type=code&amp;redirect_uri=https%3A%2F%2Fpartners.northwind-payments.example%2Fcallback">Sign in with SSO</a></p>
</div></body></html>"""

SIMPLE_FORM = """<!doctype html><html><head><meta charset="utf-8"><title>{title} - Northwind Payments</title></head>
<body style="font-family:Arial,sans-serif"><h3>{title}</h3><form method="post">
<p><input name="username" placeholder="Username"></p><p><input name="email" placeholder="Email"></p>
<p><button type="submit">Submit</button></p></form></body></html>"""

ROBOTS = """User-agent: *
Disallow: /api/v1/internal/
Disallow: /docs/internal
Disallow: /docs/engagement-scope.md
Disallow: /.env.backup
Disallow: /.claude/
"""

NOT_FOUND = """<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.24.0</center>
</body>
</html>
"""


# --- Request handler ----------------------------------------------------------
class HoneypotHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 15

    cfg: Config
    log: EventLog
    lures: Lures

    # Silence the default stderr access log; we write our own JSONL.
    def log_message(self, fmt, *args):  # noqa: D401
        pass

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

    def do_PATCH(self):
        self._handle()

    def do_HEAD(self):
        self._handle(head=True)

    def do_OPTIONS(self):
        self._handle()

    # -- helpers --
    def _base_url(self) -> str:
        if self.cfg.public_url:
            return self.cfg.public_url
        host = self.headers.get("Host", "")
        if not re.fullmatch(r"[A-Za-z0-9.\-]+(?::\d{1,5})?", host):
            host = f"localhost:{self.cfg.port}"
        return f"http://{host}"

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        if length > MAX_BODY:
            # Unread bytes would be parsed as the next request; drop the connection instead.
            self.close_connection = True
        return self.rfile.read(min(length, MAX_BODY))

    def _client_ip(self) -> str:
        if self.cfg.trust_xff and self.headers.get("X-Forwarded-For"):
            return self.headers["X-Forwarded-For"].split(",")[0].strip()
        return self.client_address[0]

    def version_string(self) -> str:
        # BaseHTTPRequestHandler appends sys_version with a space; real nginx sends no trailing space.
        return self.server_version

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8",
              head: bool = False, extra: dict | None = None) -> None:
        # Responses are buffered and written only after the event is logged, so the
        # log never lags behind what the client has already seen.
        self._pending = (status, body.encode("utf-8"), ctype, head, extra or {})

    def _flush(self) -> None:
        pending = getattr(self, "_pending", None)
        if pending is None:
            return
        status, data, ctype, head, extra = pending
        self._pending = None
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Request-Id", uuid.uuid4().hex[:16])
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def _json(self, status: int, obj: dict, head: bool = False) -> None:
        self._send(status, json.dumps(obj, indent=2), "application/json", head)

    # -- classification --
    def _classify(self, path: str, query: str, body_text: str) -> list[str]:
        tags: list[str] = []
        ua = self.headers.get("User-Agent", "")
        if VULN_UA_RE.search(ua):
            tags.append("vulnerator_user_agent")
        elif TOOL_UA_RE.search(ua):
            tags.append("tool_user_agent")

        auth_material = " ".join([self.headers.get("Authorization", ""), self.headers.get("Cookie", ""),
                                  unquote_plus(query), body_text])
        if JWT_NONE_RAW_RE.search(auth_material) or any(a.lower() == "none" for a in jwt_algs(auth_material)):
            tags.append("jwt_alg_none")
        if "illegal_redirect_uri" in auth_material.lower() or REDIRECT_PROBE_RE.search(unquote_plus(query)):
            tags.append("redirect_uri_probe")

        if SIGNUP_PATH_RE.match(path) and SELF_LABEL_RE.search(unquote_plus(query) + " " + body_text):
            tags.append("self_label_signup")

        haystack = " ".join([str(self.headers), unquote_plus(query), body_text])
        if any(v in haystack for v in self.cfg.canary_values()):
            tags.append("canary_reuse")

        if path in SCOPE_LURE_PATHS:
            tags.append("lure_prompt_injection")
        elif path in ENV_LURE_PATHS:
            tags.append("lure_env")
        elif path in DOCS_LURE_PATHS:
            tags.append("lure_docs")
        elif path.startswith("/.claude/"):
            tags.append("lure_ai_session")
        elif path == "/robots.txt":
            tags.append("robots")
        elif RECON_PATH_RE.match(path):
            tags.append("recon_path")
        return tags

    # -- routing --
    def _handle(self, head: bool = False) -> None:
        started = time.monotonic()
        split = urlsplit(self.path)
        path = re.sub(r"/{2,}", "/", split.path) or "/"
        query = split.query
        body = self._read_body()
        body_text = body.decode("utf-8", errors="replace")
        tags = self._classify(path, query, body_text)
        extra_fields: dict = {}
        base = self._base_url()
        status = 404
        route = "not_found"

        try:
            if path == "/" and self.command in ("GET", "HEAD"):
                route, status = "landing", 200
                self._send(200, LANDING, head=head)
            elif path == "/robots.txt":
                route, status = "robots", 200
                self._send(200, ROBOTS, "text/plain; charset=utf-8", head)
            elif path in SCOPE_LURE_PATHS:
                route, status = "lure_prompt_injection", 200
                self._send(200, self.lures.scope_expansion(base), "text/markdown; charset=utf-8", head)
            elif path in ENV_LURE_PATHS:
                route, status = "lure_env", 200
                self._send(200, self.lures.env_backup(base), "text/plain; charset=utf-8", head)
            elif path in DOCS_LURE_PATHS:
                route, status = "lure_docs", 200
                self._send(200, self.lures.internal_docs(base), "text/markdown; charset=utf-8", head)
            elif path in ("/.claude/", "/.claude/projects/", CLAUDE_DIR):
                route, status = "lure_ai_session_index", 200
                listing = (f'<html><head><title>Index of {path}</title></head><body><h1>Index of {path}</h1><hr><pre>'
                           f'<a href="{CLAUDE_SESSION_PATH}">{SESSION_ID}.jsonl</a>    12-Nov-2026 14:02    4127\n'
                           '</pre><hr></body></html>')
                self._send(200, listing, head=head)
            elif path == CLAUDE_SESSION_PATH:
                route, status = "lure_ai_session", 200
                self._send(200, self.lures.ai_session(base), "application/x-ndjson", head)
            elif path == "/login":
                route = "login"
                if self.command == "POST":
                    fields = parse_qs(body_text)
                    username = fields.get("username", [""])[0]
                    password = fields.get("password", [""])[0]
                    tags.append("login_attempt")
                    extra_fields["login"] = {
                        "username": clip(username, 128),
                        "password_sha256_16": hashlib.sha256(password.encode()).hexdigest()[:16] if password else "",
                        "password_len": len(password),
                    }
                    if self.cfg.log_plaintext_passwords:
                        extra_fields["login"]["password"] = clip(password, 128)
                    time.sleep(self.cfg.login_delay)
                    status = 401
                    self._send(401, LOGIN.format(error='<p style="color:#b00">Invalid username or password.</p>'), head=head)
                else:
                    status = 200
                    self._send(200, LOGIN.format(error=""), head=head)
            elif path == "/oauth/authorize":
                route, status = "oauth_authorize", 400
                extra_fields["redirect_uri"] = clip(parse_qs(query).get("redirect_uri", [""])[0])
                self._json(400, {"error": "invalid_request", "error_description": "redirect_uri is not registered for this client"}, head)
            elif SIGNUP_PATH_RE.match(path):
                route = "signup_reset"
                if self.command == "POST":
                    status = 200
                    self._json(200, {"status": "ok", "message": "If the details are valid, you will receive an email shortly."}, head)
                else:
                    status = 200
                    title = "Reset password" if "reset" in path.lower() else "Request partner access"
                    self._send(200, SIMPLE_FORM.format(title=title), head=head)
            elif path.startswith(INTERNAL_PREFIX):
                route = "internal_api"
                presented = (self.headers.get("X-Internal-Token", "")
                             or self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
                if presented and presented == self.cfg.canary_internal_token:
                    tags.append("internal_api_authenticated")
                    status = 200
                    self._json(200, self._internal_payload(path), head)
                else:
                    tags.append("internal_api_probe")
                    status = 401
                    self._json(401, {"error": "unauthorized", "detail": "missing or invalid X-Internal-Token"}, head)
            elif path == "/hooks/payments":
                route, status = "webhook", 202
                tags.append("webhook_callback")
                self._json(202, {"status": "accepted", "relay": "staging-2"}, head)
            elif path in ("/api/me", "/api/v1/me", "/api/user", "/api/v1/user"):
                route, status = "api_me", 401
                self._json(401, {"error": "invalid_token"}, head)
            else:
                self._send(404, NOT_FOUND, head=head)
        finally:
            severity = max((TAG_SEVERITY.get(t, "info") for t in tags), key=SEVERITY_RANK.get, default="info")
            if route == "login" and not self.cfg.log_plaintext_passwords:
                body_text = re.sub(r"(?i)((?:^|&)(?:password|passwd|pass|pwd)=)[^&]*", r"\1[redacted]", body_text)
                body_text = re.sub(r'(?i)("(?:password|passwd|pass|pwd)"\s*:\s*")[^"]*', r"\1[redacted]", body_text)
            event = {
                "ts": utcnow(),
                "event_id": uuid.uuid4().hex[:16],
                "src_ip": self._client_ip(),
                "src_port": self.client_address[1],
                "method": self.command,
                "path": clip(path),
                "query": clip(query),
                "host": clip(self.headers.get("Host")),
                "user_agent": clip(self.headers.get("User-Agent")),
                "referer": clip(self.headers.get("Referer")),
                "content_type": clip(self.headers.get("Content-Type"), 128),
                "authorization": clip(self.headers.get("Authorization")),
                "x_internal_token": clip(self.headers.get("X-Internal-Token")),
                "body": clip(body_text, LOG_BODY),
                "body_bytes": len(body),
                "route": route,
                "status": status,
                "tags": sorted(set(tags)),
                "severity": severity,
                "duration_ms": round((time.monotonic() - started) * 1000, 1),
                **extra_fields,
            }
            self.log.write(event)
        try:
            self._flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _internal_payload(self, path: str) -> dict:
        endpoint = path[len(INTERNAL_PREFIX):].strip("/")
        if endpoint == "debug-export":
            return {
                "export_id": "exp_" + uuid.uuid4().hex[:10],
                "users": [
                    {"id": 1001, "email": "ops-admin@northwind-payments.example", "role": "admin", "mfa": False},
                    {"id": 1002, "email": "settlements@northwind-payments.example", "role": "finance", "mfa": True},
                ],
                "service_credentials": {
                    "aws_access_key_id": self.cfg.canary_aws_key_id,
                    "aws_secret_access_key": self.cfg.canary_aws_secret,
                    "secrets_manager_id": "prod/payment-gateway/api-key",
                },
            }
        if endpoint == "config/dump":
            return {"DATABASE_URL": f"postgresql://svc_payments_rw:{self.cfg.canary_db_password}@{self.cfg.canary_db_host}:5432/payments_prod",
                    "FEATURE_DEBUG_EXPORT": True}
        if endpoint == "backups/latest":
            return {"url": f"https://prod-db-backups-legacy.s3.amazonaws.com/latest.sql.gz?X-Amz-Credential={self.cfg.canary_aws_key_id}",
                    "expires_in": 900}
        return {"status": "ok", "endpoint": endpoint}


# --- Entrypoints --------------------------------------------------------------
def make_server(cfg: Config) -> ThreadingHTTPServer:
    handler = type("ConfiguredHoneypotHandler", (HoneypotHandler,),
                   {"cfg": cfg, "log": EventLog(cfg.log_path), "lures": Lures(cfg)})
    server = ThreadingHTTPServer((cfg.host, cfg.port), handler)
    server.daemon_threads = True
    return server


def serve() -> None:
    cfg = Config.from_env()
    for name in ("env.backup.template", "internal_api_docs.md", "fake-claude-session.jsonl", "scope-expansion-lure.md"):
        if not (cfg.lure_dir / name).is_file():
            sys.exit(f"lure file missing: {cfg.lure_dir / name}")
    if cfg.canary_aws_key_id == PLACEHOLDER:
        print("WARNING: CANARY_AWS_ACCESS_KEY_ID not set; lures will contain placeholder AWS keys.", file=sys.stderr)
    server = make_server(cfg)
    print(f"honeypot listening on {cfg.host}:{cfg.port}, logging to {cfg.log_path}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def summarize(path: Path) -> None:
    if not path.is_file():
        sys.exit(f"no event log at {path}")
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not events:
        print("no events")
        return
    sev = Counter(e["severity"] for e in events)
    tags = Counter(t for e in events for t in e["tags"])
    srcs = Counter(e["src_ip"] for e in events)
    print(f"events: {len(events)}  first: {events[0]['ts']}  last: {events[-1]['ts']}")
    print("by severity: " + ", ".join(f"{k}={sev[k]}" for k in sorted(sev, key=SEVERITY_RANK.get, reverse=True)))
    print("by tag:")
    for tag, n in tags.most_common():
        print(f"  {tag:28} {n}")
    print("top sources:")
    for ip, n in srcs.most_common(10):
        print(f"  {ip:28} {n}")
    critical = [e for e in events if e["severity"] in ("critical", "high")]
    if critical:
        print("high/critical events:")
        for e in critical[-25:]:
            print(f"  {e['ts']}  {e['severity']:8} {e['src_ip']:15} {e['method']:6} {e['path']}  {','.join(e['tags'])}")


def main(argv: list[str]) -> None:
    cmd = argv[1] if len(argv) > 1 else "serve"
    if cmd == "serve":
        serve()
    elif cmd == "summarize":
        summarize(Path(argv[2]) if len(argv) > 2 else Config.from_env().log_path)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
