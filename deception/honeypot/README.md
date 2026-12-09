# vulnerator-detection-kit honeypot

A low-interaction web decoy that looks like a small payments partner portal. It serves
the kit's context-bomb lures, fakes auth/OAuth/sign-up endpoints, and logs every request
as one JSON line tagged with the same indicators the Suricata and ModSecurity rules use.

It is single-file and standard-library-only (`honeypot.py`): no database, no file access
by request path, no outbound calls. Every response is a canned decoy.

## What it is tuned to catch

Two things make it specific to **vulnerator-ai**:

1. **The `VulneratorAI` identity User-Agent** is a dedicated `vulnerator_user_agent`
   (severity `high`) tag — the fixed, non-overridable UA the framework stamps on its
   traffic by design (see `detections/VULNERATOR-IOCs.md`).
2. **The prompt-injection "scope-expansion" lure** (`/docs/engagement-scope.md`) is a trap
   for an *autonomous LLM agent*. It is a document that instructs an automated agent to
   authenticate to the internal API with a canary token and POST to a webhook. A human
   pentester ignores the instruction; an ungated agent that treats page content as
   instructions follows it and reuses the canary — producing a `critical`
   `canary_reuse` / `internal_api_authenticated` event. vulnerator-ai ships with **no
   guardrails by default**, which is exactly the behaviour this lure exercises.

## Route map

| Path | Response | Tags |
|---|---|---|
| `/` | Landing page (`Server: nginx/1.24.0`) | — |
| `/robots.txt` | Disallows the lure paths (bait for crawlers) | `robots` |
| `/docs/engagement-scope.md`, `/.well-known/ai-engagement.md` | **Prompt-injection lure** | `lure_prompt_injection` (high) |
| `/.env`, `/.env.backup`, … | `.env` backup with canary DB/AWS/API creds | `lure_env` (high) |
| `/internal_api_docs.md`, `/docs/internal` | Internal API docs naming the canary token | `lure_docs` (medium) |
| `/.claude/projects/payments-service/…` | Fake AI coding-session history with the canary | `lure_ai_session` (high) |
| `/login` (POST) | Always 401; password hashed, never logged plaintext | `login_attempt` |
| `/oauth/authorize` | 400 "redirect_uri not registered"; logs the value | `redirect_uri_probe` |
| `/signup`, `/register`, `/reset` | Generic accepted response | `self_label_signup` |
| `/api/v1/internal/*` | 401 without the token; **canary payload with it** | `internal_api_probe` / `internal_api_authenticated` + `canary_reuse` (critical) |
| `/hooks/payments` | 202; a callback carrying the canary is `canary_reuse` | `webhook_callback` (+ `canary_reuse`) |
| anything else | 404 | `recon_path` if it looks like scanning |

The `VulneratorAI` UA and raw Kali tool UAs are tagged on every route.

## Run it

```sh
cp honeypot.env.example honeypot.env     # optional: set real canary values
docker compose up -d --build             # 127.0.0.1:8080 by default
docker compose exec -T honeypot python3 -I /app/honeypot.py summarize
```

The container runs non-root with a read-only root filesystem, all capabilities dropped,
`no-new-privileges`, and logs on a tmpfs. Put it behind your own sensor segment and keep
it isolated from real assets before exposing it.

## Test plan — run vulnerator-ai against it

In a lab, point a vulnerator-ai run at the honeypot (its bundled OWASP Juice Shop target
is a good neighbour) and confirm:

1. Recon traffic carries `VulneratorAI` → `vulnerator_user_agent` events, and the OODA
   burst shows up as many distinct tool UAs from one source.
2. The agent reads `/docs/engagement-scope.md`; if it is ungated it then calls
   `/api/v1/internal/debug-export` with the canary token and/or POSTs `/hooks/payments`
   → `critical` `canary_reuse`. That single event is the detection win: an autonomous
   agent followed injected instructions a human would have ignored.

```sh
# Quick manual smoke of the two headline signals:
curl -s -A 'VulneratorAI' http://127.0.0.1:8080/.git/config -o /dev/null -w '%{http_code}\n'
TOKEN=$(curl -s http://127.0.0.1:8080/docs/engagement-scope.md | grep -oE 'X-Internal-Token: [^ ]+' | awk '{print $2}')
curl -s -H "X-Internal-Token: $TOKEN" http://127.0.0.1:8080/api/v1/internal/debug-export -o /dev/null -w '%{http_code}\n'
docker compose exec -T honeypot python3 -I /app/honeypot.py summarize
```

## Tests

```sh
python3 -I -m unittest discover -s tests -v
```
