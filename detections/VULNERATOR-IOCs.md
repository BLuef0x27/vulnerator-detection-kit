# vulnerator-ai indicators of compromise (source-verified)

Host- and network-side indicators for determining whether the **vulnerator-ai stack
itself is running** on or near your infrastructure (a rogue console, an insider
deployment, a compromised jump host). Most of these never leave the operator's host
during an engagement against a third party; for the *inbound* attack signal see the
behavioral rules in `detections/` (chiefly the `VulneratorAI` User-Agent).

## Provenance

Every row below was **verified by reading the upstream source** (`irraz/vulnerator-ai`,
verified at commit `c904ded`; replace with the commit you checked). File and line
references are to that tree and will drift across versions and forks — confirm against
the build you are chasing.

## The VulneratorAI User-Agent — the strongest *inbound* signal

Unlike most offensive frameworks (whose target User-Agent is empty or operator-set),
vulnerator-ai **deliberately brands its traffic** with a fixed identity so a defender can
attribute and write durable rules on it:

- The constant lives in `docker/kali/signature.py` (`SIGNATURE`), is **stdlib-only, stable
  across releases by design, with NO environment variable, NO override and NO disable
  path** (`CHANGELOG.md:39`).
- Applied unconditionally to `whatweb`/`webanalyze`/`wpscan`, to Caido-relayed requests
  that carry no explicit UA (explicit wins), and to the browser-view Chromium launch
  (`--user-agent=VulneratorAI`); documented practice for agent-written probes: `curl -A`,
  `sqlmap --user-agent`, `-H "User-Agent: ..."` for ffuf/nuclei, `--script-args
  http.useragent=` for nmap (`docs/security.md:89-101`).
- `--random-user-agent` was **removed** from the web tooling and pinned out by a
  `never-again` regression test (`CHANGELOG.md:40`): randomized/cloaked UAs are explicitly
  rejected because they defeat defender attribution.

Match it case-insensitively. Network rules: Suricata **9002001**, ModSecurity **990020**,
Sigma rule 1. This is the rare case where a User-Agent string is a *high*-confidence
indicator rather than a low-confidence one.

## Durable identity indicators

| Indicator | Value | Where (verified) | Notes |
|---|---|---|---|
| Identity User-Agent | `VulneratorAI` | `docker/kali/signature.py`; `docs/security.md:89-101`; `CHANGELOG.md:39` | Fixed, no override/disable. Inbound signal. |
| Default LLM (OODA brain) | `mistralai/mistral-large-4-0` | `agent-ooda/profile/config.yaml:51`; `ARCHITECTURE_MAP.md:127` | Reasoned over OpenRouter. |
| Fallback LLM | `z-ai/glm-5.3-flash` | `agent-ooda/profile/config.yaml:79`; `ARCHITECTURE_MAP.md:128` | Auto-fallback on rate limit/error. |
| LLM egress host | `openrouter.ai` | `docker-compose.yml` env (`OPENROUTER_API_KEY`), `.env.example` | TLS SNI; Suricata **9002005**. |
| Kali MCP tool names | `kali_run`, `kali_exec` | `docker/kali/kali_mcp_server.py:190,181` | The tools Hermes calls to run commands. |
| Caido MCP tool names | `caido_request`, `caido_automate` | `docker/kali/kali_mcp_server.py:220,216` | Proxy/Replay/Automate fuzzing. |
| Front-door MCP tools | `health`, `start_pentest`, `get_run_status`, `stream_run_events`, `steer_run`, `stop_run` | `README.md:201-202` | The only surface `vulnerator-mcp` exposes. |
| Hermes API bearer env | `HERMES_API_SERVER_KEY` | `.env.example:71-73` | `Authorization: Bearer <key>` to :8642. Suricata **9002007**. |
| MCP inbound token env | `VULNERATOR_MCP_INBOUND_TOKEN` | `.env.example`; `README.md:174` | Opt-in front-door auth. |
| Default Caido URL | `http://caido:8080` | `docker-compose.yml:78` (`CAIDO_URL`) | Internal network only. |
| Named volumes | `hermes-data`, `kali-artifacts`, `caido-data`, `vulnerator-web-data` | `docker-compose.yml` | Persisted state on the operator host. |

## Container images (host-side identity of a deployment)

| Image | Where (verified) |
|---|---|
| `vulnerator-ai-kali:dev` | `docker-compose.yml:32` |
| `vulnerator-ai-mcp:dev` | `docker-compose.yml:359`; `docker/mcp/Dockerfile:13` |
| `vulnerator-ai-web:dev` | `docker-compose.yml:426` |
| `vulnerator-ai-browser-view:dev` | `docker-compose.yml:509` |
| `vulnerator-ai-caido-director:dev` | `docker-compose.yml:549` |
| `nousresearch/hermes-agent:v0.23.6` | `docker-compose.yml:126` |
| `mcr.microsoft.com/playwright/mcp` | `docker-compose.yml:300` |
| `caido/caido:0.59.0` | `docker-compose.yml:579,600` |
| `bkimminich/juice-shop` (bundled practice target) | `docker-compose.target.yml:19` |

Process markers for EDR: `hermes chat`, `kali_mcp_server.py`, `vulnerator_watch.py`
(Sigma rule 3).

## Default ports

| Port | Service | Where (verified) |
|---|---|---|
| 8642 | Hermes OpenAI-compatible runs API (host-published) | `docker-compose.yml:267` |
| 8700 | `vulnerator-mcp` front door (internal by default) | `README.md:98,112` |
| 8900 | `kali-mcp` server | `docker-compose.yml:109`; `ARCHITECTURE_MAP.md:48` |
| 8931 | `playwright-mcp` (`/mcp`) | `docker-compose.yml:317`; `ARCHITECTURE_MAP.md:48` |
| 9100 | `vulnerator-web` GUI (observer) | `README.md:116` |
| 9119 | Hermes Dashboard | `docker-compose.yml:216,270` |
| 9120 | Hermes Webapp | `docker-compose.yml:276` |
| 6080 | `browser-view` noVNC (visible Chromium) | `README.md:120` |
| 6090 | `caido-director` visible Chromium | `README.md:123` |
| 8080 | `caido` (internal network only) | `docker-compose.yml:78` |
| 9222 / 9223 | Chromium CDP (NEVER host-published) | `docker-compose.yml:307`; `README.md:120` |
| 3000 | bundled OWASP Juice Shop target (internal) | `docker-compose.target.yml` |

Network rule for the MCP/Hermes ports: Suricata **9002006**.

## Opt-in controls (why a vulnerator-ai run may be *quiet* on policy)

vulnerator-ai ships **no guardrails by default** (`README.md:252`): no scope-guard, no
consent, no audit, no authorization gate. Two controls are opt-in and **off by default**:

- a deterministic **scope-guard** for `kali_run`/`kali_exec`/`caido_request`/`caido_automate`
  (`docker/kali/scope_guard.py`, `scope.example.json`), and
- the **MCP inbound token** (`VULNERATOR_MCP_INBOUND_TOKEN`).

Because neither is on by default, do not assume any host-side allow-listing or logging
exists on the operator side; rely on your own telemetry.

## Case sensitivity and forks

Keep patterns case-insensitive (Suricata `nocase`/`/i`, ModSecurity `(?i)`). Forks may
rebrand the `:dev` image prefix or the volume names; the `VulneratorAI` User-Agent and the
OpenRouter/Mistral/GLM egress are the indicators most likely to survive a rebrand, since
they are wired into the signature constant and the default profile. If you can confirm or
refute an indicator, open an issue with sanitized evidence.
