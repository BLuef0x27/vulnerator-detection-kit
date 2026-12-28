# Enforcement — what is safe to block, and how to do it with SOAR

This kit targets **vulnerator-ai**, an OODA pentest loop (a Hermes LLM driving a Kali +
Playwright + Caido stack over MCP). Like any agent kit it is mostly behavioral — but it
has one unusual, very useful property: vulnerator-ai **stamps a fixed, non-overridable
identity User-Agent (`VulneratorAI`) on its traffic by design** and explicitly removed
UA randomization. That makes the UA a *high-confidence* block here, not the low-
confidence hint it is for a cloaking framework like ARTEX.

Two things first:

1. **A block is a destructive action** — near-zero FP bar, because a wrong drop takes a
   real user/service offline.
2. **The SIEM cannot drop anything.** Capturing more events does not *enable* a block;
   it **qualifies** one (FP baseline) and **correlates** signals so a SOAR playbook can
   act on a verdict. See [§4](#4-soar-correlation-tiering-and-the-block-action).

| Bucket | Meaning | Default posture |
|---|---|---|
| **A — enforce now** | Deterministic / source-verified, ~0 FP after allow-list | Block inline |
| **B — enforce with scope/allow-list** | Enforceable but hits legitimate assets unless scoped | Block on server/DMZ, allow-list first |
| **C — detect-only** | Behavioral/ambiguous; blocking is self-DoS | Alert + SOAR correlation |

---

## 1. Bucket A — enforce now

ModSecurity ships these `deny,status:403`; flip Suricata `alert`→`drop` for IPS.

| Signal | Rule(s) | Layer | Allow-list needed |
|---|---|---|---|
| **`VulneratorAI` identity User-Agent** | Suricata `9002001`, ModSec `990020` | WAF / IPS | none — it is a fixed, source-verified constant (`docker/kali/signature.py`) with **no env var, no override, no disable path**, and `--random-user-agent` was removed and pinned out by a regression test. The rare case where a UA is a high-confidence block. |
| **OAuth `redirect_uri` / SSRF param → out-of-band collector** (`webhook.site`, `oast.*`, `interact.sh`, `burpcollaborator`, `requestbin`, `pipedream`, `ngrok`) | Suricata `9002004`, ModSec `990022` | WAF / IPS | none — an OOB collector as a `redirect_uri`/`url`/`callback` value is unambiguous abuse. |

---

## 2. Bucket B — enforce with scope and an allow-list

Enforceable, but each hits a legitimate asset unless scoped. Baseline in detect-only,
then promote.

| Signal | Rule(s) | Scope / allow-list before blocking |
|---|---|---|
| **Kali pentest-tool default UAs** (`sqlmap/`, `nuclei`, `ffuf/`, `WhatWeb/`, `wpscan`, `gobuster`, `Nikto`, `masscan`, `zgrab`) | Suricata `9002002`, ModSec `990021` | Generic tool UAs — allow-list your own authorized scanners / CI / bug-bounty tooling. In a real vulnerator-ai run these arrive interleaved from one source within seconds, so prefer to block on correlation with `9002001`. |
| **Self-labelling sign-up payload** (`username`/`email`/`name` contains `vulnerator`, `ooda-agent`, `pentest-agent`, `csai-`) | ModSec `990023` | Low FP, but scope to registration/reset endpoints and watch for a legitimately named user. |
| **Server/DMZ segment fetching offensive tooling** (`nuclei`, `ffuf`, `sqlmap`, `prowler`, `pacu`, `projectdiscovery`, …) | Suricata `9002008` | Block **only** on server/DMZ VLANs; allow-list CI/build. HTTPS hides the URI — pair with egress filtering. |
| **Outbound to vulnerator-ai MCP/Hermes ports** `8642`/`8700`/`8900`/`8931` | Suricata `9002006` | FW egress block; allow-list your own authorized assessment host. Identifies a host *driving/hosting the stack*, not an inbound attack. |
| **Hermes OpenAI-compatible runs API on the wire** (`POST /v1/chat/completions`\|`/runs` + `Authorization: Bearer`) | Suricata `9002007` | Policy-violation on a server segment; allow-list sanctioned AI gateways. |

---

## 3. Bucket C — detect-only (never a blind drop)

| Signal | Rule(s) | Why not a blind drop |
|---|---|---|
| **Headless Chromium browsing** (`HeadlessChrome`) | Suricata `9002003` | Synthetic monitors, scrapers and legitimate automation share this UA. Rate-limit and **correlate** with `9002001`/`9002002` from the same source; do not block alone. |
| **Server-segment TLS to OpenRouter** (the OODA "brain" egress) | Suricata `9002005`, `sentinel-…`/`splunk-…` egress | Blocking egress to an inference host can break legitimate AI features. Strong investigative signal; block egress only on a segment with a documented no-LLM policy. |
| **OODA burst** (interleaved recon→scan→fuzz from one source) | `sentinel-vulnerator-ooda-burst.kql`, `eql-vulnerator-ooda-tool-sequence.eql` | Behavioral shape with no published fixed threshold; a crawler or load test will trip a count tuned today. Friction/rate-limit, don't drop. |
| **Cloud-identity velocity** | `sentinel-cloud-identity-velocity.kql`, `splunk-cloud-identity-velocity.spl` | Auto-disabling identities on a velocity signal is the textbook self-DoS (key rotation / onboarding look identical). Destructive action → human-approved. |
| **Web-to-shell** (`eql-vulnerator-web-to-shell.eql`) | EQL | Host-side; EDR isolate on correlation, not an edge drop. |

---

## 4. SOAR — correlation, tiering, and the block action

Same playbook and governance as the other BLuef0x27 kits: correlate before blocking,
tier the action, keep it reversible and audited. The kit's scheduled searches feed the
trigger.

```
trigger   : a vulnerator-kit savedsearch fires (VulneratorAI UA, OOB probe, OODA burst)
correlate : for Bucket B/C, require >= 2 signals from one source
            (e.g. VulneratorAI UA + HeadlessChrome; Kali-tool UAs + OODA burst)
enrich    : allow-list check (own assessment host, sanctioned scanners/CI), asset role
decide    : tier by confidence x blast-radius
  |- reversible   -> AUTO:  block the source IP (TTL'd), rate-limit, tag, open incident
  |- destructive  -> HUMAN APPROVAL: disable a user, revoke a credential, perimeter block
act       : block the attacker IP via the shared responder; raise the IR ticket
rollback  : TTL auto-expiry on every IP block
audit     : append-only record; submitter != approver on destructive actions
```

**The IP-block action** is implemented, vendor-neutral, in the shared responder
`response/block_ip.py` in the **artex-detection-kit** (same owner) — pfSense, Palo Alto
PAN-OS, Cloudflare, AWS WAF IPSet / Network ACL, with dry-run default, allow-list, TTL
auto-expiry and an append-only audit log. vulnerator-ai is a **web attacker with a
routable source IP**, so this fits well: a `VulneratorAI` UA hit (Bucket A) is a clean
auto-block candidate; keep identity/perimeter actions human-approved.

### Per-bucket SOAR treatment
| Bucket | SOAR role |
|---|---|
| **A** | Inline WAF/IPS drop handles it; SOAR logs + cases and can add a TTL'd IP block for a `VulneratorAI` source. |
| **B** | SOAR enriches + allow-lists, then auto-blocks on server/DMZ or on correlation with `9002001`; cases a lone generic-tool UA. |
| **C** | SOAR is the only safe enforcer: correlate ≥2, auto-apply friction (rate-limit), route disable-user / egress-policy changes to **human approval**. |

Platforms: Splunk SOAR (fed by the kit's SPL), Microsoft Sentinel + Logic Apps, Cortex
XSOAR, Google SecOps, Tines/Torq, or Shuffle ($0, lab).

---

## 5. Promoting a rule from detect to block — checklist

1. Run the rule in detect-only against production/replay for a representative baseline
   (include a deploy, a crawler, and a busy day).
2. Review every hit; any legitimate one means it is **not** Bucket A — add the
   allow-list and move it to B, or keep it detect-only.
3. Apply the allow-list (own assessment host, sanctioned scanners/CI) **before**
   enabling the drop.
4. Route destructive/user-facing actions through **SOAR with human approval**.
5. Ship every IP block with a TTL and alert on the block itself.

See also: [`VULNERATOR-IOCs.md`](../detections/VULNERATOR-IOCs.md) for per-indicator
provenance and confidence (and why the `VulneratorAI` UA is uniquely high-confidence),
and `docs/CONVERTING.md` for the Sigma conversions.
