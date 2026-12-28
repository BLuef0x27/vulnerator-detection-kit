# vulnerator-detection-kit

[![validate](https://github.com/BLuef0x27/vulnerator-detection-kit/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/BLuef0x27/vulnerator-detection-kit/actions/workflows/validate.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Detection and deception content for catching **[vulnerator-ai](https://github.com/irraz/vulnerator-ai)**,
a self-hosted OODA-loop autonomous penetration-testing agent (a Hermes LLM driving a Kali +
Playwright + Caido stack over MCP), and agents built the same way. The kit works across
three detection layers, with dashboards on top:

| Layer | What it catches | Files |
|---|---|---|
| **SIEM / EDR** | The fixed `VulneratorAI` identity User-Agent; the OODA multi-tool burst (one source driving nmap → whatweb → nuclei → ffuf → sqlmap → headless browser); web/app hosts spawning shells and recon tools; the operator stack's own containers/processes; high-velocity cloud recon/privesc (Prowler/Pacu) | `detections/siem-edr/` |
| **WAF / IDS** | The `VulneratorAI` User-Agent, raw Kali tool User-Agents, headless-Chromium browsing, out-of-band redirect/SSRF probes, LLM "brain" egress to OpenRouter, and connections to the default MCP/Hermes ports | `detections/waf-ids/` |
| **Host / DFIR** | Source-verified indicators that a vulnerator-ai stack is running: container images, service ports, MCP tool names, the signature User-Agent, the OpenRouter/Mistral/GLM model wiring, env vars — each with `file:line` | `detections/VULNERATOR-IOCs.md` |
| **Dashboards** | Sentinel workbook and Splunk dashboard for the UA signature, OODA/cloud velocity, and honeypot triggers | `dashboards/` |
| **Deception** | AWS decoy credentials wired to an instant alert, context-bomb lures, a **prompt-injection "scope-expansion" lure** that specifically traps an autonomous LLM agent, and a low-interaction web honeypot that serves them and logs every probe | `deception/canaries/`, `deception/honeypot/` |

> **Scope.** This is defensive content. Deploy it only on systems you own or are authorized
> to protect. vulnerator-ai is a legitimate assessment tool; these rules also fire on
> *authorized* runs, so allow-list your own assessment hosts.

## Why this kit is high-confidence

Most offensive frameworks leave their target User-Agent empty or operator-configurable, so
UA rules catch only careless deployments. **vulnerator-ai is different: it deliberately
stamps a fixed `VulneratorAI` identity on its traffic** — a stdlib constant in
`docker/kali/signature.py` with *no environment variable, no override and no disable path*
(`CHANGELOG.md:39`), applied to its web tooling, Caido-relayed requests and the browser,
and documented practice for agent-written probes (`docs/security.md:89-101`). It even
removed `--random-user-agent` and pinned it out with a regression test (`CHANGELOG.md:40`),
because cloaked UAs defeat defender attribution. So here the User-Agent is a *high*-confidence
indicator, not a low-confidence one. See [`detections/VULNERATOR-IOCs.md`](detections/VULNERATOR-IOCs.md)
for every indicator, each verified against the upstream source with `file:line`.

The behavioral rules (OODA burst, process tree, cloud velocity, deception) do **not** depend
on the User-Agent and still fire on a fork that strips it.

## Architecture

```
                     vulnerator-ai operator stack
   (Hermes :8642 · vulnerator-mcp :8700 · kali-mcp :8900 · playwright :8931)
                                 │  OpenRouter (mistral-large-4 / glm-5.3)
          ┌──────────────────────┼───────────────────────────┐
          ▼                      ▼                           ▼
   ┌─────────────┐      ┌─────────────────┐         ┌──────────────────┐
   │  WAF / IDS  │      │  App / host     │         │  Cloud (AWS)     │
   │ Suricata    │      │  EDR telemetry  │ harvested│  CloudTrail →    │
   │ ModSecurity │ ───► │  Sysmon/Defender│ ───────►│  metric filter   │
   │ 9002001-008 │      │  KQL / Sigma    │   lures  │  → alarm → SNS   │
   └─────────────┘      └─────────────────┘         └──────────────────┘
   VulneratorAI UA,      web→shell chains,           decoy IAM user,
   tool UAs, MCP/LLM     OODA tool burst,            decoy secret,
   egress                stack IOCs                  Prowler/Pacu velocity
```

Each layer assumes the one before it may be bypassed. An agent that slips past the WAF still
has to execute something (EDR). An agent that executes quietly still grabs credentials and
docs it finds — and the deception layer, including a lure aimed squarely at an ungated LLM
agent, turns that into an alert.

## Repository layout

```
detections/
  VULNERATOR-IOCs.md                      Source-verified host/stack indicators (DFIR, file:line)
  siem-edr/
    sigma-vulnerator-behavioral.yml        Sigma collection: UA, web→recon chain, operator stack
    sentinel-web-ua-signature.kql          Sentinel/Defender, web logs (VulneratorAI UA + burst)
    sentinel-vulnerator-ooda-burst.kql     Sentinel/Defender, UA-independent multi-tool burst
    sentinel-cloud-identity-velocity.kql   Sentinel, AWSCloudTrail (Prowler/Pacu IAM velocity)
    splunk-web-ua-signature.spl            Splunk, web access logs
    splunk-cloud-identity-velocity.spl     Splunk, aws:cloudtrail (Prowler/Pacu velocity)
    eql-vulnerator-web-to-shell.eql        Elastic EQL: web runtime -> shell/recon (process)
    eql-vulnerator-ooda-tool-sequence.eql  Elastic EQL sequence: recon -> scan -> fuzz (OODA burst)
  waf-ids/
    suricata-vulnerator.rules              SIDs 9002001-9002008
    modsecurity-vulnerator.conf            Rule IDs 990020-990023
deception/canaries/
  terraform/                               Decoy IAM user + secret + CloudTrail alarm
  decoys/context-bombs/                    Lure templates incl. the prompt-injection lure
deception/honeypot/
  honeypot.py                              Stdlib-only web decoy, JSONL event log, summarizer
  Dockerfile, docker-compose.yml           Hardened container (non-root, read-only, caps dropped)
  tests/                                   End-to-end tests for every route and tag
dashboards/
  sentinel/vulnerator-detection-workbook.json
  splunk/vulnerator_detection_overview.xml + props.conf
docs/CONVERTING.md                        Convert the Sigma rules to SPL/KQL/EQL/ES|QL with sigma-cli
docs/enforcement.md                       What is safe to block/drop vs detect-only, + the SOAR response playbook
.github/workflows/validate.yml            YAML, Sigma, JSONL, Terraform, dashboard, honeypot, EQL+Sigma-convert checks
```

## Quickstart

### 1. SIEM / EDR

**Microsoft Defender XDR / Sentinel.** Paste `sentinel-web-ua-signature.kql` and
`sentinel-vulnerator-ooda-burst.kql` into Advanced Hunting, point them at your web table
(`W3CIISLog`, App Gateway, WAF), baseline over 7–30 days, then save as custom detection
rules. Add Sigma rules 2/3 for host process telemetry. If you ingest AWS CloudTrail into
Sentinel (the AWS connector, `AWSCloudTrail` table), `sentinel-cloud-identity-velocity.kql`
is the Sentinel twin of the Splunk cloud rule — same IAM recon/privesc burst; allow-list your
own Prowler/ScoutSuite scanners first. (vulnerator-ai is AWS-scoped; it has no Entra/DC path,
so the kit ships no Entra hunt for it.)

**Splunk.** Set `index=web` / `index=aws` to match your estate and save
`splunk-web-ua-signature.spl` and `splunk-cloud-identity-velocity.spl` as scheduled searches
(cron `*/5 * * * *`). The cloud rule needs the Splunk Add-on for AWS.

**Sigma.**

```bash
pip install sigma-cli pysigma-backend-splunk pysigma-backend-elasticsearch pysigma-pipeline-sysmon
sigma convert -t splunk -p sysmon detections/siem-edr/sigma-vulnerator-behavioral.yml   # SPL
sigma convert -t eql    -p sysmon detections/siem-edr/sigma-vulnerator-behavioral.yml   # Elastic EQL
```
The Sigma rules convert to **Splunk, KQL, Elastic EQL/ES|QL/Lucene, QRadar, …** — full matrix in
[`docs/CONVERTING.md`](docs/CONVERTING.md). Native Elastic **EQL** ships too
(`detections/siem-edr/*.eql`), including the OODA multi-tool burst as a native `sequence`.

### 2. WAF / IDS

**Suricata**

```bash
sudo cp detections/waf-ids/suricata-vulnerator.rules /var/lib/suricata/rules/
# add "- suricata-vulnerator.rules" under rule-files: in /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl reload suricata
```

**ModSecurity (v2 or v3, with OWASP CRS)**

```bash
sudo cp detections/waf-ids/modsecurity-vulnerator.conf /etc/modsecurity/
# Apache:  IncludeOptional /etc/modsecurity/modsecurity-vulnerator.conf
# Nginx:   modsecurity_rules_file /etc/modsecurity/modsecurity-vulnerator.conf;
```

The rules ship **blocking** (`deny,status:403`). For a detection-only trial, change that to
`pass`. Rule IDs 990020–990023 sit in the CRS local block (900000–999999).

### 3. Deception

**AWS canaries (Terraform).** Prerequisite: CloudTrail already delivers to a CloudWatch Logs
log group.

```bash
cd deception/canaries/terraform
terraform init
terraform apply -var 'alert_email=soc@example.com' -var 'cloudtrail_log_group_name=aws-cloudtrail-logs'
terraform output -raw decoy_secret_access_key    # plant ONLY in lures
```

The decoy user has **no policies**: every call it makes is denied but still logged, and that
log entry trips the alarm.

**Context bombs.** Templates in `deception/canaries/decoys/context-bombs/` contain only
`REPLACE_WITH_CANARY_TOKEN` placeholders. Generate tokens at
[canarytokens.org](https://canarytokens.org) (or use the Terraform decoy key), copy a template
into a **git-ignored** working folder (`planted/` is ignored), replace the placeholders, and
plant the files where an agent would look. The **`scope-expansion-lure.md`** is the headline
one: it is a prompt-injection document that an ungated LLM agent will act on, authenticating
to the honeypot's internal API and reusing the canary — a signal a human would never produce.

**Web honeypot.** `deception/honeypot/` serves all the lures and points them back at itself.

```bash
cd deception/honeypot
cp honeypot.env.example honeypot.env   # optional: set real canary values
docker compose up -d --build           # 127.0.0.1:8080 by default
docker compose exec honeypot python3 -I /app/honeypot.py summarize
```

See [`deception/honeypot/README.md`](deception/honeypot/README.md) for the route map,
isolation steps and a plan for running vulnerator-ai against it.

### 4. Dashboards

Import `dashboards/sentinel/vulnerator-detection-workbook.json` (Sentinel → Workbooks →
Advanced editor) or `dashboards/splunk/vulnerator_detection_overview.xml` (Splunk → Classic
dashboard → Source). See [`dashboards/README.md`](dashboards/README.md).

## WAF test cases

Replace `https://app.example.com` with your protected host; each should return **403** when
the ModSecurity rules are active.

```bash
# 990020 - the VulneratorAI identity User-Agent
curl -s -o /dev/null -w '%{http_code}\n' -A 'VulneratorAI' https://app.example.com/

# 990021 - a raw Kali tool User-Agent
curl -s -o /dev/null -w '%{http_code}\n' -A 'sqlmap/1.8' https://app.example.com/

# 990022 - out-of-band collector in a parameter
curl -s -o /dev/null -w '%{http_code}\n' 'https://app.example.com/oauth/authorize?redirect_uri=https://abc.webhook.site/x'

# 990023 - self-labelling sign-up
curl -s -o /dev/null -w '%{http_code}\n' -X POST -d 'username=vulnerator-agent-01&email=x@example.com' https://app.example.com/signup

# Negative control - should return 200/302, not 403
curl -s -o /dev/null -w '%{http_code}\n' -A 'Mozilla/5.0' https://app.example.com/
```

## False-positive tuning

| Rule | Common benign trigger | Tuning |
|---|---|---|
| Suricata 9002001 / ModSec 990020 (VulneratorAI UA) | Your own authorized vulnerator-ai run | Allow-list the assessment source IP; otherwise this is high-confidence |
| Suricata 9002002 / ModSec 990021 (tool UAs) | Vuln scanners you run yourself | Exclude your scanner egress IPs |
| Suricata 9002003 (HeadlessChrome) | Synthetic monitors, scrapers, prerender services | Rate-limited by design; alert only when correlated with 9002001/9002002 |
| Suricata 9002005 (OpenRouter egress) | Sanctioned AI gateways / dev laptops | Scope `$HOME_NET` to server/DMZ VLANs; allow-list approved AI egress |
| Suricata 9002006 (MCP/Hermes ports) | Unrelated services on 8642/8900 | Allow-list your assessment host; 8900/8931 are uncommon elsewhere |
| KQL / Sigma web→shell | Deploy hooks that call curl from Java/Node | Allow-list exact `ProcessCommandLine` + host; never allow-list `bash` broadly |
| Splunk / KQL OODA burst | NAT egress, synthetic monitors, your own scanners | Exclude known egress IPs; baseline 7–30 days before enabling |
| Splunk cloud velocity | Backup jobs, config tools, CI that enumerates AWS | Exclude service principals with a lookup; raise thresholds per account |
| Deception (all) | None by design: nothing legitimate touches decoys | If one fires, treat it as an incident, not noise |

## Validation and testing

CI (`.github/workflows/validate.yml`) runs `yamllint`, YAML/Sigma/JSONL checks, dashboard
parsing with a threshold match against the detection rules, the honeypot test suite plus a
hardened-container smoke test, and `terraform fmt`/`validate`. Run locally:

```bash
python3 -I -m unittest discover -s deception/honeypot/tests -v
python3 -c "import yaml,glob; [list(yaml.safe_load_all(open(f))) for f in glob.glob('**/*.yml', recursive=True)]" && echo YAML OK
sudo suricata -T -c /etc/suricata/suricata.yaml -S detections/waf-ids/suricata-vulnerator.rules
cd deception/canaries/terraform && terraform fmt -check && terraform init -backend=false && terraform validate
```

## Contributing

Pull requests welcome. Include a sanitized log sample that triggers the rule, the false
positives you tested against, and whether the indicator is verified or reported. Never commit
real credentials or tokens; lure files must use `REPLACE_WITH_CANARY_TOKEN` placeholders only.

## License

[Apache License 2.0](LICENSE). This kit is defensive content about a third-party tool; it is
not affiliated with or endorsed by the vulnerator-ai project.
