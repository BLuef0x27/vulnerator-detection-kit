# Converting the Sigma rules (and where native EQL fits)

The kit's Sigma rules in `detections/siem-edr/sigma-vulnerator-behavioral.yml` are
**vendor-neutral and written to be converted** to your SIEM/EDR query language with
**[sigma-cli](https://github.com/SigmaHQ/sigma-cli)** (the pySigma toolchain) — so one rule
targets *any* supported backend, not just the KQL/SPL this repo ships natively.

## Install

```bash
pip install sigma-cli \
  pysigma-backend-splunk \
  pysigma-backend-elasticsearch \
  pysigma-backend-microsoft365defender \
  pysigma-pipeline-sysmon
sigma list targets        # list all available backends
```

## Convert

The rules span `webserver` and `process_creation` logsources; pass `-p sysmon` (it maps the
process fields and passes web fields through), e.g.:

| Target | Command | Produces |
|---|---|---|
| Splunk | `sigma convert -t splunk -p sysmon detections/siem-edr/sigma-vulnerator-behavioral.yml` | SPL |
| Sentinel / Defender XDR | `sigma convert -t microsoft_xdr detections/siem-edr/sigma-vulnerator-behavioral.yml` | KQL |
| **Elastic EQL** | `sigma convert -t eql -p sysmon detections/siem-edr/sigma-vulnerator-behavioral.yml` | EQL |
| Elastic ES\|QL | `sigma convert -t esql -p sysmon detections/siem-edr/sigma-vulnerator-behavioral.yml` | ES\|QL |
| Elastic Lucene | `sigma convert -t lucene -p sysmon detections/siem-edr/sigma-vulnerator-behavioral.yml` | Lucene |

Other pySigma backends (QRadar, Loki, Carbon Black, CrowdStrike, …) install and run the same way.

## Native rules vs. Sigma conversion vs. native EQL

Three layers, by design:

1. **Curated native KQL / SPL** (`detections/siem-edr/*.kql`, `*.spl`) — tuned for Sentinel/
   Defender and Splunk; paste-in ready (web UA signature, cloud-identity velocity, OODA burst).
2. **Sigma → anything** (`sigma-vulnerator-behavioral.yml` + sigma-cli) — convert to Splunk, KQL,
   Elastic EQL/ES\|QL/Lucene, QRadar, Loki, …
3. **Native EQL** (`detections/siem-edr/*.eql`) — adds what Sigma **cannot** express: multi-event
   **`sequence`** correlations. `eql-vulnerator-ooda-tool-sequence.eql` expresses the OODA
   multi-tool burst as recon → vuln-scan → fuzz/exploit from one host; `eql-vulnerator-web-to-shell.eql`
   is the single-event web→shell chain as a drop-in ECS-field rule.

## Verified in CI

Every push runs the `sigma-eql` job in `.github/workflows/validate.yml`, which parses every
`.eql` file with Elastic's `eql` library and converts each Sigma rule to **Splunk and Elastic
EQL** — so "written to be converted" is checked, not just claimed.
