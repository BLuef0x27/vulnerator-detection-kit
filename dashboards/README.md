# Dashboards

One-page detection overviews for both major SIEMs. Both show the headline signals in the
same order: the `VulneratorAI` identity User-Agent, the OODA web burst, cloud recon
velocity, and honeypot high/critical events.

The panel thresholds are deliberately kept **in sync with the detection rules** (CI checks
this): the OODA burst fires at `requests > 50`, and cloud recon velocity at `requests > 50`
with `distinct_identities > 10`. The Sentinel workbook header also states `UserAgents > 3`.

## Microsoft Sentinel

Import `sentinel/vulnerator-detection-workbook.json` via **Sentinel → Workbooks → New →
Advanced editor** (paste the JSON). Point the KQL at your own tables:

- the web panels use `W3CIISLog` — change to `AppGatewayAccessLog`, your WAF table, or a
  custom web log;
- the cloud panel uses `AWSCloudTrail`;
- the honeypot panel expects the event log ingested as a custom table
  (`VulneratorHoneypot_CL`) via the Azure Monitor Agent / Logs ingestion API.

Baseline each query over 7–30 days before promoting it to an analytics rule.

## Splunk

Import `splunk/vulnerator_detection_overview.xml` via **Splunk → Dashboards → Create New
→ Classic → Source** (paste the XML). Set the `index=web` / `index=aws` references to
match your estate. The cloud panel needs the Splunk Add-on for AWS
(`sourcetype=aws:cloudtrail`).

### Ingesting the honeypot log

Install `splunk/props.conf` (sourcetype `vulnerator:honeypot`, JSON KV, `ts` as the event
time) and add an `inputs.conf` monitor stanza for
`deception/honeypot/logs/events.jsonl`, as shown in the top of `props.conf`. The honeypot
panel and the Sentinel honeypot panel both filter to `severity` in `high`/`critical`, so a
`canary_reuse` or `lure_prompt_injection` hit surfaces immediately.
