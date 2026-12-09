# Dashboards

One-page detection overviews for both major SIEMs, covering CVE-2026-142748 (NemesIIS) in
the same order: exploit markers in IIS web logs, the post-exploitation `w3wp.exe` process
chain, and hits from the `iis_log_scan.py` tool.

## Microsoft Sentinel

Import `sentinel/nemesiis-detection-workbook.json` via **Sentinel → Workbooks → New →
Advanced editor**. Point the KQL at your own tables:
- web panel → `W3CIISLog` (or App Gateway / WAF table);
- process panel → `DeviceProcessEvents` (Defender for Endpoint);
- scanner panel → a custom table `NemesIISScan_CL` holding the tool's JSONL output (ingest
  via the Logs ingestion API / AMA).

## Splunk

Import `splunk/nemesiis_detection_overview.xml` via **Dashboards → Create New → Classic →
Source**. Set `index=iis` and the Sysmon sourcetype to match your estate. Install
`splunk/props.conf` (sourcetype `nemesiis:iis-scan`) and add an `inputs.conf` monitor for
the scanner's `hits.jsonl` to light up the scanner panel.

Both dashboards filter the scanner panel to `severity` in `critical`/`high`, so a
`unicode_quote_breakout` or `winsxs_aspnet_webadmin` hit surfaces immediately.
