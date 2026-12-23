# Converting the Sigma rules (and where native EQL fits)

The kit's Sigma rules in `detections/siem-edr/sigma-*.yml`
(`sigma-nemesiis-exploit.yml`, `sigma-iis2bleed.yml`) are **vendor-neutral and written to be
converted** to your SIEM/EDR query language with
**[sigma-cli](https://github.com/SigmaHQ/sigma-cli)** (the pySigma toolchain). You are not limited
to the KQL and SPL this repo ships — one Sigma rule targets *any* supported backend.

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

Pass a field-mapping **pipeline** (`-p sysmon` maps to Sysmon / Elastic ECS field names):

| Target platform | Command | Produces |
|---|---|---|
| Splunk | `sigma convert -t splunk -p sysmon detections/siem-edr/sigma-nemesiis-exploit.yml` | SPL |
| Microsoft Sentinel / Defender XDR | `sigma convert -t microsoft_xdr detections/siem-edr/sigma-iis2bleed.yml` | KQL |
| **Elastic EQL** | `sigma convert -t eql -p sysmon detections/siem-edr/sigma-iis2bleed.yml` | EQL |
| **Elastic ES\|QL** | `sigma convert -t esql -p sysmon detections/siem-edr/sigma-iis2bleed.yml` | ES\|QL |
| Elastic Lucene / KQL-DSL | `sigma convert -t lucene -p sysmon detections/siem-edr/sigma-iis2bleed.yml` | Lucene |
| ElastAlert | `sigma convert -t elastalert -p sysmon detections/siem-edr/sigma-iis2bleed.yml` | ElastAlert YAML |

Other pySigma backends (QRadar, Loki/Grafana, Carbon Black, CrowdStrike, …) install and run the
same way — `pip install pysigma-backend-<name>`, then `sigma convert -t <name> …`.

## Native rules vs. Sigma conversion vs. native EQL

Three layers, by design:

1. **Curated native KQL / SPL** (`detections/siem-edr/*.kql`, `*.spl`) — tuned for Sentinel/
   Defender and Splunk; paste-in ready.
2. **Sigma → anything** (`sigma-*.yml` + sigma-cli) — the portability layer. One rule converts to
   **Splunk, KQL, Elastic EQL/ES\|QL/Lucene, QRadar, Loki, …**, so Elastic shops are covered even
   where this repo ships no native Elastic file.
3. **Native EQL** (`detections/siem-edr/*.eql`) — adds what Sigma **cannot** express: multi-event
   **`sequence`** correlations. Sigma matches single events; the IIS2Bleed over-read chain —
   *a short-name `web.config` 404 **then** a 206 partial-read from the same client*
   (`eql-iis2bleed-overread.eql`) — needs a native EQL `sequence`. The NemesIIS execution signal
   (`eql-nemesiis-w3wp-codegen.eql`, `w3wp.exe` -> `vbc.exe`/shell) is also here as a drop-in
   ECS-field rule for Elastic users.

> Note on CVE-2026-105519 (IIS path-equivalence RCE): no vendor has published request-level
> markers (see `detections/CVE-2026-105519-IOCs.md`), so there is no Sigma/EQL request rule for
> it here — patch and the Defender behavioral hunt are the controls.

## Verified in CI

Every push runs the `sigma-eql` job in `.github/workflows/validate.yml`, which parses every
`.eql` file with Elastic's `eql` library and converts each Sigma rule to **Splunk and Elastic
EQL** — so "written to be converted" is checked, not just claimed.
