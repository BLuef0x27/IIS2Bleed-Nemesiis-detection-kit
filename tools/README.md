# Tools

Incident-response helpers for CVE-2026-142748 (NemesIIS). Both are read-only.

## `iis_log_scan.py` — scan IIS logs for exploitation

Standard-library Python (3.8+), no dependencies. Parses IIS W3C extended logs and flags the
NemesIIS request-path markers, emitting one JSON line per hit tagged with the markers matched
and a severity (`critical` / `high` / `medium`). Run it against **your own** server logs for
triage after patching.

```sh
# scan one or many logs (globs allowed); JSONL hits to stdout, summary line to stderr
python3 -I iis_log_scan.py scan /var/log/iis/u_ex*.log > hits.jsonl
python3 -I iis_log_scan.py scan "C:\inetpub\logs\LogFiles\W3SVC1\*.log" > hits.jsonl

# read from stdin
Get-Content u_ex261209.log | python3 -I iis_log_scan.py scan -

# summarize the hits (by severity, marker, and source IP)
python3 -I iis_log_scan.py summarize hits.jsonl
```

Markers: `unicode_quote_breakout` (curly quotes / U+2028, encoded or raw — highest signal),
`winsxs_aspnet_webadmin` (the WinSxS target path), `three_dot_traversal` (`/.../`),
`cookieless_smuggle` (`(X(`/`(S(` token + `:`/traversal), `backslash_traversal` (`\..\`,
`..?\`), `long_path_bypass` (>259-char path + traversal). It decodes `%XX` and `%uXXXX`
before matching. A normal cookieless session token on its own is **not** flagged.

Each hit also carries `likely_successful: true` when the request returned **HTTP 2xx** — a
marker hit that returned 2xx probably *succeeded*, which is the key signal when you are
asking "were we already compromised?". `summarize` prints a banner if any such hit exists.
For retrospective hunting, scan **all** retained logs, not just recent ones — see
[`../hunting/COMPROMISE-ASSESSMENT.md`](../hunting/COMPROMISE-ASSESSMENT.md).

Run the tests:

```sh
python3 -I -m unittest discover -s tests -v
```

## `check-patch.ps1` — verify .NET Framework patch level

PowerShell, read-only, makes no changes. Reports the `System.Web.dll` FileVersion and
compares it to the fixed builds from the December 2026 update, and lists relevant installed
KBs. It is a best-effort indicator — **the MSRC advisory and the actual installed packages
are authoritative**. Run on each IIS host (and on Exchange / SharePoint, which share the
vulnerable code):

```powershell
powershell -ExecutionPolicy Bypass -File .\check-patch.ps1
```

## `nemesiis_host_triage.ps1` — "were we already hit?" host sweep

PowerShell, read-only. A retrospective compromise-assessment sweep for the artifacts that
persist after a NemesIIS exploitation event: injected generated source in the ASP.NET
compilation cache (the smoking gun), recently-written web shells in site roots, historical
`.NET` traversal errors in the Application log, and past `w3wp.exe → shell` spawns in Sysmon.
Findings are leads for a human to verify, not proof.

```powershell
# look back 45 days (vuln reported to MS 2026-12-02); also write JSON
powershell -ExecutionPolicy Bypass -File .\nemesiis_host_triage.ps1 -Days 45 -JsonOut triage.json
# scan specific web roots instead of auto-detected IIS sites:
powershell -ExecutionPolicy Bypass -File .\nemesiis_host_triage.ps1 -SiteRoots "D:\sites\app1","D:\sites\app2"
```

Run it on IIS **and on Exchange / SharePoint** hosts. Full workflow:
[`../hunting/COMPROMISE-ASSESSMENT.md`](../hunting/COMPROMISE-ASSESSMENT.md).

See [`../detections/CVE-2026-142748-IOCs.md`](../detections/CVE-2026-142748-IOCs.md) for the
fixed builds, per-OS KBs, and the full marker provenance.
