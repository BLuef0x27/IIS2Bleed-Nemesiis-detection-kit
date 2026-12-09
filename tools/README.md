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

Each hit carries `status_2xx: true` when the request returned **HTTP 2xx**, and `summarize`
notes these. Use it only to **raise triage priority**, not to judge success: the injected
code controls `HttpContext.Response`, so a 2xx does not confirm success and a non-2xx does not
clear the host. Confirm *successful* exploitation on the host (`w3wp.exe → vbc.exe`, new
compile-cache assemblies), not from the status. For retrospective hunting, scan **all**
retained logs — see [`../hunting/COMPROMISE-ASSESSMENT.md`](../hunting/COMPROMISE-ASSESSMENT.md).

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

PowerShell, read-only, **requires elevation** (without it the event logs are unreadable and
the sweep would falsely report "nothing found"). A retrospective sweep for the artifacts that
persist after a NemesIIS exploitation event: `w3wp.exe → vbc.exe` compiles (status-independent
proof) and `w3wp.exe → shell/LOLBin` from Sysmon **and** Security 4688; compiled
`App_Web_*.dll`/`.compiled` assemblies written in the window (these persist even with
`debug="false"`, unlike generated source); injected source inside an `#ExternalSource` line
(only present when `debug="true"`); web shells across sites, applications **and** virtual
directories (requiring an execution primitive *and* request input); and historical `.NET`
traversal errors. It prints a per-check **coverage** summary so blind spots are explicit.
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
