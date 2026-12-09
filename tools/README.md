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

See [`../detections/CVE-2026-142748-IOCs.md`](../detections/CVE-2026-142748-IOCs.md) for the
fixed builds, per-OS KBs, and the full marker provenance.
