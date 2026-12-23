#!/usr/bin/env python3
"""
nemesiis-detection-kit - IIS log scanner for NemesIIS (CVE-2026-142748) and
IIS2Bleed (CVE-2026-145705).

Scans IIS W3C extended logs (or any text with URL-looking tokens) and emits one JSON line
per hit, tagged with the markers matched, the CVE(s) they map to, and a severity. It covers:
  * CVE-2026-142748 (NemesIIS ASP.NET RCE) - the request-path artifacts (curly-quote codegen
    breakout, WinSxS/aspnet_webadmin target, three-dot traversal, cookieless-token smuggling).
  * CVE-2026-145705 (IIS2Bleed http.sys over-read) - the log-observable chain: an 8.3
    short-name web.config probe (staging 404) and a 206 partial-read from the same client
    (the triggering HTTP/2-3 Range header is TLS-encrypted and never reaches IIS logs).
CVE-2026-105519 (IIS path-equivalence RCE) is deliberately NOT covered here: per
../detections/CVE-2026-105519-IOCs.md no vendor has published request-level markers, and the
kit does not ship fabricated ones - patch and the Defender behavioral hunt are the controls.

Standard-library only; read-only; no network.

Run it against YOUR OWN server logs for incident triage after the Dec 2026 patch:

    python3 -I iis_log_scan.py scan C:\\inetpub\\logs\\LogFiles\\W3SVC1\\*.log
    python3 -I iis_log_scan.py scan /var/log/iis/u_ex*.log > hits.jsonl
    python3 -I iis_log_scan.py summarize hits.jsonl

Markers and provenance: ../detections/CVE-2026-142748-IOCs.md.
"""

from __future__ import annotations

import glob
import json
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import unquote

# Breakout characters (the VB.NET codegen injection): curly quotes + line separator.
RAW_BREAKOUT_CHARS = "\u201c\u201d\u2028\uff02"
ENCODED_BREAKOUT_RE = re.compile(r"%E2%80%(?:9C|9D|A8)|%u(?:201C|201D|2028)|%uFF02", re.I)
TARGET_RE = re.compile(r"winsxs|aspnet_webadmin", re.I)
# CVE-2026-145705 "IIS2Bleed": the HTTP/2-3 Range header that triggers the http.sys over-read is
# TLS-encrypted and never reaches IIS logs. The log-observable chain (Elastic/Equixly) is a request
# for web.config via its 8.3 short name (staging 404, sc-win32-status 0) then a 206 partial-read to
# the same client (sc-win32-status 998). The short-name config probe alone is high-confidence.
SHORTNAME_CONFIG_RE = re.compile(r"~\d+\.(?:con(?:fig)?|asp|txt|xml|dll)\b", re.I)
THREEDOT_RE = re.compile(r"/\.{3,}(?:/|%|\\|$)")
COOKIELESS_SMUGGLE_RE = re.compile(
    r"/\((?:X|S|F|A|C|D)\([^)]*\)\)/(?::|\.{3}|[^ ?]*(?:\.\.\?|\\\.\.))", re.I)
BACKSLASH_TRAVERSAL_RE = re.compile(r"\.\.\?\\|\\\.\.\\")
COOKIELESS_TOKEN_RE = re.compile(r"/\((?:X|S|F|A|C|D)\([^)]*\)\)/", re.I)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Marker -> CVE attribution. NemesIIS (142748) request artifacts and the IIS2Bleed (145705)
# over-read chain. CVE-2026-105519 (IIS path-equivalence RCE) is intentionally absent: per
# detections/CVE-2026-105519-IOCs.md, Microsoft and the public write-ups have published NO
# request-level markers, so this scanner claims none for it (patch is the control there).
MARKER_CVE = {
    "unicode_quote_breakout": "CVE-2026-142748",
    "winsxs_aspnet_webadmin": "CVE-2026-142748",
    "three_dot_traversal": "CVE-2026-142748",
    "cookieless_smuggle": "CVE-2026-142748",
    "backslash_traversal": "CVE-2026-142748",
    "long_path_bypass": "CVE-2026-142748",
    "iis2bleed_shortname_config": "CVE-2026-145705",
    "iis2bleed_overread_chain": "CVE-2026-145705",
}


def cves_for(markers: list[str]) -> list[str]:
    return sorted({MARKER_CVE[m] for m in markers if m in MARKER_CVE})


def is_2xx(status: str) -> bool:
    """True if the HTTP status is 2xx. A 2xx response does NOT confirm the exploit succeeded:
    injected code controls HttpContext.Current.Response and can return any status, and a
    non-2xx response does NOT clear the host. 2xx only RAISES triage priority. See
    ../hunting/COMPROMISE-ASSESSMENT.md."""
    return bool(re.match(r"2\d\d$", (status or "").strip()))


def decode(uri: str) -> str:
    """URL-decode %uXXXX escapes then standard %XX (UTF-8). Best-effort, never raises."""
    def _u(m: "re.Match[str]") -> str:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)
    text = re.sub(r"%u([0-9A-Fa-f]{4})", _u, uri)
    try:
        return unquote(text, errors="replace")
    except Exception:
        return text


def classify(uri: str) -> tuple[list[str], str]:
    """Return (markers, severity) for a request URI (raw, as logged)."""
    raw = uri
    dec = decode(uri)
    both = raw + "\n" + dec
    markers: list[str] = []

    breakout = bool(ENCODED_BREAKOUT_RE.search(raw)) or any(c in dec for c in RAW_BREAKOUT_CHARS)
    if breakout:
        markers.append("unicode_quote_breakout")
    if TARGET_RE.search(both):
        markers.append("winsxs_aspnet_webadmin")
    threedot = bool(THREEDOT_RE.search(dec)) or "/..." in dec
    if threedot:
        markers.append("three_dot_traversal")
    cookieless = bool(COOKIELESS_SMUGGLE_RE.search(dec))
    if cookieless:
        markers.append("cookieless_smuggle")
    backslash = bool(BACKSLASH_TRAVERSAL_RE.search(dec))
    if backslash:
        markers.append("backslash_traversal")
    longpath = len(raw) > 259 and (threedot or backslash or bool(COOKIELESS_TOKEN_RE.search(dec)))
    if longpath:
        markers.append("long_path_bypass")

    # CVE-2026-145705 IIS2Bleed: 8.3 short-name probe of web.config & friends (high-confidence alone;
    # pair with the 404->206 over-read correlation emitted by scan()).
    shortname = bool(SHORTNAME_CONFIG_RE.search(both))
    if shortname:
        markers.append("iis2bleed_shortname_config")

    if not markers:
        severity = "info"
    elif breakout or "winsxs_aspnet_webadmin" in markers or (cookieless and threedot):
        severity = "critical"
    elif threedot or cookieless or backslash:
        severity = "high"
    elif shortname:
        severity = "high"
    else:
        severity = "medium"
    return markers, severity


class W3CParser:
    """Incremental IIS W3C extended-log parser; tracks the current #Fields header."""

    def __init__(self) -> None:
        self.fields: list[str] = []

    def parse(self, line: str) -> dict | None:
        line = line.rstrip("\r\n")
        if not line:
            return None
        if line.startswith("#"):
            if line[1:].lower().startswith("fields:"):
                self.fields = line.split(":", 1)[1].split()
            return None
        parts = line.split(" ")
        row: dict = {}
        if self.fields and len(parts) >= len(self.fields):
            row = dict(zip(self.fields, parts))
        # Build the request URI from W3C fields when present, else recover a token.
        stem = row.get("cs-uri-stem", "")
        query = row.get("cs-uri-query", "")
        if stem:
            uri = stem if query in ("", "-") else f"{stem}?{query}"
        else:
            m = re.search(r"\s(/\S*)", line)
            uri = m.group(1) if m else ""
        if not uri:
            return None
        return {
            "date": row.get("date", ""),
            "time": row.get("time", ""),
            "c_ip": row.get("c-ip", row.get("c-ip(x-forwarded-for)", "")),
            "method": row.get("cs-method", ""),
            "status": row.get("sc-status", ""),
            "win32": row.get("sc-win32-status", ""),
            "user_agent": row.get("cs(User-Agent)", ""),
            "uri": uri,
        }


def clip(s: str, n: int = 2048) -> str:
    return s if len(s) <= n else s[:n] + "...[truncated]"


def scan(paths: list[str]) -> int:
    files: list[str] = []
    for p in paths:
        files.extend(glob.glob(p)) if any(c in p for c in "*?[") else files.append(p)
    hits = 0
    # CVE-2026-145705 over-read chain, tracked per client across ALL rows (a 206 line carries no
    # URI marker of its own, so it must be seen outside the marker-hit path).
    bleed: dict = defaultdict(lambda: {"short404": False, "read206": False, "uri": "", "date": "", "time": ""})
    for path in files:
        parser = W3CParser()
        stream = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
        try:
            for n, line in enumerate(stream, 1):
                row = parser.parse(line)
                if row is None:
                    continue
                _track_bleed(bleed, row)
                markers, severity = classify(row["uri"])
                if not markers:
                    continue
                hits += 1
                event = {
                    "source_file": path,
                    "line": n,
                    "date": row["date"],
                    "time": row["time"],
                    "c_ip": row["c_ip"],
                    "method": row["method"],
                    "status": row["status"],
                    "user_agent": clip(row["user_agent"], 256),
                    "uri": clip(row["uri"]),
                    "markers": markers,
                    "cves": cves_for(markers),
                    "severity": severity,
                    "status_2xx": is_2xx(row["status"]),
                }
                print(json.dumps(event, ensure_ascii=False, separators=(",", ":")))
        finally:
            if stream is not sys.stdin:
                stream.close()
    # Emit the IIS2Bleed over-read chain: a short-name web.config 404 and a 206 from one client.
    for ip, b in bleed.items():
        if b["short404"] and b["read206"]:
            hits += 1
            markers = ["iis2bleed_overread_chain"]
            event = {
                "source_file": "(correlation)",
                "line": 0,
                "date": b["date"],
                "time": b["time"],
                "c_ip": ip,
                "method": "",
                "status": "404+206",
                "user_agent": "",
                "uri": clip(b["uri"]),
                "markers": markers,
                "cves": cves_for(markers),
                "severity": "critical",
                "status_2xx": False,
            }
            print(json.dumps(event, ensure_ascii=False, separators=(",", ":")))
    print(f"# scanned {len(files)} file(s), {hits} hit(s)", file=sys.stderr)
    return 0


def _track_bleed(bleed: dict, row: dict) -> None:
    """Update per-client IIS2Bleed state. Short-name web.config 404 (win32 0 if logged) then a
    206 (win32 998 if logged) from the same client is the http.sys over-read chain."""
    st = (row.get("status") or "").strip()
    win32 = (row.get("win32") or "").strip()
    ip = row.get("c_ip", "")
    if st == "404" and SHORTNAME_CONFIG_RE.search(decode(row.get("uri", ""))) and win32 in ("", "0"):
        b = bleed[ip]
        b["short404"] = True
        b["uri"] = row.get("uri", "")
        b["date"] = row.get("date", "")
        b["time"] = row.get("time", "")
    elif st == "206" and win32 in ("", "998"):
        bleed[ip]["read206"] = True


def summarize(path: str) -> int:
    with open(path, encoding="utf-8") as fh:
        events = [json.loads(ln) for ln in fh if ln.strip() and not ln.startswith("#")]
    if not events:
        print("no events")
        return 0
    sev = Counter(e["severity"] for e in events)
    markers = Counter(m for e in events for m in e["markers"])
    srcs = Counter(e["c_ip"] for e in events)
    s2xx = [e for e in events if e.get("status_2xx")]
    print(f"events: {len(events)}")
    if s2xx:
        print(f"*** {len(s2xx)} hit(s) returned HTTP 2xx - raise triage priority. NOTE: 2xx does NOT confirm success (payload controls the status) and non-2xx does NOT clear a host ***")
    print("by severity: " + ", ".join(f"{k}={sev[k]}" for k in sorted(sev, key=SEVERITY_RANK.get, reverse=True)))
    cve = Counter(c for e in events for c in e.get("cves", []))
    if cve:
        print("by CVE: " + ", ".join(f"{k}={cve[k]}" for k, _ in cve.most_common()))
    print("by marker:")
    for marker, n in markers.most_common():
        print(f"  {marker:26} {n}")
    print("top source IPs:")
    for ip, n in srcs.most_common(10):
        print(f"  {ip or '(unknown)':20} {n}")
    worst = [e for e in events if e["severity"] in ("critical", "high")]
    if worst:
        print("critical/high hits:")
        for e in worst[-25:]:
            print(f"  {e['date']} {e['time']}  {e['severity']:8} {e['c_ip']:15} {','.join(e['markers'])}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in ("scan", "summarize"):
        sys.stderr.write(__doc__ or "")
        return 2
    if argv[1] == "scan":
        if len(argv) < 3:
            sys.stderr.write("usage: iis_log_scan.py scan <logfile|glob|-> ...\n")
            return 2
        return scan(argv[2:])
    return summarize(argv[2])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
