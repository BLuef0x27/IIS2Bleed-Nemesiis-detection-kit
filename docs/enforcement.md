# Enforcement — what is safe to block, and how to do it with SOAR

This kit covers three IIS CVEs. Unlike a behavioral agent kit, most of these signals
are **deterministic exploit artifacts**, so a larger share is safe to block inline —
and the ModSecurity rules already ship in blocking mode. Two things first:

1. **Patch is the primary enforcement.** These are CVEs with vendor fixes
   (NemesIIS/IIS2Bleed: Microsoft Dec 2026; path-equivalence: the 2026-12-10 OOB
   update). The signatures here are a **virtual-patch / compensating control** to hold
   the line while you roll patches and to catch attempts afterward — not a substitute.
2. **Visibility caveat.** HTTP/2 and HTTP/3 to `http.sys`, and HTTPS generally, encrypt
   the URI and headers, so a passive network sensor often **cannot see** the Range
   header or the request path. Put inline blocks on a **TLS-terminating WAF/proxy**, and
   lean on the **IIS-log correlation** (the Sigma/KQL/SPL/EQL in `detections/siem-edr/`)
   as the backstop where traffic is encrypted end-to-end.

| Bucket | Meaning | Default posture |
|---|---|---|
| **A — enforce now** | Deterministic exploit artifact, ~0 FP | Block inline (virtual-patch) |
| **B — enforce with scope/baseline** | The legacy-path gadgets; rare but not unique | Baseline, then block; monitor |
| **C — detect-only / patch-only** | No signature, a multi-event correlation, or post-exploitation | Patch + alert + SOAR; never a blind single-packet drop |

---

## 1. Bucket A — enforce now (virtual-patch)

Deterministic exploit artifacts. ModSecurity ships these `deny,status:403`; flip
Suricata `alert`→`drop` in IPS mode. Corroborated by VulnCheck (Snort/Suricata
sid 12705018/12705019) and Equixly.

| Signal | Rule(s) | CVE | Layer |
|---|---|---|---|
| **Unicode quote / line-separator breakout** in the URL path (U+201C/201D/2028, fullwidth U+FF02; raw, `%E2%80%…`, and `%u…` forms) | Suricata `9003001`, ModSec `990030` + `990035` | 2026-142748 NemesIIS | WAF / IPS |
| **WinSxS `aspnet_webadmin` path** requested over HTTP | Suricata `9003002`, ModSec `990031` | 2026-142748 | WAF / IPS |
| **Assembled exploit shape** (cookieless token **+** three-dot traversal **+** WinSxS/quote) | Suricata `9003006` (CRITICAL) | 2026-142748 | WAF / IPS |
| **8.3 short-name of a `.config` file** (`/WEB~1.CON`, web.config disclosure probe) | Suricata `9004001` (HIGH) | 2026-145705 IIS2Bleed | WAF / IPS |

None of these strings occurs in a legitimate request path; the assembled-exploit rule
is near-zero FP by construction. Safe to virtual-patch today.

---

## 2. Bucket B — enforce with a baseline

The legacy-path-normalization gadgets. Rare in normal traffic but not strictly unique
(odd clients, security scanners and some legacy apps emit traversal-ish paths). Run in
detect-only long enough to confirm zero legitimate hits, then promote.

| Signal | Rule(s) | Note |
|---|---|---|
| **Legacy three-dot (`/.../`) traversal segment** | Suricata `9003003`, ModSec `990032` | `LegacyNormalizePath` gadget; rare but a scanner can trip it. |
| **Backslash traversal `\..\` / `..?\`** | Suricata `9003005`, ModSec `990033` | Query/path-confusion gadget. |
| **Cookieless token + path/colon/backslash smuggling** | Suricata `9003004` | The token alone is benign (normal cookieless ASP.NET); the rule requires a smuggle follow-on, but baseline it anyway. |
| **Anomalous multipart `Range` (unsatisfiable + open-ended)** | Suricata `9004002` | IIS2Bleed trigger, but **visible only on decrypted traffic**; deploy at the TLS terminator. |

---

## 3. Bucket C — detect-only / patch-only

| Signal | Rule(s) | Why not a blind inline drop |
|---|---|---|
| **CVE-2026-105519 path-equivalence bypass** | `defender-cve-2026-105519-hunt.kql`, [`CVE-2026-105519-IOCs.md`](../detections/CVE-2026-105519-IOCs.md) | **No request-level IOCs have been published** — there is literally nothing to match, so there is nothing to block. Enforcement here is **patch the OOB update** + the behavioral backstop + hunting. The kit refuses to invent a signature. |
| **IIS2Bleed over-read correlation** (8.3 short-name **404** → **206** same client) | `eql-iis2bleed-overread.eql`, `sigma-iis2bleed.yml`, `sentinel-iis2bleed.kql`, `splunk-iis2bleed.spl` | This is a **multi-event correlation**, not a single-packet signature — it is the *strongest* IIS2Bleed detection, but it resolves over a sequence, so it belongs in the SIEM + SOAR, not an inline drop. SOAR can block the source IP once the correlation fires (see §4). |
| **NemesIIS post-exploitation** — `w3wp`→codegen/child process, autohunt worm spread, DCSync, Entra pivot | `eql-nemesiis-w3wp-codegen.eql`, `sentinel-nemesiis-{process,web,autohunt-worm,dcsync,entra-pivot}.kql`, `splunk-nemesiis-{process,web}.spl` | Host/identity behavioral. EDR can isolate on correlation; **DCSync / Entra privilege changes are destructive → human-approved**. Blocking a web IP does not undo a machineKey already stolen — see the note below. |

> **NemesIIS post-compromise:** a leaked `machineKey` enables ViewState RCE even after
> patching, so the enforcement for a *confirmed* NemesIIS hit includes **machine-key
> rotation**, not just an IP block. Blocking the source stops new attempts; it does not
> contain a key already exfiltrated.

---

## 4. SOAR — correlation, tiering, and the block action

The playbook and governance are the same across the BLuef0x27 kits: correlate before
blocking, tier the action (reversible auto, destructive human-approved), keep every
action reversible and audited. The kit's scheduled searches feed the trigger.

```
trigger   : an IIS-kit savedsearch / IIS-log correlation fires (e.g. the 404->206
            over-read, or an assembled-exploit WAF hit)
correlate : for Bucket B/C, require corroboration (the exploit artifact AND the
            IIS-log over-read, or AND a w3wp child-process event on the same host)
enrich    : allow-list check (scanners/CI, your own assessment host), asset exposure
decide    : tier by confidence x blast-radius
  |- reversible   -> AUTO:  block the source IP (TTL'd), tag, open incident
  |- destructive  -> HUMAN APPROVAL: machineKey rotation, disable an account,
                                     revoke an Entra credential, DCSync response
act       : block the attacker IP via the shared responder; raise the IR ticket
rollback  : TTL auto-expiry on every IP block
audit     : append-only record; submitter != approver on destructive actions
```

**The IP-block action** is implemented, vendor-neutral, in the shared responder
`response/block_ip.py` in the **artex-detection-kit** (same owner) — pfSense, Palo Alto
PAN-OS, Cloudflare, AWS WAF IPSet / Network ACL, with dry-run default, allow-list, TTL
auto-expiry and an append-only audit log. For a web-exploit CVE this is a good fit (the
attacker has a routable source IP at your edge); auto-fire only the **reversible, TTL'd
block**, and keep machineKey rotation / identity actions human-approved.

### Per-bucket SOAR treatment
| Bucket | SOAR role |
|---|---|
| **A** | Inline WAF/IPS drop already virtual-patches it. SOAR logs + cases, and can add a TTL'd IP block for repeat offenders. |
| **B** | SOAR confirms against a baseline / second signal, then auto-blocks the IP; cases a lone hit. |
| **C** | SOAR is the enforcer for the over-read correlation (block IP on the sequence) and routes post-exploitation (machineKey rotation, DCSync, Entra) to **human approval**. 105519 gets a **patch-status check**, not a block. |

Platforms: Splunk SOAR (fed by the kit's SPL), Microsoft Sentinel + Logic Apps (the
Defender/Entra actions for NemesIIS lateral movement), Cortex XSOAR, Google SecOps,
Tines/Torq, or Shuffle ($0, lab).

---

## 5. Promoting a rule from detect to block — checklist

1. **Patch first.** Virtual-patching buys time; it is not the fix.
2. Run Bucket-B rules in detect-only against production/replay until you see zero
   legitimate hits (include a scanner run and a legacy-client sample).
3. Put inline blocks on the **TLS terminator** — a passive sensor cannot see encrypted
   HTTP/2/3 URIs.
4. Route destructive / post-compromise actions (machineKey rotation, identity changes)
   through **SOAR with human approval**, never an unattended drop.
5. Ship every IP block with a TTL and alert on the block itself.

See also: the three `detections/CVE-*-IOCs.md` files for per-CVE provenance and
confidence, and `docs/CONVERTING.md` for turning the Sigma rules into your SIEM's
query language.
