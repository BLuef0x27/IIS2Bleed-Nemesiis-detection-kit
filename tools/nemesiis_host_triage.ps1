#requires -Version 3.0
<#
.SYNOPSIS
    Read-only compromise-assessment sweep for CVE-2026-142748 (NemesIIS) on a Windows/IIS host.

.DESCRIPTION
    Answers "were we exploited BEFORE we deployed detection/patched?" by hunting the forensic
    artifacts that persist on disk and in event logs after a NemesIIS exploitation event:

      1. Injected source left in the ASP.NET compilation cache (Temporary ASP.NET Files):
         generated .vb/.cs with Unicode-quote/U+2028 breakout chars or #ExternalSource lines
         pointing at the WinSxS aspnet_webadmin path.
      2. Recently written web shells in IIS site roots (.aspx/.ashx/.asmx/.asax with
         execution primitives).
      3. Historical ".NET" path-traversal errors in the Application event log
         ("Cannot use a leading .. to exit above the top directory").
      4. Past w3wp.exe -> shell/LOLBin spawns in the Sysmon operational log, if Sysmon ran.

    This script makes NO changes. It only reads. Findings are heuristic leads for a human to
    verify, NOT proof of compromise. Pair it with tools/iis_log_scan.py over your historical
    IIS logs (a marker hit that returned HTTP 2xx is the strongest "already hit" signal).

.PARAMETER Days
    How far back to look for recently-written files and events. Default 30. The vuln was
    reported to Microsoft 2026-12-02; consider -Days 45 or more for a thorough review.

.PARAMETER SiteRoots
    One or more web-root paths to scan for web shells. If omitted, the script tries IIS site
    physical paths (WebAdministration module) and falls back to C:\inetpub\wwwroot.

.PARAMETER JsonOut
    Optional path to also write the findings as JSON.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\nemesiis_host_triage.ps1 -Days 45 -JsonOut triage.json

.NOTES
    Read-only. Written and reviewed statically but NOT executed in CI (no Windows runner).
    Dry-run it on a non-production IIS host before trusting it in a live investigation.
#>

[CmdletBinding()]
param(
    [int]$Days = 30,
    [string[]]$SiteRoots,
    [string]$JsonOut
)

$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddDays(-[math]::Abs($Days))
$findings = New-Object System.Collections.ArrayList
function Add-Finding($category, $severity, $detail, $path) {
    [void]$findings.Add([pscustomobject]@{
        category = $category; severity = $severity; detail = $detail; path = $path
    })
}

$BREAKOUT = [regex]'[\u201C\u201D\u2028\uFF02]'
$EXTSRC   = [regex]'(?i)#ExternalSource.*(winsxs|aspnet_webadmin|default\.aspx)'
$SHELL    = [regex]'(?i)(eval\s*\(|Request\s*\[|Request\.(Item|Form|QueryString)|System\.Diagnostics\.Process|ProcessStartInfo|cmd\.exe|/c\s|Assembly\.Load|CreateObject\("WScript|BinaryWrite|Response\.Write\s*\(\s*Request)'

Write-Host "NemesIIS (CVE-2026-142748) host triage - READ ONLY" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME   Window: since $($since.ToString('yyyy-MM-dd'))   ($Days days)`n"

# --- 1. ASP.NET compilation cache -------------------------------------------------------
Write-Host "[1/4] Scanning ASP.NET Temporary Files for injected generated source..." -ForegroundColor White
$tempRoots = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
foreach ($root in $tempRoots) {
    Get-ChildItem -Path $root -Recurse -Include *.vb, *.cs -File |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        $text = Get-Content -Raw -LiteralPath $_.FullName
        if ($text -and ($BREAKOUT.IsMatch($text) -or $EXTSRC.IsMatch($text))) {
            Add-Finding 'aspnet_injected_source' 'critical' 'Generated source contains breakout chars or a WinSxS/#ExternalSource reference' $_.FullName
        }
    }
}
if (-not $tempRoots) { Write-Host "  (no Temporary ASP.NET Files dirs found)" -ForegroundColor DarkGray }

# --- 2. Web-shell hunt in site roots ----------------------------------------------------
Write-Host "[2/4] Scanning IIS site roots for recently-written web shells..." -ForegroundColor White
if (-not $SiteRoots) {
    $SiteRoots = @()
    if (Get-Module -ListAvailable WebAdministration) {
        Import-Module WebAdministration
        $SiteRoots += (Get-Website | ForEach-Object { $_.physicalPath }) |
                      ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }
    }
    if (-not $SiteRoots) { $SiteRoots = @("$env:SystemDrive\inetpub\wwwroot") }
}
foreach ($rootPath in ($SiteRoots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
    Get-ChildItem -Path $rootPath -Recurse -Include *.aspx, *.ashx, *.asmx, *.asax, *.aspx.cs, *.aspx.vb -File |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        $text = Get-Content -Raw -LiteralPath $_.FullName
        if ($text -and $SHELL.IsMatch($text)) {
            Add-Finding 'possible_webshell' 'high' "Recently written web file with execution primitives (LastWrite $($_.LastWriteTime.ToString('yyyy-MM-dd')))" $_.FullName
        }
    }
}

# --- 3. Historical .NET traversal errors ------------------------------------------------
Write-Host "[3/4] Searching Application event log for NemesIIS traversal errors..." -ForegroundColor White
$errs = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } |
        Where-Object { $_.Message -match 'Cannot use a leading \.\. to exit above the top directory' }
if ($errs) {
    Add-Finding 'dotnet_traversal_error' 'high' "$($errs.Count) '.. exit above top directory' error(s) in Application log (exploitation attempts)" 'EventLog:Application'
}

# --- 4. Past w3wp -> shell from Sysmon --------------------------------------------------
Write-Host "[4/4] Searching Sysmon for past w3wp.exe -> shell/LOLBin spawns..." -ForegroundColor White
$lolbin = 'cmd|powershell|pwsh|cscript|wscript|mshta|net|net1|whoami|ipconfig|certutil|bitsadmin|reg|schtasks|rundll32|curl|nltest'
$sys = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since } |
       Where-Object { $_.Message -match '(?im)ParentImage:.*\\w3wp\.exe' -and $_.Message -match "(?im)^Image:.*\\($lolbin)\.exe" }
if ($sys) {
    Add-Finding 'w3wp_child_process' 'critical' "$($sys.Count) past w3wp.exe -> shell/LOLBin spawn(s) in Sysmon (post-exploitation)" 'EventLog:Sysmon'
} elseif (-not (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational')) {
    Write-Host "  (Sysmon not installed - no historical process telemetry; rely on EDR if present)" -ForegroundColor DarkGray
}

# --- Report -----------------------------------------------------------------------------
Write-Host "`n==================== RESULTS ====================" -ForegroundColor Cyan
if ($findings.Count -eq 0) {
    Write-Host "No NemesIIS compromise artifacts found in the last $Days days." -ForegroundColor Green
    Write-Host "NOT a clean bill of health: also run tools/iis_log_scan.py over ALL historical IIS logs"
    Write-Host "(a marker hit returning HTTP 2xx is the strongest 'already exploited' signal), and check"
    Write-Host "persistence (new services, scheduled tasks, Run keys, local admins) manually."
} else {
    $findings | Sort-Object { @{critical=0;high=1;medium=2}[$_.severity] } |
        Format-Table severity, category, detail, path -AutoSize -Wrap
    Write-Host "LEADS to verify by hand - not proof. Isolate and investigate flagged hosts." -ForegroundColor Yellow
}
if ($JsonOut) {
    $findings | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 -FilePath $JsonOut
    Write-Host "`nJSON written to $JsonOut"
}
