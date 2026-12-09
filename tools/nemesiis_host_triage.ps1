#requires -Version 4.0
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Read-only compromise-assessment sweep for CVE-2026-142748 (NemesIIS) on a Windows/IIS host.

.DESCRIPTION
    Answers "were we exploited BEFORE we deployed detection/patched?" by hunting the forensic
    artifacts that persist on disk and in event logs after a NemesIIS exploitation event:

      1. ASP.NET compilation cache (Temporary ASP.NET Files):
         a) generated .vb/.cs with a breakout char INSIDE an #ExternalSource line, or an
            #ExternalSource pointing at the WinSxS aspnet_webadmin path. Generated SOURCE is
            retained only when ASP.NET debug="true"; on a default (debug="false") host it is
            removed after compile - so also:
         b) App_Web_*.dll / *.compiled assemblies written inside the window (these persist).
      2. Recently written web shells in IIS site roots, applications AND virtual directories
         (.aspx/.ashx/.asmx/.asax) that contain an execution primitive AND request input.
      3. Historical ".NET" path-traversal errors in the Application event log
         ("Cannot use a leading .. to exit above the top directory").
      4. Past w3wp.exe -> vbc.exe (the VB compile = status-independent proof of a NemesIIS
         compile) and w3wp.exe -> shell/LOLBin, from Sysmon (Id 1) and/or Security 4688.

    Requires elevation: without it the event logs are unreadable and the sweep would report a
    false "nothing found". It makes NO changes - it only reads. Findings are heuristic leads
    for a human to verify, NOT proof. A per-check COVERAGE summary states what was and was not
    examined. Pair it with tools/iis_log_scan.py over ALL historical IIS logs; do NOT use the
    HTTP status to judge success (the injected code controls the response).

.PARAMETER Days
    How far back to look for recently-written files and events. Default 30. The vuln was
    reported to Microsoft 2026-12-02; consider -Days 45 or more for a thorough review.

.PARAMETER SiteRoots
    Web-root paths to scan for web shells. If omitted, the script enumerates IIS site,
    application and virtual-directory physical paths and falls back to C:\inetpub\wwwroot.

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
$coverage = New-Object System.Collections.ArrayList
function Add-Finding($category, $severity, $detail, $path) {
    [void]$findings.Add([pscustomobject]@{
        category = $category; severity = $severity; detail = $detail; path = $path
    })
}
function Add-Coverage($item) { [void]$coverage.Add($item); Write-Host "    - $item" -ForegroundColor DarkGray }

# Breakout chars (curly quotes, line/paragraph separators, fullwidth quote).
$BREAKOUT = [regex]'[\u201C\u201D\u2028\u2029\uFF02]'
# Web-shell heuristic: an execution primitive AND request-derived input must BOTH be present.
$EXEC  = [regex]'(?i)Process\.Start|ProcessStartInfo|Assembly\.Load|\beval\s*\(|cmd\.exe|/c\s|CreateObject\(\s*["'']WScript'
$INPUT = [regex]'(?i)Request\s*(\[|\.(Item|Form|QueryString|Params)|\.Files)'

Write-Host "NemesIIS (CVE-2026-142748) host triage - READ ONLY (elevated)" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME   Window: since $($since.ToString('yyyy-MM-dd'))   ($Days days)`n"

# --- 1. ASP.NET compilation cache -------------------------------------------------------
Write-Host "[1/4] ASP.NET Temporary Files: injected source (debug=true) + compiled assemblies..." -ForegroundColor White
$tempRoots = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
if (-not $tempRoots) { Add-Coverage "Temporary ASP.NET Files: no directories present" }
foreach ($root in $tempRoots) {
    Add-Coverage "scanned $root"
    # (a) injected generated source - only present when debug='true'
    Get-ChildItem -Path $root -Recurse -Include *.vb, *.cs -File |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        foreach ($line in ([System.IO.File]::ReadAllLines($_.FullName))) {
            if ($line -match '(?i)#ExternalSource' -and
                ($BREAKOUT.IsMatch($line) -or $line -match '(?i)winsxs|aspnet_webadmin')) {
                Add-Finding 'aspnet_injected_source' 'critical' 'Generated source has a breakout char or WinSxS target inside an #ExternalSource line' $_.FullName
                break
            }
        }
    }
    # (b) compiled assemblies written in the window - persist even with debug='false'
    Get-ChildItem -Path $root -Recurse -Include App_Web_*.dll, *.compiled -File |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        Add-Finding 'aspnet_compiled_in_window' 'medium' "Compiled page assembly written $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) - correlate with request logs and w3wp->vbc.exe; benign deployments also write these" $_.FullName
    }
}

# --- 2. Web-shell hunt across sites, applications and virtual directories ----------------
Write-Host "[2/4] IIS site/app/vdir roots: recently-written web shells..." -ForegroundColor White
if (-not $SiteRoots) {
    $SiteRoots = @()
    if (Get-Module -ListAvailable WebAdministration) {
        Import-Module WebAdministration
        $SiteRoots += (Get-Website          | ForEach-Object { $_.physicalPath })
        $SiteRoots += (Get-WebApplication    | ForEach-Object { $_.physicalPath })
        $SiteRoots += (Get-WebVirtualDirectory | ForEach-Object { $_.physicalPath })
        $SiteRoots = $SiteRoots | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }
    } else {
        Add-Coverage "WebAdministration module absent - falling back to default inetpub root"
    }
    if (-not $SiteRoots) { $SiteRoots = @("$env:SystemDrive\inetpub\wwwroot") }
}
foreach ($rootPath in ($SiteRoots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
    Add-Coverage "scanned web root $rootPath"
    Get-ChildItem -Path $rootPath -Recurse -Include *.aspx, *.ashx, *.asmx, *.asax, *.aspx.cs, *.aspx.vb -File |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        $text = Get-Content -Raw -LiteralPath $_.FullName
        if ($text -and $EXEC.IsMatch($text) -and $INPUT.IsMatch($text)) {
            Add-Finding 'possible_webshell' 'high' "Recently written web file with an execution primitive AND request input (LastWrite $($_.LastWriteTime.ToString('yyyy-MM-dd')))" $_.FullName
        }
    }
}

# --- 3. Historical .NET traversal errors ------------------------------------------------
Write-Host "[3/4] Application event log: NemesIIS traversal errors..." -ForegroundColor White
try {
    $errs = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -ErrorAction Stop |
            Where-Object { $_.Message -match 'Cannot use a leading \.\. to exit above the top directory' }
    Add-Coverage "Application log: read ($(@($errs).Count) matching)"
    if ($errs) {
        Add-Finding 'dotnet_traversal_error' 'high' "$(@($errs).Count) '.. exit above top directory' error(s) in Application log (exploitation attempts; status-independent)" 'EventLog:Application'
    }
} catch { Add-Coverage "Application log: NOT read ($($_.Exception.Message))" }

# --- 4. Past w3wp -> vbc.exe (compile) and w3wp -> shell/LOLBin --------------------------
Write-Host "[4/4] Process telemetry: w3wp.exe -> vbc.exe (compile) and -> shell/LOLBin..." -ForegroundColor White
$lolbin = 'cmd|powershell|pwsh|cscript|wscript|mshta|net|net1|whoami|hostname|ipconfig|certutil|bitsadmin|reg|schtasks|rundll32|curl|nltest|tasklist|netstat|route'
# Sysmon process-create (Id 1)
try {
    $sysAll = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since } -ErrorAction Stop
    Add-Coverage "Sysmon Operational: read ($(@($sysAll).Count) process-create events)"
    $vbc = $sysAll | Where-Object { $_.Message -match '(?im)ParentImage:.*\\w3wp\.exe' -and $_.Message -match '(?im)^Image:.*\\vbc\.exe' }
    if ($vbc) { Add-Finding 'w3wp_spawned_vbc' 'critical' "$(@($vbc).Count) w3wp.exe -> vbc.exe compile(s) in Sysmon - status-independent sign of a NemesIIS compile" 'EventLog:Sysmon' }
    $sh = $sysAll | Where-Object { $_.Message -match '(?im)ParentImage:.*\\w3wp\.exe' -and $_.Message -match "(?im)^Image:.*\\($lolbin)\.exe" }
    if ($sh) { Add-Finding 'w3wp_child_process' 'critical' "$(@($sh).Count) w3wp.exe -> shell/LOLBin spawn(s) in Sysmon (post-exploitation)" 'EventLog:Sysmon' }
} catch {
    if (-not (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational')) { Add-Coverage "Sysmon: not installed" }
    else { Add-Coverage "Sysmon Operational: NOT read ($($_.Exception.Message))" }
}
# Security 4688 (process creation) - fallback when command-line/process auditing is on
try {
    $sec = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -ErrorAction Stop |
           Where-Object { $_.Message -match '(?im)Creator Process Name:.*\\w3wp\.exe' }
    Add-Coverage "Security 4688: read ($(@($sec).Count) w3wp child process events)"
    $secVbc = $sec | Where-Object { $_.Message -match '(?im)New Process Name:.*\\vbc\.exe' }
    if ($secVbc) { Add-Finding 'w3wp_spawned_vbc' 'critical' "$(@($secVbc).Count) w3wp.exe -> vbc.exe in Security 4688" 'EventLog:Security' }
    $secSh = $sec | Where-Object { $_.Message -match "(?im)New Process Name:.*\\($lolbin)\.exe" }
    if ($secSh) { Add-Finding 'w3wp_child_process' 'critical' "$(@($secSh).Count) w3wp.exe -> shell/LOLBin in Security 4688" 'EventLog:Security' }
} catch { Add-Coverage "Security 4688: NOT read (needs process-creation auditing; $($_.Exception.Message))" }

# --- Report -----------------------------------------------------------------------------
Write-Host "`n==================== RESULTS ====================" -ForegroundColor Cyan
if ($findings.Count -eq 0) {
    Write-Host "No NemesIIS compromise artifacts found in the last $Days days." -ForegroundColor Green
    Write-Host "NOT a clean bill of health. Also run tools/iis_log_scan.py over ALL historical IIS logs,"
    Write-Host "and check persistence (services, scheduled tasks, Run keys, local admins) manually. A"
    Write-Host "status-independent compile sign is w3wp.exe -> vbc.exe; absence of generated SOURCE only"
    Write-Host "means debug was off, not that nothing compiled. Review the COVERAGE below for blind spots."
} else {
    $findings | Sort-Object { @{critical = 0; high = 1; medium = 2 }[$_.severity] } |
        Format-Table severity, category, detail, path -AutoSize -Wrap
    Write-Host "LEADS to verify by hand - not proof. Isolate and investigate flagged hosts." -ForegroundColor Yellow
}
Write-Host "`n-------------------- COVERAGE --------------------" -ForegroundColor Cyan
if ($coverage.Count -eq 0) { Write-Host "  (no coverage notes)" } else { $coverage | ForEach-Object { Write-Host "  $_" } }

if ($JsonOut) {
    [pscustomobject]@{ host = $env:COMPUTERNAME; sinceUtc = $since.ToUniversalTime(); findings = $findings; coverage = $coverage } |
        ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 -FilePath $JsonOut
    Write-Host "`nJSON written to $JsonOut"
}
