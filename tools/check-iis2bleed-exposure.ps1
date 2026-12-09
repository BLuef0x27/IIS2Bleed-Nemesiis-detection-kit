#requires -Version 4.0
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Read-only exposure check for CVE-2026-145705 ("IIS2Bleed") on a Windows/IIS host.

.DESCRIPTION
    IIS2Bleed is an http.sys out-of-bounds read reachable only over HTTP/2 or HTTP/3. The
    web.config (machineKey) leak that turns it into RCE needs three IIS defaults plus one
    config item. This script reports, WITHOUT changing anything, whether this host meets them:

      1. HTTP/2 / HTTP/3 enablement (HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters).
      2. An 8.3 short name on web.config (via the file's ShortName), which the leak reads.
      3. An explicit <machineKey> in web.config (required for the ViewState RCE).
      4. runAllManagedModulesForAllRequests (if "true", the author's web.config read is blocked).
      5. Whether any of the fixing KBs are installed.

    All facts are DERIVED from Equixly's write-up; the KBs and affected list are theirs - verify
    on MSRC: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705

.PARAMETER SiteRoots
    Web-root paths to inspect. If omitted, enumerates IIS site/app/vdir physical paths.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\check-iis2bleed-exposure.ps1

.NOTES
    Read-only. Written and reviewed statically but NOT executed in CI (no Windows runner).
    Dry-run on a non-production host first.
#>

[CmdletBinding()]
param([string[]]$SiteRoots)

$ErrorActionPreference = 'SilentlyContinue'
function State([object]$v) { if ($null -eq $v) { 'ENABLED (default; not set)' } elseif ($v -eq 0) { 'disabled' } else { 'ENABLED' } }

Write-Host "IIS2Bleed (CVE-2026-145705) exposure check - READ ONLY" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME`n"

# --- 1. HTTP/2 and HTTP/3 ---------------------------------------------------------------
$hp = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$h2tls = (Get-ItemProperty -Path $hp -Name EnableHttp2Tls).EnableHttp2Tls
$h2clr = (Get-ItemProperty -Path $hp -Name EnableHttp2Cleartext).EnableHttp2Cleartext
$h3    = (Get-ItemProperty -Path $hp -Name EnableHttp3).EnableHttp3
Write-Host "[1] HTTP/2 TLS:       $(State $h2tls)"
Write-Host "    HTTP/2 Cleartext: $(State $h2clr)"
Write-Host "    HTTP/3:           $(State $h3)"
$h2or3 = (($null -eq $h2tls -or $h2tls -ne 0) -or ($null -eq $h2clr -or $h2clr -ne 0) -or ($null -eq $h3 -or $h3 -ne 0))

# --- 2-4. web.config: short name, machineKey, runAllManagedModules ----------------------
if (-not $SiteRoots) {
    $SiteRoots = @()
    if (Get-Module -ListAvailable WebAdministration) {
        Import-Module WebAdministration
        $SiteRoots += (Get-Website             | ForEach-Object { $_.physicalPath })
        $SiteRoots += (Get-WebApplication      | ForEach-Object { $_.physicalPath })
        $SiteRoots += (Get-WebVirtualDirectory | ForEach-Object { $_.physicalPath })
        $SiteRoots = $SiteRoots | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }
    }
    if (-not $SiteRoots) { $SiteRoots = @("$env:SystemDrive\inetpub\wwwroot") }
}
$fso = New-Object -ComObject Scripting.FileSystemObject
$shortName = $false; $machineKey = $false; $ramm = $false; $cfgCount = 0
Write-Host "`n[2-4] web.config inspection:"
foreach ($r in ($SiteRoots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
    Get-ChildItem -Path $r -Recurse -Filter web.config -File | ForEach-Object {
        $cfgCount++
        $sn = $null
        try { $sn = $fso.GetFile($_.FullName).ShortName } catch { $sn = $null }
        if ($sn -and $sn -match '~\d') { $shortName = $true; Write-Host "    8.3 short name '$sn' on $($_.FullName)" -ForegroundColor Yellow }
        $txt = Get-Content -Raw -LiteralPath $_.FullName
        if ($txt -match '(?is)<machineKey\b') {
            $machineKey = $true
            $explicit = ($txt -notmatch '(?i)AutoGenerate')
            Write-Host "    <machineKey> present$(if ($explicit) { ' (explicit key - RCE-relevant)' } else { ' (autogenerate)' }): $($_.FullName)" -ForegroundColor Yellow
        }
        if ($txt -match '(?i)runAllManagedModulesForAllRequests\s*=\s*"true"') { $ramm = $true }
    }
}
Write-Host "    web.config files examined: $cfgCount; runAllManagedModulesForAllRequests=true seen: $ramm"

# --- 5. Fixing KBs ----------------------------------------------------------------------
$kbs = 'KB5134635','KB5134633','KB5133464','KB5134640','KB5135566','KB5135659','KB5135564','KB5134642'
$hot = Get-HotFix | Where-Object { $kbs -contains $_.HotFixID }
Write-Host "`n[5] Fixing KBs installed (Equixly's list; verify the right one for your OS on MSRC):"
if ($hot) { $hot | Select-Object HotFixID, InstalledOn | Format-Table -AutoSize }
else { Write-Host "    (none of the listed KBs found via Get-HotFix - NOT conclusive; verify via MSRC)" -ForegroundColor Yellow }

# --- Verdict ----------------------------------------------------------------------------
Write-Host "`n==================== EXPOSURE ====================" -ForegroundColor Cyan
if (-not $h2or3) {
    Write-Host "HTTP/2 and HTTP/3 appear DISABLED - the over-read path is not reachable." -ForegroundColor Green
} else {
    Write-Host "HTTP/2 or HTTP/3 is ENABLED -> the info-disclosure over-read is reachable (unauth)." -ForegroundColor Red
    if ($shortName -and $machineKey -and -not $ramm) {
        Write-Host "AND web.config has an 8.3 short name AND an explicit <machineKey> AND runAllManagedModules is not true" -ForegroundColor Red
        Write-Host " -> the machineKey -> ViewState RCE chain's preconditions are ALL met. Patch now; rotate the machineKey." -ForegroundColor Red
    } else {
        Write-Host "RCE-chain preconditions NOT all met here (need 8.3 short name + explicit machineKey + runAllManagedModules!=true)," -ForegroundColor Yellow
        Write-Host "but the information-disclosure leak alone is still serious. Patch; if you can't, disable HTTP/2+HTTP/3." -ForegroundColor Yellow
    }
}
Write-Host "`nMitigations: see detections/CVE-2026-145705-IOCs.md. Patch is authoritative - MSRC:"
Write-Host "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705"
