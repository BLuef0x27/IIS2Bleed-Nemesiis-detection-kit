#requires -Version 3.0
<#
.SYNOPSIS
    Read-only check for CVE-2026-142748 (NemesIIS) patch status on a Windows/IIS host.

.DESCRIPTION
    Reports the installed .NET Framework version(s) and the FileVersion of the vulnerable
    System.Web.dll, and compares them to the fixed builds from the December 2026 update.
    This script makes NO changes. It is a best-effort indicator only: ALWAYS confirm against
    the MSRC advisory for your exact OS and the actually-installed KB packages.

    Fixed builds (per detections/CVE-2026-142748-IOCs.md):
      .NET 4.6.2 - 4.7.2 : System.Web 4.7.4152.0+
      .NET 4.8           : System.Web 4.8.4813.0+
      .NET 4.8.1         : System.Web 4.8.9366.0+
      .NET 3.5           : System.Web 2.0.50727.8990 / .9077 / .9192+  (OS-dependent)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\check-patch.ps1

.NOTES
    Written and reviewed statically but NOT executed in CI (no Windows runner). Dry-run it on
    a non-production host before trusting it in an incident.
#>

[CmdletBinding()]
param()

function Get-SystemWebVersions {
    $roots = @(
        "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
        "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
        "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
        "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
    )
    foreach ($p in $roots) {
        if (Test-Path $p) {
            $v = (Get-Item $p).VersionInfo.FileVersion
            [pscustomobject]@{ Path = $p; FileVersion = $v }
        }
    }
}

function Test-Fixed {
    param([string]$FileVersion)
    if (-not $FileVersion) { return 'unknown' }
    # Normalize "4.8.4813.0 built by: ..." to the dotted quad.
    $m = [regex]::Match($FileVersion, '^\s*(\d+)\.(\d+)\.(\d+)\.(\d+)')
    if (-not $m.Success) { return 'unknown' }
    $maj = [int]$m.Groups[1].Value; $min = [int]$m.Groups[2].Value; $bld = [int]$m.Groups[3].Value
    if ($maj -eq 2) {
        # .NET 3.5 family (2.0.50727.x) - OS-dependent floor; use the lowest fixed build.
        if ($bld -ge 8990) { return 'LIKELY PATCHED (verify OS-specific 3.5 build/KB)' } else { return 'POTENTIALLY VULNERABLE' }
    }
    if ($maj -eq 4) {
        if ($min -le 7) { if ($bld -ge 4152) { return 'LIKELY PATCHED' } else { return 'POTENTIALLY VULNERABLE' } }
        if ($min -eq 8) {
            # 4.8 vs 4.8.1 cannot be told apart from System.Web build alone; report both floors.
            if ($bld -ge 9366) { return 'LIKELY PATCHED (4.8.1 floor met)' }
            elseif ($bld -ge 4813) { return 'PATCHED for 4.8; if 4.8.1 is installed, verify 4.8.9366.0' }
            else { return 'POTENTIALLY VULNERABLE' }
        }
    }
    return 'unknown'
}

Write-Host "CVE-2026-142748 (NemesIIS) patch check - read-only, best-effort" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME   OS: $((Get-CimInstance Win32_OperatingSystem).Caption)`n"

$found = Get-SystemWebVersions
if (-not $found) {
    Write-Host "No System.Web.dll found - .NET Framework ASP.NET may not be installed (ASP.NET Core is NOT affected)." -ForegroundColor Yellow
} else {
    foreach ($f in $found) {
        $verdict = Test-Fixed $f.FileVersion
        $color = if ($verdict -like 'POTENTIALLY*') { 'Red' } elseif ($verdict -like 'unknown') { 'Yellow' } else { 'Green' }
        Write-Host ("{0}`n  FileVersion: {1}`n  Verdict:     {2}`n" -f $f.Path, $f.FileVersion, $verdict) -ForegroundColor $color
    }
}

Write-Host "Relevant installed updates (Get-HotFix):"
$kbs = 'KB5137282','KB5137287','KB5137284','KB5137288','KB5137285','KB5137289','KB5134786','KB5137295'
$hot = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $kbs -contains $_.HotFixID }
if ($hot) { $hot | Select-Object HotFixID, InstalledOn | Format-Table -AutoSize }
else { Write-Host "  (none of the kit's listed KBs found via Get-HotFix - this is NOT conclusive; .NET cumulative updates often report under a component package. Verify via MSRC.)" -ForegroundColor Yellow }

Write-Host "`nReminder: patch is authoritative, not this script. MSRC: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"
Write-Host "Exchange and SharePoint share the vulnerable code path - patch those hosts too."
