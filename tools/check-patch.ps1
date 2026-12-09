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

function Get-Net4Release {
    # The authoritative installed .NET 4.x identity is the Release DWORD, not the System.Web build.
    $k = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    try { return [int](Get-ItemProperty -Path $k -Name Release -ErrorAction Stop).Release }
    catch { return $null }
}

function Test-Fixed {
    # Returns @{ Verdict; Color }. Uses the registry Release to pick the correct floor; returns
    # yellow (unknown) whenever the version/floor cannot be determined, and never prints green on
    # a build it cannot actually place. (Fixes F1: 4.0.30319.x and 4.8.1-below-floor false greens.)
    param([string]$FileVersion, [Nullable[int]]$Release)
    if (-not $FileVersion) { return @{ Verdict = 'unknown'; Color = 'Yellow' } }
    $m = [regex]::Match($FileVersion, '^\s*(\d+)\.(\d+)\.(\d+)\.(\d+)')
    if (-not $m.Success) { return @{ Verdict = 'unknown'; Color = 'Yellow' } }
    $maj = [int]$m.Groups[1].Value; $min = [int]$m.Groups[2].Value; $bld = [int]$m.Groups[3].Value

    if ($maj -eq 2) {
        # .NET 3.5 (2.0.50727.x): the fixed build is OS-specific and this script cannot resolve it.
        return @{ Verdict = 'VERIFY 3.5 (OS-specific floor/KB - this script cannot confirm; check MSRC)'; Color = 'Yellow' }
    }
    if ($maj -ne 4) { return @{ Verdict = 'unknown'; Color = 'Yellow' } }

    $rel = @(
        @{ Min = 533320; Ver = '4.8.1'; Floor = @(4, 8, 9366) },
        @{ Min = 528040; Ver = '4.8';   Floor = @(4, 8, 4813) },
        @{ Min = 461808; Ver = '4.7.2'; Floor = @(4, 7, 4152) },
        @{ Min = 461308; Ver = '4.7.1'; Floor = @(4, 7, 4152) },
        @{ Min = 460798; Ver = '4.7';   Floor = @(4, 7, 4152) },
        @{ Min = 394802; Ver = '4.6.2'; Floor = @(4, 7, 4152) }
    )
    $ver = $null; $floor = $null
    if ($null -ne $Release) {
        foreach ($r in $rel) { if ($Release -ge $r.Min) { $ver = $r.Ver; $floor = $r.Floor; break } }
        if (-not $ver) { return @{ Verdict = 'UNSUPPORTED/VULNERABLE (.NET <= 4.6.1 - upgrade)'; Color = 'Red' } }
    } else {
        # No Release key: fall back to the build's major.minor, conservatively.
        if ($min -eq 0) { return @{ Verdict = 'UNSUPPORTED/VULNERABLE or UNKNOWN (4.0-4.6.1; NDP\v4\Full Release key absent)'; Color = 'Red' } }
        elseif ($min -eq 7) { $ver = '4.6.2-4.7.2'; $floor = @(4, 7, 4152) }
        elseif ($min -eq 8) { $ver = '4.8/4.8.1'; $floor = @(4, 8, 9366) }  # require the higher floor when unsure
        else { return @{ Verdict = 'unknown'; Color = 'Yellow' } }
    }

    $patched = ($maj -gt $floor[0]) -or
               ($maj -eq $floor[0] -and $min -gt $floor[1]) -or
               ($maj -eq $floor[0] -and $min -eq $floor[1] -and $bld -ge $floor[2])
    if (-not $patched) {
        return @{ Verdict = ("VULNERABLE ({0}; need System.Web >= {1}.{2}.{3}.0)" -f $ver, $floor[0], $floor[1], $floor[2]); Color = 'Red' }
    }
    $note = if ($ver -eq '4.8.1') { '; on Windows 11 26H2 verify the higher OS-specific 4.8.1 floor via MSRC' } else { '' }
    return @{ Verdict = ("LIKELY PATCHED ({0}){1}" -f $ver, $note); Color = 'Green' }
}

Write-Host "CVE-2026-142748 (NemesIIS) patch check - read-only, best-effort" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME   OS: $((Get-CimInstance Win32_OperatingSystem).Caption)`n"

$release = Get-Net4Release
$found = Get-SystemWebVersions
if (-not $found) {
    Write-Host "No System.Web.dll found - .NET Framework ASP.NET may not be installed (ASP.NET Core is NOT affected)." -ForegroundColor Yellow
} else {
    foreach ($f in $found) {
        $res = Test-Fixed -FileVersion $f.FileVersion -Release $release
        Write-Host ("{0}`n  FileVersion: {1}`n  Verdict:     {2}`n" -f $f.Path, $f.FileVersion, $res.Verdict) -ForegroundColor $res.Color
    }
}

Write-Host "Relevant installed updates (Get-HotFix):"
$kbs = 'KB5137282','KB5137287','KB5137284','KB5137288','KB5137285','KB5137289','KB5134786','KB5137295','KB5137290'
$hot = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $kbs -contains $_.HotFixID }
if ($hot) { $hot | Select-Object HotFixID, InstalledOn | Format-Table -AutoSize }
else { Write-Host "  (none of the kit's listed KBs found via Get-HotFix - this is NOT conclusive; .NET cumulative updates often report under a component package. Verify via MSRC.)" -ForegroundColor Yellow }

$os = (Get-CimInstance Win32_OperatingSystem).Caption
if ($os -match '2012') {
    Write-Host "`nWARNING: Windows Server 2012 / 2012 R2 are in the affected range, but Microsoft may not list a fix for them. Verify status and mitigations via MSRC." -ForegroundColor Yellow
}

Write-Host "`nReminder: patch is authoritative, not this script. MSRC: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748"
Write-Host "Exchange and SharePoint share the vulnerable code path - patch those hosts too."
