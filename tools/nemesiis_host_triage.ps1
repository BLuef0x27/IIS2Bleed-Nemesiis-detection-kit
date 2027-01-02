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
      2. Recently written web shells in IIS site roots, applications AND virtual directories -
         the standard handlers (.aspx/.ashx/.asmx/.asax) PLUS any custom extension that web.config
         maps to an ASP.NET handler/buildProvider (e.g. a .q7x "page"), and including Hidden/System
         files (-Force) - that contain an execution primitive AND request input.
      3. ASP.NET start-up persistence: a preStartInitList.web preload list in the TEMPORARY
         ASP.NET FILES tree (where the loader drops it), recently written (presence alone is
         normal - ASP.NET writes it for ordinary sites); plus assemblies written into an app's
         \bin in the window. Both auto-load at app-pool start, needing no service/task/Run key.
      4. Historical ".NET" path-traversal errors in the Application event log
         ("Cannot use a leading .. to exit above the top directory").
      5. Past w3wp.exe -> vbc.exe (the VB compile = status-independent proof of a NemesIIS
         compile) and w3wp.exe -> shell/LOLBin, from Sysmon (Id 1) and/or Security 4688.
      6. Known post-exploitation IOCs: the Notepad++ DLL side-loading backdoor (notepad++.exe
         from ProgramData/Temp or launched via WmiPrvSE.exe; npp_<number> tasks), and the
         hidden local admin nmsadm / SpecialAccounts-hidden accounts.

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
Write-Host "[1/6] ASP.NET Temporary Files: injected source (debug=true) + compiled assemblies..." -ForegroundColor White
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
Write-Host "[2/6] IIS site/app/vdir roots: recently-written web shells (standard + custom handlers)..." -ForegroundColor White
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
# Standard ASP.NET handler extensions (benign by default). Anything ELSE that web.config maps
# to an ASP.NET handler/buildProvider is attacker-registered script masquerading as data - the
# NemesIIS custom-extension web-shell trick (e.g. a .q7x "page"). (Unit 42 / Field Effect.)
$stdExt = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.axd', '.cshtml', '.vbhtml', '.svc')
foreach ($rootPath in ($SiteRoots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
    Add-Coverage "scanned web root $rootPath"
    # (a) web.config handler/buildProvider mappings to NON-standard extensions.
    $customExt = @()
    Get-ChildItem -Path $rootPath -Recurse -Force -Include web.config -File -ErrorAction SilentlyContinue |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        $cfgPath = $_.FullName
        try { [xml]$xml = Get-Content -Raw -LiteralPath $cfgPath -ErrorAction Stop } catch { return }
        $handlers = @()
        $handlers += $xml.SelectNodes('//*[local-name()="handlers"]/*[local-name()="add"]')
        $handlers += $xml.SelectNodes('//*[local-name()="httpHandlers"]/*[local-name()="add"]')
        foreach ($h in ($handlers | Where-Object { $_ })) {
            $target = "$($h.type)$($h.scriptProcessor)$($h.modules)"
            foreach ($mm in [regex]::Matches("$($h.path)", '\*?(\.[A-Za-z0-9]{1,8})\b')) {
                $ext = $mm.Groups[1].Value.ToLower()
                if ($ext -and ($stdExt -notcontains $ext) -and
                    ($target -match '(?i)asp\.net|System\.Web|Script|\.dll|managed|isapi')) {
                    $customExt += $ext
                    Add-Finding 'suspicious_handler_mapping' 'high' "web.config maps custom extension '$ext' to an ASP.NET/script handler (target: $target) - NemesIIS operators register a custom page extension (e.g. .q7x) to hide a web shell; verify the handler and the files it serves" $cfgPath
                }
            }
        }
        foreach ($bp in ($xml.SelectNodes('//*[local-name()="buildProviders"]/*[local-name()="add"]') | Where-Object { $_ })) {
            $ext = "$($bp.extension)".ToLower()
            if ($ext -and ($stdExt -notcontains $ext)) {
                $customExt += $ext
                Add-Finding 'suspicious_build_provider' 'high' "web.config registers a buildProvider that COMPILES custom extension '$ext' (type $($bp.type)) - attacker-registered ASP.NET extension" $cfgPath
            }
        }
    }
    $customExt = $customExt | Select-Object -Unique
    # (b) recently-written web shells: standard handlers PLUS any discovered custom extension,
    #     INCLUDING Hidden/System files (-Force; a hidden .aspx would otherwise be skipped).
    $scanPat = @('*.aspx', '*.ashx', '*.asmx', '*.asax', '*.aspx.cs', '*.aspx.vb') + ($customExt | ForEach-Object { "*$_" })
    Get-ChildItem -Path $rootPath -Recurse -Force -Include $scanPat -File -ErrorAction SilentlyContinue |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        $text = Get-Content -Raw -LiteralPath $_.FullName -ErrorAction SilentlyContinue
        if ($text -and $EXEC.IsMatch($text) -and $INPUT.IsMatch($text)) {
            $ext = $_.Extension.ToLower()
            $tag = ''
            if ($_.Attributes -band [System.IO.FileAttributes]::Hidden) { $tag += ' [HIDDEN]' }
            if (($stdExt -notcontains $ext) -and ($ext -ne '.cs') -and ($ext -ne '.vb')) { $tag += ' [CUSTOM-EXT]' }
            Add-Finding 'possible_webshell' 'high' "Recently written web file with an execution primitive AND request input (LastWrite $($_.LastWriteTime.ToString('yyyy-MM-dd')))$tag" $_.FullName
        }
    }
}

# --- 3. ASP.NET start-up persistence (preStartInitList + \bin assemblies) ----------------
Write-Host "[3/6] ASP.NET start-up persistence: preStartInitList.web (Temporary ASP.NET Files) + recently-written \bin assemblies..." -ForegroundColor White
# preStartInitList.web is written into the Temporary ASP.NET Files tree (Unit 42 / Field
# Effect), NOT the site root. ASP.NET writes it for ordinary sites too, so PRESENCE alone is
# not notable - only a RECENTLY-written one is a lead; surface the assemblies it names so the
# analyst can spot a rogue DLL among them.
foreach ($root in ($tempRoots | Select-Object -Unique)) {
    Add-Coverage "persistence scan $root (preStartInitList.web)"
    Get-ChildItem -Path $root -Recurse -Force -Include preStartInitList.web -File -ErrorAction SilentlyContinue |
      Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object {
        $named = ((Get-Content -LiteralPath $_.FullName -ErrorAction SilentlyContinue) -join ' ').Trim()
        if ($named.Length -gt 300) { $named = $named.Substring(0, 300) + ' ...' }
        Add-Finding 'prestartinit_persistence' 'medium' "preStartInitList.web WRITTEN IN WINDOW ($($_.LastWriteTime.ToString('yyyy-MM-dd'))) - assemblies preloaded at app-pool start; review each named assembly for a rogue DLL: $named" $_.FullName
      }
}
if (-not $tempRoots) { Add-Coverage "preStartInitList.web: no Temporary ASP.NET Files dirs present" }
# assemblies dropped into an application's \bin in the window - auto-loaded at app-pool start.
foreach ($rootPath in ($SiteRoots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
    Add-Coverage "persistence scan $rootPath (\bin assemblies)"
    Get-ChildItem -Path $rootPath -Recurse -Force -Include *.dll -File -ErrorAction SilentlyContinue |
      Where-Object { $_.LastWriteTime -ge $since -and $_.DirectoryName -match '(?i)\\bin(\\|$)' } | ForEach-Object {
        $tag = ''
        if ($_.Attributes -band [System.IO.FileAttributes]::Hidden) { $tag += ' [HIDDEN]' }
        Add-Finding 'bin_assembly_in_window' 'medium' "Assembly written to an app \bin in the window (LastWrite $($_.LastWriteTime.ToString('yyyy-MM-dd')))$tag - auto-loads at app-pool start; benign deployments also write here, correlate with the exploit window" $_.FullName
      }
}

# --- 4. Historical .NET traversal errors ------------------------------------------------
Write-Host "[4/6] Application event log: NemesIIS traversal errors..." -ForegroundColor White
try {
    $errs = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -ErrorAction Stop |
            Where-Object { $_.Message -match 'Cannot use a leading \.\. to exit above the top directory' }
    Add-Coverage "Application log: read ($(@($errs).Count) matching)"
    if ($errs) {
        Add-Finding 'dotnet_traversal_error' 'high' "$(@($errs).Count) '.. exit above top directory' error(s) in Application log (exploitation attempts; status-independent)" 'EventLog:Application'
    }
} catch { Add-Coverage "Application log: NOT read ($($_.Exception.Message))" }

# --- 5. Past w3wp -> vbc.exe (compile) and w3wp -> shell/LOLBin --------------------------
Write-Host "[5/6] Process telemetry: w3wp.exe -> vbc.exe (compile) and -> shell/LOLBin..." -ForegroundColor White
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

# --- 6. Known NemesIIS post-exploitation IOCs -------------------------------------------
# Notepad++ DLL side-loading backdoor (Lupovis, relayed by Field Effect), hidden operator
# account, and the npp_<n> persistence tasks. The Notepad++ loader is launched via WMI
# (parent WmiPrvSE.exe), so the w3wp->child rules above do not see it.
Write-Host "[6/6] Known post-ex IOCs: notepad++ side-load / npp_ tasks / hidden admin nmsadm..." -ForegroundColor White
try {
    $npp = @(Get-CimInstance Win32_Process -Filter "Name='notepad++.exe'" -ErrorAction Stop)
    foreach ($p in $npp) {
        $path = "$($p.ExecutablePath)"
        $parent = "$((Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)" -ErrorAction SilentlyContinue).Name)"
        if ($parent -eq 'WmiPrvSE.exe' -or $path -match '(?i)\\ProgramData\\|\\Windows\\Temp\\|\\Users\\Public\\') {
            Add-Finding 'notepad_sideload' 'high' "notepad++.exe at '$path' (parent '$parent') matches the NemesIIS Notepad++ DLL side-loading backdoor - look for a rogue plugin DLL beside it; known C2 openclowrestui[.]com" "PID:$($p.ProcessId)"
        }
    }
    Add-Coverage "running notepad++.exe: checked ($(@($npp).Count))"
} catch { Add-Coverage "notepad++ check: NOT run ($($_.Exception.Message))" }
try {
    $npptasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskName -match '(?i)^npp_\d+m?$' })
    foreach ($t in $npptasks) {
        Add-Finding 'npp_persistence_task' 'high' "scheduled task '$($t.TaskName)' matches the Notepad++ backdoor persistence pattern (npp_<number>, sometimes SYSTEM and self-deleting)" "Task:$($t.TaskName)"
    }
    Add-Coverage "scheduled tasks: checked for npp_<n> pattern ($(@($npptasks).Count) matched)"
} catch { Add-Coverage "scheduled-task check: NOT run ($($_.Exception.Message))" }
try {
    $nms = Get-LocalUser -Name 'nmsadm' -ErrorAction SilentlyContinue
    if ($nms) { Add-Finding 'hidden_admin_account' 'high' "local account 'nmsadm' present (Enabled=$($nms.Enabled)) - NemesIIS operator account; check Administrators membership and whether it is hidden from the logon screen" 'LocalUser:nmsadm' }
    Add-Coverage "local account nmsadm: checked"
} catch { Add-Coverage "nmsadm check: NOT run (Get-LocalUser unavailable on this OS?; $($_.Exception.Message))" }
$ulKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
if (Test-Path $ulKey) {
    (Get-ItemProperty -Path $ulKey).PSObject.Properties |
      Where-Object { $_.Name -notmatch '^PS' -and $_.Value -eq 0 } | ForEach-Object {
        Add-Finding 'hidden_account_reg' 'medium' "account '$($_.Name)' hidden from the logon screen via SpecialAccounts\UserList=0 (operator trick to conceal a backdoor account)" $ulKey
      }
    Add-Coverage "SpecialAccounts\UserList: checked for hidden accounts"
}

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
