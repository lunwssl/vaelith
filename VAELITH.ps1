<#
    ██╗   ██╗ █████╗ ███████╗██╗     ██╗████████╗██╗  ██╗
    ██║   ██║██╔══██╗██╔════╝██║     ██║╚══██╔══╝██║  ██║
    ██║   ██║███████║█████╗  ██║     ██║   ██║   ███████║
    ╚██╗ ██╔╝██╔══██║██╔══╝  ██║     ██║   ██║   ██╔══██║
     ╚████╔╝ ██║  ██║███████╗███████╗██║   ██║   ██║  ██║
      ╚═══╝  ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝   ╚═╝   ╚═╝  ╚═╝
    Dynamic Forensic Scanner & Cleaner — v2.0
    Run from an ELEVATED (Admin) PowerShell session.
#>

# ==========================================
# --- SETUP & PERMISSIONS ---
# ==========================================
function Ensure-Elevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object System.Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning "VAELITH is NOT running as Administrator."
        Write-Warning "Right-click the script and choose 'Run as Administrator'."
        return $false
    }
    return $true
}

$isAdmin = Ensure-Elevated
if (-not $isAdmin) { Read-Host "Press Enter to exit..."; exit }

$ColorFound = "Red"
$ColorClean = "Green"
$ColorInfo  = "Cyan"
$ColorWarn  = "Yellow"

Clear-Host
Write-Host ""
Write-Host "  ██╗   ██╗ █████╗ ███████╗██╗     ██╗████████╗██╗  ██╗" -ForegroundColor $ColorInfo
Write-Host "  ██║   ██║██╔══██╗██╔════╝██║     ██║╚══██╔══╝██║  ██║" -ForegroundColor $ColorInfo
Write-Host "  ██║   ██║███████║█████╗  ██║     ██║   ██║   ███████║" -ForegroundColor $ColorInfo
Write-Host "  ╚██╗ ██╔╝██╔══██║██╔══╝  ██║     ██║   ██║   ██╔══██║" -ForegroundColor $ColorInfo
Write-Host "   ╚████╔╝ ██║  ██║███████╗███████╗██║   ██║   ██║  ██║" -ForegroundColor $ColorInfo
Write-Host "    ╚═══╝  ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝   ╚═╝   ╚═╝  ╚═╝" -ForegroundColor $ColorInfo
Write-Host "  Dynamic Forensic Scanner & Cleaner  v2.0" -ForegroundColor DarkCyan
Write-Host ""

# ==========================================
# --- GET USER INPUT ---
# ==========================================
$userInput = Read-Host "  Enter the name/term to search for (e.g., matcha)"

if ([string]::IsNullOrWhiteSpace($userInput)) {
    Write-Host "  No search term provided. Exiting..." -ForegroundColor Red
    exit
}

$searchTerm  = "*$userInput*"
$regexTerm   = [regex]::Escape($userInput)
$foundFiles  = @()
$foundRegItems = @()

$scriptDir         = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD.Path }
$psExecPath        = Join-Path $scriptDir "PsExec.exe"
$tempCleanupScript = "$env:TEMP\VAELITH_Cleanup_$userInput.ps1"

Write-Host ""
Write-Host "  ==========================================" -ForegroundColor $ColorInfo
Write-Host "   TARGET: $($userInput.ToUpper())" -ForegroundColor White
Write-Host "  ==========================================" -ForegroundColor $ColorInfo

# ==========================================
# --- PHASE 1: FILE SYSTEM SCAN ---
# ==========================================
Write-Host "`n  [1/4] Scanning File System..." -ForegroundColor White

$knownPaths = @(
    (Join-Path $env:APPDATA $userInput),
    (Join-Path $env:LOCALAPPDATA $userInput),
    (Join-Path $env:APPDATA "Microsoft\Windows\Recent\$userInput.lnk"),
    (Join-Path $env:APPDATA "Microsoft\Windows\Recent\$userInput (2).lnk"),
    (Join-Path $env:APPDATA "Microsoft\Windows\Recent\$userInput (3).lnk"),
    (Join-Path $env:APPDATA "Microsoft\Windows\Recent\$userInput.sln.lnk"),
    (Join-Path $env:APPDATA "Microsoft\Windows\Recent\$userInput`_log.lnk"),
    (Join-Path $env:LOCALAPPDATA "Microsoft\VisualStudio\BackupFiles\$userInput"),
    "C:\$userInput",
    "C:\matcha"
)

foreach ($path in $knownPaths) {
    if (Test-Path $path) {
        Write-Host "    [FOUND FILE] $path" -ForegroundColor $ColorFound
        $foundFiles += $path
    }
}

$scanRoots = @(
    "$env:LOCALAPPDATA\Microsoft\VisualStudio\BackupFiles",
    "$env:APPDATA\Microsoft\Windows\Recent",
    "$env:LOCALAPPDATA\CrashDumps",
    "$env:WINDIR\Prefetch",
    "$env:TEMP",
    "$env:LOCALAPPDATA\Temp"
)

foreach ($root in $scanRoots) {
    if (Test-Path $root) {
        Get-ChildItem -Path $root -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match $regexTerm } |
            ForEach-Object {
                if ($_.FullName -notin $foundFiles) {
                    Write-Host "    [FOUND TRACE] $($_.FullName)" -ForegroundColor $ColorFound
                    $foundFiles += $_.FullName
                }
            }
    }
}

# ==========================================
# --- PHASE 2: SHIMCACHE / APPCOMPATCACHE ---
# ==========================================
Write-Host "`n  [2/4] Scanning ShimCache / AppCompatCache..." -ForegroundColor White
Write-Host "    (Note: ShimCache entries can only be cleared by flushing the entire cache)" -ForegroundColor $ColorWarn

$shimPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
$shimFound = $false

if (Test-Path $shimPath) {
    try {
        $shimData = (Get-ItemProperty -Path $shimPath -Name "AppCompatCache" -ErrorAction Stop).AppCompatCache
        # ShimCache is binary — convert to string for pattern matching
        $shimStr = [System.Text.Encoding]::Unicode.GetString($shimData)
        if ($shimStr -match $regexTerm) {
            Write-Host "    [FOUND IN SHIMCACHE] '$userInput' path found in AppCompatCache binary data." -ForegroundColor $ColorFound
            Write-Host "    [ACTION REQUIRED] ShimCache cannot be surgically edited." -ForegroundColor $ColorWarn
            Write-Host "    [ACTION REQUIRED] Use option (S) below to schedule a full ShimCache flush on next reboot." -ForegroundColor $ColorWarn
            $shimFound = $true
        } else {
            Write-Host "    [CLEAN] No match found in ShimCache." -ForegroundColor $ColorClean
        }
    } catch {
        Write-Host "    [ERROR] Could not read ShimCache: $($_.Exception.Message)" -ForegroundColor Red
    }
} else {
    Write-Host "    [SKIP] ShimCache registry path not found." -ForegroundColor DarkGray
}

# ==========================================
# --- PHASE 3: REGISTRY SCAN ---
# ==========================================
Write-Host "`n  [3/4] Scanning Registry..." -ForegroundColor White

# Dynamically fetch User SIDs
$userSIDs = Get-ChildItem "Registry::HKEY_USERS" |
    Where-Object { $_.PSChildName -match "^S-1-5-21-\d+-\d+-\d+-\d+$" } |
    Select-Object -ExpandProperty PSChildName

$rawPaths = @(
    # MuiCache (execution history with display names)
    "Computer\HKEY_CLASSES_ROOT\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    "Computer\HKEY_CURRENT_USER\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",

    # FeatureUsage (taskbar/app switch history)
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView",
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppBadgeUpdated",

    # AppCompatFlags / Compatibility Assistant
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",

    # RecentDocs / TypedPaths
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",

    # OpenWithList / OpenWithProgids
    "Computer\HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FileExts",

    # UserAssist (encoded execution tracking)
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",

    # RunMRU (Win+R history)
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",

    # LastVisitedMRU / ComDlg32
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
    "Computer\HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",

    # Windows Defender Exclusions
    "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
    "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",

    # RADAR / Heap Leak Detection
    "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications",

    # Installer / Uninstall
    "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
)

# Per-SID dynamic paths
foreach ($sid in $userSIDs) {
    $rawPaths += "Computer\HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\bam\State\UserSettings\$sid"
    $rawPaths += "Computer\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\$sid"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppBadgeUpdated"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
    $rawPaths += "Computer\HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    $rawPaths += "Computer\HKEY_USERS\$sid`_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
}

$totalPaths   = $rawPaths.Count
$pathsWithHits = 0

foreach ($rawPath in $rawPaths) {
    $psPath = $rawPath -replace "^Computer\\", "Registry::"

    if (Test-Path -Path $psPath) {
        $foundAnything = $false

        # 1. Subkeys
        $subkeys = Get-ChildItem -Path $psPath -ErrorAction SilentlyContinue
        if ($null -ne $subkeys) {
            foreach ($key in $subkeys) {
                if ($key.PSChildName -like $searchTerm) {
                    Write-Host "    [FOUND SUBKEY] $($key.Name)" -ForegroundColor $ColorFound
                    $foundRegItems += [PSCustomObject]@{ Action = "Remove-Item"; Path = $key.PSPath; Name = $null; Display = $key.Name }
                    $foundAnything = $true
                }
                # Also scan inside UserAssist and FileExts subkeys
                if ($rawPath -match "UserAssist|FileExts|RecentDocs|OpenSavePidlMRU|LastVisitedPidlMRU") {
                    $subProps = Get-ItemProperty -Path $key.PSPath -ErrorAction SilentlyContinue
                    if ($null -ne $subProps) {
                        foreach ($prop in $subProps.PSObject.Properties) {
                            if ($prop.Name -notmatch "^PSPath|^PSParentPath|^PSChildName|^PSDrive|^PSProvider") {
                                if ($prop.Name -like $searchTerm -or [string]$prop.Value -like $searchTerm) {
                                    Write-Host "    [FOUND VALUE] $($key.Name) \ $($prop.Name)" -ForegroundColor $ColorFound
                                    $foundRegItems += [PSCustomObject]@{ Action = "Remove-ItemProperty"; Path = $key.PSPath; Name = $prop.Name; Display = "$($key.Name)\$($prop.Name)" }
                                    $foundAnything = $true
                                }
                            }
                        }
                    }
                }
            }
        }

        # 2. Value Names & Data
        $properties = Get-ItemProperty -Path $psPath -ErrorAction SilentlyContinue
        if ($null -ne $properties) {
            foreach ($prop in $properties.PSObject.Properties) {
                if ($prop.Name -notmatch "^PSPath|^PSParentPath|^PSChildName|^PSDrive|^PSProvider") {
                    if ($prop.Name -like $searchTerm -or [string]$prop.Value -like $searchTerm) {
                        Write-Host "    [FOUND VALUE] $rawPath \ $($prop.Name)" -ForegroundColor $ColorFound

                        if ($rawPath -match "Windows Defender\\Exclusions") {
                            $foundRegItems += [PSCustomObject]@{ Action = "Defender"; Path = $null; Name = $prop.Name; Display = $prop.Name }
                        } else {
                            $foundRegItems += [PSCustomObject]@{ Action = "Remove-ItemProperty"; Path = $psPath; Name = $prop.Name; Display = "$rawPath \ $($prop.Name)" }
                        }
                        $foundAnything = $true
                    }
                }
            }
        }

        if ($foundAnything) { $pathsWithHits++ }
    }
}

# ==========================================
# --- PHASE 4: SUMMARY ---
# ==========================================
Write-Host ""
Write-Host "  ==========================================" -ForegroundColor $ColorInfo
Write-Host "   SCAN SUMMARY — TARGET: $($userInput.ToUpper())" -ForegroundColor White
Write-Host "  ==========================================" -ForegroundColor $ColorInfo
Write-Host "   Files Found           : $($foundFiles.Count)" -ForegroundColor White
Write-Host "   Registry Paths w/ Hits: $pathsWithHits / $totalPaths" -ForegroundColor White
Write-Host "   Registry Entries      : $($foundRegItems.Count)" -ForegroundColor White
Write-Host "   ShimCache Match       : $(if ($shimFound) { 'YES — flush required' } else { 'No' })" -ForegroundColor $(if ($shimFound) { $ColorWarn } else { $ColorClean })
Write-Host "  ==========================================" -ForegroundColor $ColorInfo

if ($foundFiles.Count -eq 0 -and $foundRegItems.Count -eq 0 -and -not $shimFound) {
    Write-Host "`n  [CLEAN] No traces of '$userInput' found." -ForegroundColor $ColorClean
    Read-Host "`n  Press Enter to exit..."
    exit
}

Write-Host ""
if ($shimFound) {
    Write-Host "  Options:" -ForegroundColor White
    Write-Host "    [Y] Delete registry & file traces now" -ForegroundColor White
    Write-Host "    [S] Delete traces + Schedule ShimCache flush on next reboot" -ForegroundColor White
    Write-Host "    [N] Exit without changes" -ForegroundColor White
    $choice = Read-Host "  Choice (Y/S/N)"
} else {
    $choice = Read-Host "  Delete these traces now? (Y/N)"
}

if ($choice -notmatch "^[YySs]$") {
    Write-Host "  Exiting without changes." -ForegroundColor $ColorWarn
    Read-Host "  Press Enter to exit..."
    exit
}

# ==========================================
# --- PHASE 5: DELETION ---
# ==========================================
Write-Host "`n  [4/4] Deleting Traces..." -ForegroundColor White

# 1. File Deletion
foreach ($file in $foundFiles) {
    try {
        if (Test-Path $file) {
            Remove-Item -Path $file -Recurse -Force -ErrorAction Stop
            Write-Host "    [DELETED FILE] $file" -ForegroundColor $ColorClean
        }
    } catch {
        Write-Host "    [ERROR] Could not delete ${file}: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# 2. ShimCache Flush (scheduled via registry RunOnce — executes at next reboot)
if ($shimFound -and $choice -match "^[Ss]$") {
    Write-Host "    [SHIMCACHE] Scheduling AppCompatCache flush on next reboot..." -ForegroundColor $ColorWarn
    try {
        # Clears the AppCompatCache value — Windows rebuilds it fresh on next boot
        # This is the only safe, non-destructive way to clear ShimCache
        $shimFlushCmd = 'powershell.exe -WindowStyle Hidden -Command "Remove-ItemProperty -Path ''HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache'' -Name AppCompatCache -Force -ErrorAction SilentlyContinue"'
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" `
            -Name "VAELITH_ShimFlush" -Value $shimFlushCmd -Force
        Write-Host "    [SCHEDULED] ShimCache will be flushed on next reboot." -ForegroundColor $ColorClean
        Write-Host "    [NOTE] After reboot, run VAELITH again to confirm '$userInput' is gone." -ForegroundColor $ColorWarn
    } catch {
        Write-Host "    [ERROR] Could not schedule ShimCache flush: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# 3. Registry Deletion via PsExec (SYSTEM context for protected keys)
if ($foundRegItems.Count -gt 0) {
    if (-not (Test-Path $psExecPath)) {
        Write-Host "    [WARNING] PsExec.exe not found at: $psExecPath" -ForegroundColor $ColorWarn
        Write-Host "    [WARNING] Attempting direct deletion (may fail on protected keys)." -ForegroundColor $ColorWarn
        Write-Host "    [TIP] Place PsExec.exe next to this script for full registry access." -ForegroundColor $ColorWarn
    }

    Write-Host "    Building SYSTEM cleanup script..." -ForegroundColor DarkGray

    $scriptContent = ""

    foreach ($item in $foundRegItems) {
        switch ($item.Action) {
            "Defender" {
                $scriptContent += "Try { Remove-MpPreference -ExclusionPath '$($item.Name)' -ErrorAction Stop; Write-Output 'DEFENDER_OK:$($item.Name)' } Catch { Write-Output 'DEFENDER_FAIL:$($item.Name)' }`n"
            }
            "Remove-Item" {
                $escapedPath = $item.Path -replace "'", "''"
                $scriptContent += "Try { if (Test-Path '$escapedPath') { Remove-Item -Path '$escapedPath' -Recurse -Force -ErrorAction Stop; Write-Output 'REG_OK:$($item.Display)' } else { Write-Output 'REG_DUP_SKIP:$($item.Display)' } } Catch { Write-Output 'REG_FAIL:$($item.Display)' }`n"
            }
            "Remove-ItemProperty" {
                $escapedPath = $item.Path -replace "'", "''"
                $escapedName = $item.Name -replace "'", "''"
                $scriptContent += "Try { if (Get-ItemProperty -Path '$escapedPath' -Name '$escapedName' -ErrorAction SilentlyContinue) { Remove-ItemProperty -Path '$escapedPath' -Name '$escapedName' -Force -ErrorAction Stop; Write-Output 'REG_OK:$($item.Display)' } else { Write-Output 'REG_DUP_SKIP:$($item.Display)' } } Catch { Write-Output 'REG_FAIL:$($item.Display)' }`n"
            }
        }
    }

    $scriptContent | Out-File -FilePath $tempCleanupScript -Encoding UTF8

    if (Test-Path $psExecPath) {
        Write-Host "    Invoking PsExec for SYSTEM-level registry cleanup..." -ForegroundColor $ColorWarn
        $psexecArgs = "-s", "-accepteula", "-nobanner", "powershell.exe", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", $tempCleanupScript
        $sysOutput  = & $psExecPath $psexecArgs 2>&1
    } else {
        # Fallback: run directly (may miss SYSTEM-protected keys)
        Write-Host "    Running direct cleanup (no PsExec)..." -ForegroundColor $ColorWarn
        $sysOutput = & powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File $tempCleanupScript 2>&1
    }

    foreach ($line in $sysOutput) {
        $lineStr = [string]$line
        if ($lineStr -match "REG_OK:(.*)")           { Write-Host "    [DELETED REG]       $($matches[1])" -ForegroundColor $ColorClean }
        if ($lineStr -match "REG_DUP_SKIP:(.*)")     { Write-Host "    [ALREADY GONE]      $($matches[1])" -ForegroundColor DarkGray }
        if ($lineStr -match "REG_FAIL:(.*)")         { Write-Host "    [ERROR REG]         $($matches[1])" -ForegroundColor Red }
        if ($lineStr -match "DEFENDER_OK:(.*)")      { Write-Host "    [REMOVED EXCLUSION] $($matches[1])" -ForegroundColor $ColorClean }
        if ($lineStr -match "DEFENDER_FAIL:(.*)")    { Write-Host "    [BLOCKED EXCLUSION] $($matches[1]) — Tamper Protection active." -ForegroundColor Red }
    }

    if (Test-Path $tempCleanupScript) { Remove-Item $tempCleanupScript -Force }
}

# ==========================================
# --- DONE ---
# ==========================================
Write-Host ""
Write-Host "  ==========================================" -ForegroundColor $ColorInfo
Write-Host "   VAELITH — Cleanup Complete." -ForegroundColor $ColorClean
if ($shimFound -and $choice -match "^[Ss]$") {
    Write-Host "   REBOOT required to flush ShimCache." -ForegroundColor $ColorWarn
}
Write-Host "  ==========================================" -ForegroundColor $ColorInfo
Write-Host ""
Read-Host "  Press Enter to exit..."
