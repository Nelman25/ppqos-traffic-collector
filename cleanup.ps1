<#
.SYNOPSIS
    Safe reversible Windows 10/11 teardown for ppqos-traffic-collector.
.DESCRIPTION
    Run in an Administrator PowerShell:
        powershell -ExecutionPolicy Bypass -File .\cleanup.ps1
    Optionally pass -PurgeExports AFTER verifying your Google Drive upload.
    NEVER uninstalls preexisting user software (strictly honors install_manifest.json).
#>

param(
    [switch]$PurgeExports
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "cleanup.ps1 must run in an Administrator PowerShell: powershell -ExecutionPolicy Bypass -File .\cleanup.ps1"
    exit 1
}

function Resolve-InteractiveUserHome {
    try {
        $explorer = Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($explorer) {
            $owner = Invoke-CimMethod -InputObject $explorer -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($owner -and $owner.User) {
                $usersRoot = if ($env:USERPROFILE) { Split-Path -Parent $env:USERPROFILE } else { "C:\Users" }
                $candidate = Join-Path $usersRoot $owner.User
                if (Test-Path $candidate) { return $candidate }
            }
        }
    } catch {}
    return $env:USERPROFILE
}

function Get-JsonProp($Obj, [string]$Name) {
    if ($null -ne $Obj -and $null -ne $Obj.PSObject.Properties[$Name]) {
        return $Obj.$Name
    }
    return $null
}

$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$UserHome = Resolve-InteractiveUserHome
$CollectorHome = Join-Path $UserHome ".ppqos_collector"
$ManifestPath = Join-Path $CollectorHome "install_manifest.json"
$ProfileDir = Join-Path $CollectorHome "firefox_profile"
$ChromeProfileDir = Join-Path $CollectorHome "chrome_profile"
$PidFile = Join-Path $CollectorHome "active_capture.pid"

Write-Host "=== ppqos-traffic-collector Safe Reversible Cleanup (Windows) ===" -ForegroundColor Cyan

# 0. Terminate orphaned capture PID or collector-only Firefox/Chrome processes
if (Test-Path $PidFile) {
    $rawPidLine = Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1
    $orphanPid = if ($null -ne $rawPidLine) { ([string]$rawPidLine).Trim() } else { "" }
    if ($orphanPid -match "^\d+$") {
        taskkill /PID $orphanPid /F 2>$null | Out-Null
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $PidFile
}

Get-CimInstance Win32_Process -Filter "Name LIKE 'firefox%'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and ($_.CommandLine -like "*$ProfileDir*") } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Get-CimInstance Win32_Process -Filter "Name LIKE 'chrome%'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and ($_.CommandLine -like "*$ChromeProfileDir*") } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# 1. Hard Guard: missing or unreadable install_manifest.json refuses ALL system uninstalls
if (-not (Test-Path $ManifestPath)) {
    Write-Warning "install_manifest.json not found at $ManifestPath."
    Write-Warning "[SAFEGUARD] Refusing to uninstall ANY system packages."
    if (Test-Path $CollectorHome) { Remove-Item -Recurse -Force $CollectorHome }
    Write-Host "[OK] Removed $CollectorHome only. Exports left untouched." -ForegroundColor Yellow
    exit 0
}

try {
    $Manifest = Get-Content -Raw -Encoding UTF8 $ManifestPath | ConvertFrom-Json
    if ($Manifest.schema_version -ne 2) { throw "Unexpected schema_version" }
} catch {
    Write-Warning "install_manifest.json is unreadable or corrupt: $_"
    Write-Warning "[SAFEGUARD] Refusing to uninstall ANY system packages."
    if (Test-Path $CollectorHome) { Remove-Item -Recurse -Force $CollectorHome }
    exit 0
}

# 2. Restore original TCP + UDP NIC offloads (LSO/RSC/USO/URO)
$Nic = Get-JsonProp $Manifest "nic_offloads_original"
$AdapterName = [string](Get-JsonProp $Nic "adapter_name")
if ($AdapterName) {
    Write-Host "[1/4] Restoring original TCP+UDP NIC offloads on '$AdapterName'..." -ForegroundColor Cyan
    if ((Get-JsonProp $Nic "lso_v2_ipv4") -eq "Enabled") { Enable-NetAdapterLso -Name $AdapterName -IPv4 -ErrorAction SilentlyContinue }
    if ((Get-JsonProp $Nic "lso_v2_ipv6") -eq "Enabled") { Enable-NetAdapterLso -Name $AdapterName -IPv6 -ErrorAction SilentlyContinue }
    if ((Get-JsonProp $Nic "rsc_ipv4") -eq "Enabled")    { Enable-NetAdapterRsc -Name $AdapterName -IPv4 -ErrorAction SilentlyContinue }
    if ((Get-JsonProp $Nic "rsc_ipv6") -eq "Enabled")    { Enable-NetAdapterRsc -Name $AdapterName -IPv6 -ErrorAction SilentlyContinue }
    if ((Get-JsonProp $Nic "uso_ipv4") -eq "Enabled")    { Set-NetAdapterAdvancedProperty -Name $AdapterName -RegistryKeyword "*USOIPv4" -RegistryValue 1 -ErrorAction SilentlyContinue }
    if ((Get-JsonProp $Nic "uso_ipv6") -eq "Enabled")    { Set-NetAdapterAdvancedProperty -Name $AdapterName -RegistryKeyword "*USOIPv6" -RegistryValue 1 -ErrorAction SilentlyContinue }
    if ((Get-JsonProp $Nic "uro") -eq "Enabled")         { Set-NetAdapterAdvancedProperty -Name $AdapterName -RegistryKeyword "*URO" -RegistryValue 1 -ErrorAction SilentlyContinue }
}

# 3. Conditional Teardown: uninstall ONLY installed_by_collector == true AND preexisting == false
Write-Host "[2/4] Auditing system packages against install_manifest.json..." -ForegroundColor Cyan
$Uninstalled = @()
$Kept = @()

$ComponentsObj = Get-JsonProp $Manifest "components"
if ($null -ne $ComponentsObj) {
    foreach ($prop in $ComponentsObj.PSObject.Properties) {
        $CompName = $prop.Name
        $Rec = $prop.Value
        $IsCollectorInstalled = ((Get-JsonProp $Rec "installed_by_collector") -eq $true)
        $IsPreexisting = ((Get-JsonProp $Rec "preexisting") -eq $true)

        if (-not ($IsCollectorInstalled -and (-not $IsPreexisting))) {
            $Kept += $CompName
            continue
        }

        if ($CompName -in @("collector_venv", "browser_profile", "chrome_profile")) {
            continue
        }

        $UninstProp = Get-JsonProp $Rec "uninstaller_path"
        $PkgProp = Get-JsonProp $Rec "package_id"
        if ($CompName -eq "npcap") {
            $UninstExe = if ($UninstProp) { [string]$UninstProp } else { "C:\Program Files\Npcap\uninstall.exe" }
            if (Test-Path $UninstExe) {
                Write-Host "  Uninstalling collector-added Npcap via $UninstExe..." -ForegroundColor Yellow
                Start-Process -FilePath $UninstExe -Wait
                $Uninstalled += "npcap"
            }
        } elseif ($PkgProp) {
            $PkgId = [string]$PkgProp
            Write-Host "  Uninstalling collector-added package $CompName ($PkgId) via winget..." -ForegroundColor Yellow
            winget uninstall --id $PkgId --exact --accept-source-agreements
            $Uninstalled += "$CompName ($PkgId)"
        }
    }
}

# 4. Delete isolated Firefox profile, venv, staging PCAPs & temp downloads
Write-Host "[3/4] Deleting isolated Firefox profile, venv, staging PCAPs, and temp downloads..." -ForegroundColor Cyan
if (Test-Path $CollectorHome) {
    Remove-Item -Recurse -Force $CollectorHome
}

# 5. Exports preservation unless -PurgeExports explicitly passed
$ProfileObj = Get-JsonProp $Manifest "contributor_profile"
$Alias = [string](Get-JsonProp $ProfileObj "contributor_alias")
$ExportsPath = Join-Path (Join-Path $RepoDir "exports") $Alias
if ($PurgeExports -and $Alias -and (Test-Path $ExportsPath)) {
    Write-Host "[4/4] -PurgeExports specified: deleting $ExportsPath..." -ForegroundColor Yellow
    Remove-Item -Recurse -Force $ExportsPath
} else {
    Write-Host "[4/4] Preserved exports directory (pass -PurgeExports after Google Drive upload to delete)."
}

Write-Host ""
Write-Host "=== Cleanup Audit Receipt ===" -ForegroundColor Green
Write-Host "  Restored NIC Adapter : $(if ($AdapterName) { $AdapterName } else { 'none' })"
Write-Host "  Uninstalled Packages : $(if ($Uninstalled.Count -gt 0) { $Uninstalled -join ', ' } else { 'none' })"
Write-Host "  Untouched/Kept Items : $(if ($Kept.Count -gt 0) { $Kept -join ', ' } else { 'none' })"
Write-Host "  Removed Local State  : $CollectorHome"
Write-Host "[DONE] Machine restored cleanly." -ForegroundColor Green
