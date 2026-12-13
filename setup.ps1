<#
.SYNOPSIS
    Reversible Windows 10/11 setup for ppqos-traffic-collector.
.DESCRIPTION
    Run in an Administrator PowerShell:
        powershell -ExecutionPolicy Bypass -File .\setup.ps1
    Probes preexisting software BEFORE installing anything, installs Wireshark and
    Npcap separately (interactive Npcap wizard without Admin-only restriction),
    snapshots TCP+UDP NIC offloads (LSO/RSC/USO/URO), writes install_manifest.json
    idempotently, and launches isolated Firefox at normal user integrity for DRM init.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# 1. Verify Administrator elevation
$Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "setup.ps1 must run in an Administrator PowerShell: powershell -ExecutionPolicy Bypass -File .\setup.ps1"
    exit 1
}

# Resolve real interactive non-admin desktop user's home directory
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

function Refresh-SessionPath {
    $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = "$machinePath;$userPath"
}

function Find-RealPython {
    # Explicitly ignore Windows' fake Microsoft Store stub *\WindowsApps\python*.exe (exits 9009)
    try {
        $pyOut = & py -3 -c "import sys; print(sys.executable); raise SystemExit(0 if sys.version_info >= (3,10) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $pyOut -and ($pyOut -notlike "*\WindowsApps\*")) {
            return $pyOut.Trim()
        }
    } catch {}

    $candidates = @(Get-Command python, python3 -All -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -and ($_.Source -notlike "*\WindowsApps\*") } |
        Select-Object -ExpandProperty Source)
    foreach ($cand in $candidates) {
        try {
            & $cand -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return $cand }
        } catch {}
    }
    return $null
}

function Find-WiresharkBinary([string]$ExeName) {
    $cmd = Get-Command $ExeName -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($dir in @("C:\Program Files\Wireshark", "C:\Program Files (x86)\Wireshark")) {
        $p = Join-Path $dir $ExeName
        if (Test-Path $p) { return $p }
    }
    return $null
}

function Find-FirefoxBinary([string]$InteractiveHome = "") {
    $candidates = @(
        "C:\Program Files\Mozilla Firefox\firefox.exe",
        "C:\Program Files (x86)\Mozilla Firefox\firefox.exe"
    )
    if ($InteractiveHome) {
        $candidates += (Join-Path $InteractiveHome "AppData\Local\Mozilla Firefox\firefox.exe")
    }
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA "Mozilla Firefox\firefox.exe")
    }
    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p)) { return $p }
    }
    $cmd = Get-Command firefox.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Find-ChromeBinary([string]$InteractiveHome = "") {
    $candidates = @(
        "C:\Program Files\Google\Chrome\Application\chrome.exe",
        "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
    )
    if ($InteractiveHome) {
        $candidates += (Join-Path $InteractiveHome "AppData\Local\Google\Chrome\Application\chrome.exe")
    }
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA "Google\Chrome\Application\chrome.exe")
    }
    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p)) { return $p }
    }
    $cmd = Get-Command chrome.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Get-AdvPropValue($AdvList, [string]$Keyword) {
    if (-not $AdvList) { return "Unsupported" }
    $match = $AdvList | Where-Object { $_.RegistryKeyword -eq $Keyword } | Select-Object -First 1
    if ($null -ne $match -and $match.PSObject.Properties["DisplayValue"] -and $match.DisplayValue) {
        return [string]$match.DisplayValue
    }
    return "Unsupported"
}

$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$UserHome = Resolve-InteractiveUserHome
$CollectorHome = Join-Path $UserHome ".ppqos_collector"
$ManifestPath = Join-Path $CollectorHome "install_manifest.json"
$VenvDir = Join-Path $CollectorHome "venv"
$ProfileDir = Join-Path $CollectorHome "firefox_profile"
$ChromeProfileDir = Join-Path $CollectorHome "chrome_profile"
$DownloadsDir = Join-Path $CollectorHome "downloads_tmp"

New-Item -ItemType Directory -Force -Path $CollectorHome | Out-Null
Write-Host "=== ppqos-traffic-collector Windows Setup ===" -ForegroundColor Cyan
Write-Host "Target user home: $UserHome"

# 2. Preexistence Probe BEFORE installing anything
$TsharkPath = Find-WiresharkBinary "tshark.exe"
$DumpcapPath = Find-WiresharkBinary "dumpcap.exe"
$PreWireshark = ($null -ne $TsharkPath) -and ($null -ne $DumpcapPath)
$PreNpcap = $null -ne (Get-Service -Name "npcap" -ErrorAction SilentlyContinue)
$FirefoxPath = Find-FirefoxBinary $UserHome
$PreFirefox = $null -ne $FirefoxPath
$ChromePath = Find-ChromeBinary $UserHome
$PreChrome = $null -ne $ChromePath
$PythonPath = Find-RealPython
$PrePython = $null -ne $PythonPath

$InstWireshark = $false
$InstNpcap = $false
$InstFirefox = $false
$InstChrome = $false
$InstPython = $false

# 3. Targeted Install (ONLY missing components)
if (-not $PreWireshark) {
    Write-Host "Installing Wireshark (tshark + dumpcap) via winget..." -ForegroundColor Yellow
    winget install --id WiresharkFoundation.Wireshark --exact --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) { Write-Error "winget install Wireshark failed (exit $LASTEXITCODE)."; exit 1 }
    $InstWireshark = $true
    Refresh-SessionPath
    $TsharkPath = Find-WiresharkBinary "tshark.exe"
    $DumpcapPath = Find-WiresharkBinary "dumpcap.exe"
}

# CRITICAL: Separate explicit Npcap installation (silent winget Wireshark omits Npcap!)
if (-not (Get-Service -Name "npcap" -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "=== Installing Npcap (Interactive 2-Click Wizard) ===" -ForegroundColor Yellow
    Write-Host "IMPORTANT: Click 'I Agree' -> 'Install'." -ForegroundColor Yellow
    Write-Host "DO NOT check 'Restrict Npcap driver's access to Administrators only' so non-elevated dumpcap.exe works!" -ForegroundColor Red
    winget install --id Insecure.Npcap --exact --interactive
    if ($LASTEXITCODE -ne 0) { Write-Error "winget install Npcap failed or was cancelled (exit $LASTEXITCODE)."; exit 1 }
    $InstNpcap = $true

    Write-Host "Waiting for Npcap service to reach Running state..."
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        $svc = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq "Running") { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) {
        Write-Error "Npcap service is not running after installation. Please verify Npcap setup and re-run setup.ps1."
        exit 1
    }
}

if (-not $PreFirefox) {
    Write-Host "Installing Mozilla Firefox via winget..." -ForegroundColor Yellow
    winget install --id Mozilla.Firefox --exact --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) { Write-Error "winget install Firefox failed (exit $LASTEXITCODE)."; exit 1 }
    $InstFirefox = $true
    Refresh-SessionPath
    $FirefoxPath = Find-FirefoxBinary $UserHome
}

if (-not $PreChrome) {
    Write-Host "Installing Google Chrome via winget (required for Messenger Call WebRTC)..." -ForegroundColor Yellow
    winget install --id Google.Chrome --exact --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) { Write-Error "winget install Google Chrome failed (exit $LASTEXITCODE)."; exit 1 }
    $InstChrome = $true
    Refresh-SessionPath
    $ChromePath = Find-ChromeBinary $UserHome
}

if (-not $PrePython) {
    Write-Host "Installing Python 3.12 via winget..." -ForegroundColor Yellow
    winget install --id Python.Python.3.12 --exact --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) { Write-Error "winget install Python 3.12 failed (exit $LASTEXITCODE)."; exit 1 }
    $InstPython = $true
    Refresh-SessionPath
    $PythonPath = Find-RealPython
}

if (-not $TsharkPath -or -not $DumpcapPath -or -not $FirefoxPath -or -not $PythonPath) {
    Write-Error "Missing required binaries after installation (tshark=$TsharkPath, dumpcap=$DumpcapPath, firefox=$FirefoxPath, python=$PythonPath)."
    exit 1
}

# Verify tshark >= 4.2.0
$verOut = & $TsharkPath --version | Select-Object -First 1
if (-not ($verOut -match "(\d+)\.(\d+)\.(\d+)")) {
    Write-Error "Could not parse tshark version from output: $verOut"
    exit 1
}
$verObj = [Version]"$($Matches[1]).$($Matches[2]).$($Matches[3])"
if ($verObj -lt [Version]"4.2.0") {
    Write-Error "tshark $verObj is below minimum required 4.2.0. Please upgrade Wireshark."
    exit 1
}
Write-Host "[OK] tshark $verObj (>= 4.2.0)" -ForegroundColor Green

# 4. Create isolated Python venv and install ppqos-traffic-collector
if (-not (Test-Path $VenvDir)) {
    & $PythonPath -m venv $VenvDir
}
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"
& $VenvPip install --upgrade pip | Out-Null
& $VenvPip install -e $RepoDir | Out-Null
Write-Host "[OK] Isolated venv ready at $VenvDir" -ForegroundColor Green

# 5. Snapshot active default-route physical NIC TCP + UDP offloads (LSO/RSC/USO/URO)
$DefaultRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    ForEach-Object {
        $ad = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
        if ($ad -and $ad.Status -eq "Up") {
            [PSCustomObject]@{ Metric = ($_.RouteMetric + $_.InterfaceMetric); Adapter = $ad }
        }
    } | Sort-Object Metric | Select-Object -First 1

if (-not $DefaultRoute) {
    Write-Error "Could not detect an active default-route network adapter."
    exit 1
}

$Adapter = $DefaultRoute.Adapter
$AdapterName = $Adapter.Name
$AdapterGuid = $Adapter.InterfaceGuid
$Lso = Get-NetAdapterLso -Name $AdapterName -ErrorAction SilentlyContinue
$Rsc = Get-NetAdapterRsc -Name $AdapterName -ErrorAction SilentlyContinue
$Adv = @(Get-NetAdapterAdvancedProperty -Name $AdapterName -ErrorAction SilentlyContinue)
$Uso4 = Get-AdvPropValue $Adv "*USOIPv4"
$Uso6 = Get-AdvPropValue $Adv "*USOIPv6"
$Uro = Get-AdvPropValue $Adv "*URO"

$OffloadJson = ([ordered]@{
    adapter_name   = $AdapterName
    interface_guid = $AdapterGuid
    lso_v2_ipv4    = if ($Lso) { if ($Lso.IPv4Enabled) { "Enabled" } else { "Disabled" } } else { "Unsupported" }
    lso_v2_ipv6    = if ($Lso) { if ($Lso.IPv6Enabled) { "Enabled" } else { "Disabled" } } else { "Unsupported" }
    rsc_ipv4       = if ($Rsc) { if ($Rsc.IPv4Enabled) { "Enabled" } else { "Disabled" } } else { "Unsupported" }
    rsc_ipv6       = if ($Rsc) { if ($Rsc.IPv6Enabled) { "Enabled" } else { "Disabled" } } else { "Unsupported" }
    uso_ipv4       = $Uso4
    uso_ipv6       = $Uso6
    uro            = $Uro
} | ConvertTo-Json -Compress)

# 6. Onboarding prompts + idempotent install_manifest.json write via shared collector.manifest CLI
$ComponentsJson = ([ordered]@{
    wireshark_tshark = [ordered]@{
        preexisting            = [bool]$PreWireshark
        installed_by_collector = [bool]$InstWireshark
        installer              = "winget"
        package_id             = "WiresharkFoundation.Wireshark"
    }
    npcap = [ordered]@{
        preexisting            = [bool]$PreNpcap
        installed_by_collector = [bool]$InstNpcap
        installer              = "winget_interactive"
        package_id             = "Insecure.Npcap"
        uninstaller_path       = "C:\Program Files\Npcap\uninstall.exe"
    }
    firefox = [ordered]@{
        preexisting            = [bool]$PreFirefox
        installed_by_collector = [bool]$InstFirefox
        installer              = "winget"
        package_id             = "Mozilla.Firefox"
        path                   = $FirefoxPath
    }
    chrome = [ordered]@{
        preexisting            = [bool]$PreChrome
        installed_by_collector = [bool]$InstChrome
        installer              = "winget"
        package_id             = "Google.Chrome"
        path                   = if ($ChromePath) { $ChromePath } else { $null }
    }
    python3 = [ordered]@{
        preexisting            = [bool]$PrePython
        installed_by_collector = [bool]$InstPython
        installer              = "winget"
        package_id             = "Python.Python.3.12"
        path                   = $PythonPath
    }
} | ConvertTo-Json -Depth 4 -Compress)

& $VenvPython -m collector.manifest onboard `
    --os windows `
    --manifest $ManifestPath `
    --venv-dir $VenvDir `
    --profile-dir $ProfileDir `
    --chrome-profile-dir $ChromeProfileDir `
    --downloads-dir $DownloadsDir `
    --firefox-bin $FirefoxPath `
    --chrome-bin $(if ($ChromePath) { $ChromePath } else { "" }) `
    --components-json $ComponentsJson `
    --offload-json $OffloadJson
if ($LASTEXITCODE -ne 0) {
    throw "Onboarding CLI exited with code $LASTEXITCODE."
}

# 7. One-time DRM & Login Init at NORMAL (non-elevated) user integrity (NEVER elevated Firefox!)
$HasNetflix = (& $VenvPython -m collector.manifest get-has-netflix --manifest $ManifestPath).Trim()
$LoginUrls = @(
    "https://open.spotify.com/",
    "https://accounts.google.com/",
    "https://discord.com/app",
    "https://teams.microsoft.com/",
    "https://app.zoom.us/wc"
)
if ($HasNetflix -eq "true") {
    $LoginUrls += "https://www.netflix.com/login"
}
$UrlArgString = $LoginUrls -join " "

Write-Host ""
Write-Host "=== One-Time Firefox DRM & Login Initialization (Normal User Integrity) ===" -ForegroundColor Cyan
Write-Host "This opens an isolated collector Firefox window (non-elevated) with tabs for:"
Write-Host "  - Spotify Web (leave open ~15s so Firefox downloads Widevine DRM automatically)"
Write-Host "  - Google (Meet + Drive), Discord Web, MS Teams, Zoom Web$(if ($HasNetflix -eq 'true') { ', Netflix' })"
$launchChoice = Read-Host "Launch isolated Firefox now? [Y/n]"
if ($launchChoice -notmatch "^[Nn]$") {
    # De-elevate via Explorer shell COM object so Firefox runs at Medium Integrity
    $shell = New-Object -ComObject Shell.Application
    $shell.ShellExecute($FirefoxPath, "--no-remote --profile `"$ProfileDir`" $UrlArgString", "", "open", 1)
    Write-Host ""
    Write-Host "--------------------------------------------------------------------------" -ForegroundColor Yellow
    Write-Host "  [WAITING] Isolated Firefox is now open." -ForegroundColor Yellow
    Write-Host "  1. Sign in once to each platform tab you will capture." -ForegroundColor Yellow
    Write-Host "  2. Wait ~15s on Spotify (or check about:addons -> Plugins -> Widevine)." -ForegroundColor Yellow
    Write-Host "  3. CLOSE the isolated Firefox window, then press Enter below." -ForegroundColor Yellow
    Write-Host "--------------------------------------------------------------------------" -ForegroundColor Yellow
    Read-Host "Press Enter AFTER you finish logging in and closing the isolated Firefox window"
    & $VenvPython -m collector.manifest mark-drm-initialized --manifest $ManifestPath
    Write-Host "[OK] Recorded drm_initialized=true in $ManifestPath" -ForegroundColor Green
}

# 8. One-time isolated Chrome login for Messenger Call (normal user integrity)
if ($ChromePath) {
    Write-Host ""
    Write-Host "=== One-Time Chrome Login for Messenger Call (Normal User Integrity) ===" -ForegroundColor Cyan
    Write-Host "Meta blocks Firefox WebRTC calls, so Messenger Call runs in an isolated Chrome profile."
    $launchChrome = Read-Host "Launch isolated Chrome to sign into Facebook Messages now? [Y/n]"
    if ($launchChrome -notmatch "^[Nn]$") {
        $shell = New-Object -ComObject Shell.Application
        $shell.ShellExecute($ChromePath, "--user-data-dir=`"$ChromeProfileDir`" --no-first-run --no-default-browser-check https://www.facebook.com/messages", "", "open", 1)
        Read-Host "Sign into Facebook Messages, CLOSE isolated Chrome, then press Enter"
    }
}

Write-Host ""
Write-Host "[DONE] Windows setup complete!" -ForegroundColor Green
Write-Host "Open a NORMAL (non-Admin) PowerShell to run:"
Write-Host "  Check progress : $VenvDir\Scripts\ppqos-status.exe"
Write-Host "  Start collector: $VenvDir\Scripts\ppqos-collect.exe"
Write-Host "  Teardown later : powershell -ExecutionPolicy Bypass -File .\cleanup.ps1 (in Admin PowerShell)"
