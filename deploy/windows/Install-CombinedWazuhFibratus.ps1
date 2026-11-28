<#
.SYNOPSIS
    Combined Wazuh Agent + Fibratus EDR + Windows Defender integration installer for Windows.
.DESCRIPTION
    Installs and configures the upstream Wazuh Windows Agent and Fibratus EDR side-by-side,
    wires Fibratus JSON logs and Windows Defender Operational events into ossec.conf,
    sets services to Automatic startup, and installs/launches the taskbar tray indicator.
.PARAMETER ManagerIP
    IP address or hostname of the Wazuh Manager server.
.PARAMETER AgentName
    Name for this Windows agent in Wazuh (defaults to computer hostname).
.PARAMETER AgentGroup
    Optional Wazuh agent group assigned at enrollment (e.g., "windows-edr").
.PARAMETER RegistrationPassword
    Optional authd registration password if required by the Wazuh Manager.
.PARAMETER WazuhVersion
    Upstream Wazuh MSI version (default: 4.9.2-1).
.PARAMETER FibratusVersion
    Fibratus release version (default: 2.3.0).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ManagerIP,

    [Parameter(Mandatory = $false)]
    [string]$AgentName = $env:COMPUTERNAME,

    [Parameter(Mandatory = $false)]
    [string]$AgentGroup = "",

    [Parameter(Mandatory = $false)]
    [string]$RegistrationPassword = "",

    [Parameter(Mandatory = $false)]
    [string]$WazuhVersion = "4.9.2-1",

    [Parameter(Mandatory = $false)]
    [string]$FibratusVersion = "2.3.0"
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in an elevated Administrator PowerShell session."
}

$WorkDir = Join-Path $env:TEMP "wazuh-fibratus-setup"
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

Write-Host "[1/5] Checking/Installing Wazuh Agent ($WazuhVersion)..." -ForegroundColor Cyan
$WazuhDir = "C:\Program Files (x86)\ossec-agent"
if (-not (Test-Path (Join-Path $WazuhDir "wazuh-agent.exe"))) {
    $WazuhMsi = Join-Path $WorkDir "wazuh-agent-$WazuhVersion.msi"
    $WazuhUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi"
    Invoke-WebRequest -Uri $WazuhUrl -OutFile $WazuhMsi
    $MsiArgs = "/i `"$WazuhMsi`" /q WAZUH_MANAGER=`"$ManagerIP`" WAZUH_AGENT_NAME=`"$AgentName`""
    if ($AgentGroup -ne "") { $MsiArgs += " WAZUH_AGENT_GROUP=`"$AgentGroup`"" }
    if ($RegistrationPassword -ne "") { $MsiArgs += " WAZUH_REGISTRATION_PASSWORD=`"$RegistrationPassword`"" }
    Start-Process msiexec.exe -Wait -ArgumentList $MsiArgs
} else {
    Write-Host "  Wazuh Agent already installed."
}

$OssecConf = Join-Path $WazuhDir "ossec.conf"
if (Test-Path $OssecConf) {
    $ConfRaw = Get-Content -Path $OssecConf -Raw
    $ConfRaw = $ConfRaw -replace "<address>.*?</address>", "<address>$ManagerIP</address>"
    Set-Content -Path $OssecConf -Value $ConfRaw -Encoding UTF8
}

$ClientKeys = Join-Path $WazuhDir "client.keys"
if ((-not (Test-Path $ClientKeys)) -or ((Get-Item $ClientKeys).Length -eq 0)) {
    $AuthArgs = @("-m", $ManagerIP, "-A", $AgentName)
    if ($AgentGroup -ne "") { $AuthArgs += @("-G", $AgentGroup) }
    if ($RegistrationPassword -ne "") { $AuthArgs += @("-P", $RegistrationPassword) }
    $AgentAuth = Join-Path $WazuhDir "agent-auth.exe"
    if (Test-Path $AgentAuth) {
        & $AgentAuth @AuthArgs | Out-Null
    }
}

Write-Host "[2/5] Checking/Installing Fibratus ($FibratusVersion)..." -ForegroundColor Cyan
$FibratusBin = "C:\Program Files\Fibratus\Bin\fibratus.exe"
if (-not (Test-Path $FibratusBin)) {
    $FibratusMsi = Join-Path $WorkDir "fibratus-$FibratusVersion-amd64.msi"
    $FibratusUrl = "https://github.com/rabbitstack/fibratus/releases/download/v$FibratusVersion/fibratus-$FibratusVersion-amd64.msi"
    Invoke-WebRequest -Uri $FibratusUrl -OutFile $FibratusMsi
    Start-Process msiexec.exe -Wait -ArgumentList "/i `"$FibratusMsi`" /q"
} else {
    Write-Host "  Fibratus already installed."
}

Write-Host "[3/5] Configuring Fibratus JSON output and Windows Defender eventchannel..." -ForegroundColor Cyan
$FibratusLogDir = "C:\ProgramData\Fibratus\Logs"
New-Item -ItemType Directory -Force -Path $FibratusLogDir | Out-Null
$EventsJson = Join-Path $FibratusLogDir "events.json"
if (-not (Test-Path $EventsJson)) {
    New-Item -ItemType File -Force -Path $EventsJson | Out-Null
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Copy-Item -Path (Join-Path $ScriptDir "fibratus.yml") -Destination "C:\Program Files\Fibratus\fibratus.yml" -Force

$ConfContent = Get-Content -Path $OssecConf -Raw
if ($ConfContent -notmatch [regex]::Escape($EventsJson)) {
    $Snippet = Get-Content -Path (Join-Path $ScriptDir "ossec-fibratus-localfile.conf") -Raw
    $ConfContent = $ConfContent -replace "</ossec_config>", "`r`n$Snippet`r`n</ossec_config>"
    Write-Host "  Added Fibratus localfile to ossec.conf"
}
if ($ConfContent -notmatch "Microsoft-Windows-Windows Defender/Operational") {
    $DefSnippet = Get-Content -Path (Join-Path $ScriptDir "ossec-defender-localfile.conf") -Raw
    $ConfContent = $ConfContent -replace "</ossec_config>", "`r`n$DefSnippet`r`n</ossec_config>"
    Write-Host "  Added Windows Defender eventchannel to ossec.conf"
}
Set-Content -Path $OssecConf -Value $ConfContent -Encoding UTF8

Write-Host "[4/5] Installing and launching unified Windows taskbar tray indicator..." -ForegroundColor Cyan
$TrayDir = "C:\ProgramData\WazuhFibratus"
New-Item -ItemType Directory -Force -Path $TrayDir | Out-Null
$TrayScript = Join-Path $TrayDir "EdrTray.ps1"
Copy-Item -Path (Join-Path $ScriptDir "tray\EdrTray.ps1") -Destination $TrayScript -Force

$StartupDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp"
$ShortcutPath = Join-Path $StartupDir "WazuhFibratusTray.lnk"
$Wsh = New-Object -ComObject WScript.Shell
$Sc = $Wsh.CreateShortcut($ShortcutPath)
$Sc.TargetPath = "powershell.exe"
$Sc.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$TrayScript`""
$Sc.WindowStyle = 7
$Sc.Save()

Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$TrayScript`""

Write-Host "[5/5] Enabling Automatic startup and starting Fibratus and Wazuh Agent services..." -ForegroundColor Cyan
Set-Service -Name "Fibratus" -StartupType Automatic -ErrorAction SilentlyContinue
Set-Service -Name "WazuhSvc" -StartupType Automatic -ErrorAction SilentlyContinue
Restart-Service -Name "Fibratus" -ErrorAction SilentlyContinue
if ((Get-Service -Name "Fibratus" -ErrorAction SilentlyContinue).Status -ne "Running") {
    Start-Service -Name "Fibratus"
}
Restart-Service -Name "WazuhSvc"

Write-Host "Combined Windows deployment complete. Manager: $ManagerIP | Agent: $AgentName" -ForegroundColor Green
