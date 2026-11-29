<#
.SYNOPSIS
    Cleanly removes the Wazuh + Fibratus tray indicator and ossec.conf integrations on Windows.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in an elevated Administrator PowerShell session."
}

Write-Host "[1/4] Stopping taskbar tray indicator and removing Startup shortcut..." -ForegroundColor Cyan
Get-CimInstance Win32_Process -Filter "CommandLine LIKE '%EdrTray.ps1%'" -ErrorAction SilentlyContinue |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
$ShortcutPath = Join-Path (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp") "WazuhFibratusTray.lnk"
Remove-Item -Path $ShortcutPath -Force -ErrorAction SilentlyContinue
Remove-Item -Path "C:\ProgramData\WazuhFibratus" -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "[2/4] Stopping and disabling Fibratus service and removing custom containment rules..." -ForegroundColor Cyan
Stop-Service -Name "Fibratus" -ErrorAction SilentlyContinue
Set-Service -Name "Fibratus" -StartupType Disabled -ErrorAction SilentlyContinue
Remove-Item -Path "C:\Program Files\Fibratus\Rules\containment_*.yml" -Force -ErrorAction SilentlyContinue

Write-Host "[3/4] Cleaning Fibratus and Windows Defender entries from ossec.conf..." -ForegroundColor Cyan
$OssecConf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
if (Test-Path $OssecConf) {
    $Content = Get-Content -Path $OssecConf -Raw
    $Content = [regex]::Replace($Content, "(?s)\r?\n?<!--\s*Wazuh Agent (localfile|eventchannel) configuration for Fibratus.*?</localfile>\s*", "`r`n")
    $Content = [regex]::Replace($Content, "(?s)\r?\n?<!--\s*Wazuh Agent eventchannel configuration for Windows Defender.*?</localfile>\s*", "`r`n")
    Set-Content -Path $OssecConf -Value $Content -Encoding UTF8
}

Write-Host "[4/4] Restarting WazuhSvc..." -ForegroundColor Cyan
Restart-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
Write-Host "Uninstall complete." -ForegroundColor Green
