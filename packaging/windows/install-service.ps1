#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install and start the netkvm-clientd Windows Service.
#>
param(
    [string]$BinaryPath = "$env:ProgramFiles\netkvm\netkvm-clientd.exe",
    [string]$ConfigDir = "$env:ProgramData\netkvm",
    [string]$Bind = "0.0.0.0:24800",
    [string]$ServiceName = "netkvm-clientd"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BinaryPath)) {
    throw "netkvm-clientd binary not found at: $BinaryPath"
}

if (-not (Test-Path $ConfigDir)) {
    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
}

# Allow SendSAS(FALSE) from services (SoftwareSASGeneration = 1).
$policyKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
if (-not (Test-Path $policyKey)) {
    New-Item -Path $policyKey -Force | Out-Null
}
Set-ItemProperty -Path $policyKey -Name "SoftwareSASGeneration" -Type DWord -Value 1

$binPathArg = "`"$BinaryPath`" service --config-dir `"$ConfigDir`" --bind $Bind"

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

New-Service `
    -Name $ServiceName `
    -DisplayName "netkvm Client Daemon" `
    -Description "Receives encrypted keyboard and mouse events over mTLS 1.3." `
    -BinaryPathName $binPathArg `
    -StartupType Automatic | Out-Null

sc.exe failure $ServiceName reset= 86400 actions= restart/2000/restart/5000/restart/10000 | Out-Null

# Open Windows Firewall for mTLS input port (TCP 24800).
$ruleName = "netkvm-clientd (TCP-In)"
if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule `
        -DisplayName $ruleName `
        -Direction Inbound `
        -Protocol TCP `
        -LocalPort 24800 `
        -Action Allow | Out-Null
}

Start-Service -Name $ServiceName
Write-Host "Installed and started Windows service '$ServiceName'."
