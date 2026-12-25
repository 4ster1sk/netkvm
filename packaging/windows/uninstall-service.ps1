#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stop and uninstall the netkvm-clientd Windows Service.
#>
param(
    [string]$ServiceName = "netkvm-clientd"
)

$ErrorActionPreference = "Stop"

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Write-Host "Removed Windows service '$ServiceName'."
} else {
    Write-Host "Windows service '$ServiceName' is not installed."
}

$ruleName = "netkvm-clientd (TCP-In)"
if (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue) {
    Remove-NetFirewallRule -DisplayName $ruleName
    Write-Host "Removed firewall rule '$ruleName'."
}
