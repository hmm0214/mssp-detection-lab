# LR-WS01 stage 1 (lab 2, adapted from lab 1 (wazuh-soc-lab) WS01) — runs once at first logon (from the config ISO).
# Sets the static IP, waits for LR-DC01, joins lotus.internal (OU Corp\Workstations),
# then installs VMware Tools LAST and reboots (the Tools installer may reboot the VM
# by itself, so nothing important comes after it). Check the result with
# PartOfDomain / Test-ComputerSecureChannel: the transcript can be cut off by the reboot.
# __DOMAIN_ADMIN_PASSWORD__ is replaced at ISO build time from .env (never committed).
# This script is NOT copied to disk, so the password stays on the config ISO only.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\soclab | Out-Null
Start-Transcript -Path C:\soclab\stage1.log -Append
$src = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host '== Network'
$nic = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1
if (-not $nic) { $nic = Get-NetAdapter -Physical | Select-Object -First 1 }
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.21.10.21 -PrefixLength 24 -DefaultGateway 10.21.10.254
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 10.21.10.10
Set-NetConnectionProfile -InterfaceIndex $nic.ifIndex -NetworkCategory Private -ErrorAction SilentlyContinue
Rename-NetAdapter -Name $nic.Name -NewName 'LOTUS' -ErrorAction SilentlyContinue

Write-Host '== Quality of life'
Set-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -Enabled True -ErrorAction SilentlyContinue
powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 0

Write-Host '== WinRM for the MSSP SOC (10.20.30.0/24 via FW02)'
Enable-PSRemoting -Force -SkipNetworkProfileCheck
New-NetFirewallRule -Name 'LAB2-WinRM-SOC' -DisplayName 'WinRM from MSSP SOC (lab 2)' -Direction Inbound -Protocol TCP `
    -LocalPort 5985 -RemoteAddress 10.20.30.0/24 -Profile Any -Action Allow -ErrorAction SilentlyContinue | Out-Null

Write-Host '== Wait for LR-DC01 (LDAP 389), up to 30 min'
$deadline = (Get-Date).AddMinutes(30)
while ((Get-Date) -lt $deadline) {
    if ((Test-NetConnection 10.21.10.10 -Port 389 -WarningAction SilentlyContinue).TcpTestSucceeded) { break }
    Start-Sleep 20
}
w32tm /resync /force | Out-Null

Write-Host '== Domain join'
$cred = New-Object System.Management.Automation.PSCredential('LOTUS\Administrator',
    (ConvertTo-SecureString '__DOMAIN_ADMIN_PASSWORD__' -AsPlainText -Force))
$ou = 'OU=Workstations,OU=Corp,DC=lotus,DC=internal'
for ($i = 1; $i -le 10; $i++) {
    try {
        Add-Computer -DomainName 'lotus.internal' -OUPath $ou -Credential $cred -ErrorAction Stop
        Write-Host 'JOINED'
        break
    } catch {
        Write-Host "join attempt $i failed: $($_.Exception.Message)"
        Start-Sleep 30
    }
}
Write-Host '== VMware Tools (may reboot by itself)'
Stop-Transcript
Start-Process "$src\vmtools-setup.exe" -ArgumentList '/S /v"/qn REBOOT=R ADDLOCAL=ALL"' -Wait
Restart-Computer -Force
