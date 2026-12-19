# LR-DC01 stage 1 (lab 2, adapted from lab 1 (wazuh-soc-lab) DC01) — runs once at first logon (from the config ISO).
# Installs VMware Tools, sets the static IP, installs AD DS and promotes the
# server to the first DC of lotus.internal (tenant Lotus Retail). The promotion reboots the machine.
# __DSRM_PASSWORD__ is replaced at ISO build time from .env (never committed).
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\soclab | Out-Null
Start-Transcript -Path C:\soclab\stage1.log -Append
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
Copy-Item "$src\*" C:\soclab\ -Recurse -Force -Exclude 'vmtools-setup.exe'

Write-Host '== VMware Tools'
Start-Process "$src\vmtools-setup.exe" -ArgumentList '/S /v"/qn REBOOT=R ADDLOCAL=ALL"' -Wait

Write-Host '== Network'
$nic = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1
if (-not $nic) { $nic = Get-NetAdapter -Physical | Select-Object -First 1 }
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.21.10.10 -PrefixLength 24 -DefaultGateway 10.21.10.254
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 1.1.1.1
Rename-NetAdapter -Name $nic.Name -NewName 'LOTUS' -ErrorAction SilentlyContinue

Write-Host '== Quality of life'
Get-ScheduledTask -TaskName ServerManager -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null
Set-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -Enabled True -ErrorAction SilentlyContinue

Write-Host '== WinRM for the MSSP SOC (10.20.30.0/24 via FW02); the laptop drives setup with scripts/labps.py'
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -RemoteAddress LocalSubnet, 10.20.30.0/24 -Profile Any -ErrorAction SilentlyContinue
New-NetFirewallRule -Name 'LAB2-WinRM-SOC' -DisplayName 'WinRM from MSSP SOC (lab 2)' -Direction Inbound -Protocol TCP `
    -LocalPort 5985 -RemoteAddress 10.20.30.0/24 -Profile Any -Action Allow -ErrorAction SilentlyContinue | Out-Null

Write-Host '== AD DS'
Install-WindowsFeature AD-Domain-Services, RSAT-AD-Tools, GPMC -IncludeManagementTools
$dsrm = ConvertTo-SecureString '__DSRM_PASSWORD__' -AsPlainText -Force
Install-ADDSForest -DomainName 'lotus.internal' -DomainNetbiosName 'LOTUS' -InstallDns `
    -SafeModeAdministratorPassword $dsrm -Force -NoRebootOnCompletion:$false
Stop-Transcript
