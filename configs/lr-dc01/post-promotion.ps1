# LR-DC01 post-promotion tasks (run as LOTUS\Administrator after the DC reboot, via scripts/labps.py).
# Adapted from lab 1 (wazuh-soc-lab) DC01.
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory, DnsServer, GroupPolicy

Write-Output '== Time: PDC emulator syncs from public NTP (Kerberos needs < 5 min skew)'
w32tm /config /manualpeerlist:"0.pool.ntp.org 1.pool.ntp.org time.cloudflare.com" /syncfromflags:manual /reliable:yes /update | Out-String
Restart-Service w32time
w32tm /resync /force | Out-String
Start-Sleep 5
"time now: $(Get-Date)"

Write-Output '== DNS forwarders'
Set-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8
(Get-DnsServerForwarder).IPAddress | ForEach-Object { "forwarder $_" }
"resolve: " + ((Resolve-DnsName www.microsoft.com -Type A -ErrorAction SilentlyContinue | Select-Object -First 1).Name)

Write-Output '== Populate AD'
# stage1 copied ad-populate.ps1 from the config ISO to C:\soclab
& C:\soclab\ad-populate.ps1 -Seed 2026 -CredsFile C:\soclab\lab-credentials.csv 6>&1

Write-Output '== Summary'
"users: $((Get-ADUser -Filter *).Count)  OUs: $((Get-ADOrganizationalUnit -Filter *).Count)"

Write-Output '== Remove stage1 copy (it contains the DSRM password)'
Remove-Item C:\soclab\stage1.ps1 -Force -ErrorAction SilentlyContinue
