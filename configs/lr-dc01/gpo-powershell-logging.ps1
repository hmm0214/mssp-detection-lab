# GPO "LAB-PowerShell-Logging": Script Block Logging for every computer in lotus.internal (Phase 2).
# Run on LR-DC01:  python scripts/labps.py dc01 -f configs/lr-dc01/gpo-powershell-logging.ps1
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy
$name = 'LAB-PowerShell-Logging'
$gpo = Get-GPO -Name $name -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $name -Comment 'Script Block Logging (event 4104) for detections' }
$key = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
Set-GPRegistryValue -Name $name -Key $key -ValueName EnableScriptBlockLogging -Type DWord -Value 1 | Out-Null
$domain = (Get-ADDomain).DistinguishedName
if (-not ((Get-GPInheritance -Target $domain).GpoLinks | Where-Object DisplayName -eq $name)) {
    New-GPLink -Name $name -Target $domain -LinkEnabled Yes | Out-Null
}
gpupdate /target:computer /force | Out-Null
"GPO $name linked to $domain; ScriptBlockLogging = " + (Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging').EnableScriptBlockLogging
