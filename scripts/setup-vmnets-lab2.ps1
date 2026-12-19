# Configures VMnet14-17 for SOC lab 2 (MSSP). Lab 1 (wazuh-soc-lab) uses VMnet10-13; Windows VMware supports only VMnet0-19.
# Run elevated (right-click PowerShell -> Run as administrator). Close the Virtual Network Editor first.
#   .\setup-vmnets-lab2.ps1            apply
#   .\setup-vmnets-lab2.ps1 -WhatIf    only export current config and show what would change
[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $dir 'setup-vmnets-lab2.log'
$v   = 'C:\Program Files\VMware\VMware Workstation\vnetlib.exe'

# VMnet -> subnet. Only the SOC zone gets a host adapter (host = .1, gateway OPNsense = .254)
$nets = [ordered]@{
    14 = @{ Zone = 'MSSP-SOC'; Subnet = '10.20.30.0'; HostIP = '10.20.30.1' }
    15 = @{ Zone = 'CUST-A';   Subnet = '10.21.10.0'; HostIP = $null }
    16 = @{ Zone = 'CUST-B';   Subnet = '10.22.10.0'; HostIP = $null }
    17 = @{ Zone = 'ATTACK';   Subnet = '10.20.40.0'; HostIP = $null }
}

function Invoke-Vnetlib([string[]]$cmdArgs) {
    $out = & $v -- @cmdArgs 2>&1 | Out-String
    "[$LASTEXITCODE] vnetlib -- $($cmdArgs -join ' ')  $out".Trim() | Add-Content $log -WhatIf:$false
}

if (-not (Test-Path $v)) { throw "vnetlib.exe not found at $v - is VMware Workstation installed?" }

"=== $(Get-Date)" | Set-Content $log -WhatIf:$false
Invoke-Vnetlib @('export', (Join-Path $dir 'vmnet-lab2-backup-before.txt'))

# Warn if a VMnet already exists (it would be reconfigured)
$before = Get-Content (Join-Path $dir 'vmnet-lab2-backup-before.txt') -ErrorAction SilentlyContinue
foreach ($n in $nets.Keys) {
    $existing = $before | Select-String -Pattern "^add vnet vmnet$n\b"
    if ($existing) {
        Write-Warning "vmnet$n already exists - check $dir\vmnet-lab2-backup-before.txt; it will be reconfigured."
    }
}

if (-not $PSCmdlet.ShouldProcess('VMnet14-17', 'create host-only networks')) {
    $nets.GetEnumerator() | ForEach-Object {
        "vmnet{0,-3} {1,-9} {2}/24  host adapter: {3}" -f $_.Key, $_.Value.Zone, $_.Value.Subnet, ($(if ($_.Value.HostIP) { $_.Value.HostIP } else { 'none' }))
    }
    return
}

# The open Virtual Network Editor would overwrite our changes when closed
Get-Process vmnetcfg -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1

# Iterate entries: $nets[14] on an [ordered] dictionary is a POSITIONAL index (-> $null), not the key 14
foreach ($e in $nets.GetEnumerator()) {
    $net = "vmnet$($e.Key)"
    Invoke-Vnetlib @('add', 'vnet', $net)
    Invoke-Vnetlib @('set', 'vnet', $net, 'addr', $e.Value.Subnet)
    Invoke-Vnetlib @('set', 'vnet', $net, 'mask', '255.255.255.0')
    if ($e.Value.HostIP) {
        Invoke-Vnetlib @('add', 'adapter', $net)
        Invoke-Vnetlib @('set', 'adapter', $net, 'addr', $e.Value.HostIP)
        Invoke-Vnetlib @('set', 'adapter', $net, 'mask', '255.255.255.0')
        Invoke-Vnetlib @('update', 'adapter', $net)
    }
}

Invoke-Vnetlib @('export', (Join-Path $dir 'vmnet-lab2-after.txt'))
"=== done" | Add-Content $log -WhatIf:$false
Write-Host "Done. Log: $log"
Write-Host "Check: ipconfig should show 'VMware Network Adapter VMnet14' with 10.20.30.1"
