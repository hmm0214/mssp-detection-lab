# Splunk Universal Forwarder on a Lotus Retail Windows host (runs next to Elastic Agent: dual shipping).
# Run through:  python scripts/install-splunk-uf.py dc01|ws01
# Expects (copied by install-splunk-uf.py):
#   C:\soclab\splunk\inputs.conf    configs/splunk/inputs-uf-lotus-windows.conf
#   C:\soclab\splunk\outputs.conf   configs/splunk/outputs-uf.conf
#   C:\soclab\splunk\uf-admin.txt   local UF admin password (deleted after use)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dir = 'C:\soclab\splunk'
$msiUrl = 'https://download.splunk.com/products/universalforwarder/releases/10.9.0.3/windows/splunkforwarder-10.9.0.3-ea9017c935fa-windows-x64.msi'
$home_ = 'C:\Program Files\SplunkUniversalForwarder'

if (-not (Get-Service SplunkForwarder -ErrorAction SilentlyContinue)) {
    $msi = "$dir\splunkforwarder.msi"
    Invoke-WebRequest $msiUrl -OutFile $msi
    $pw = (Get-Content "$dir\uf-admin.txt" -Raw).Trim()
    # LocalSystem: the Security event log needs SeSecurityPrivilege
    $args_ = "/i `"$msi`" AGREETOLICENSE=Yes USE_LOCAL_SYSTEM=1 SPLUNKUSERNAME=admin SPLUNKPASSWORD=$pw LAUNCHSPLUNK=0 SERVICESTARTTYPE=auto /quiet /norestart"
    $p = Start-Process msiexec.exe -ArgumentList $args_ -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec exit code $($p.ExitCode)" }
    Remove-Item $msi -Force
    'splunk uf: installed'
} else {
    'splunk uf: already installed'
}
Remove-Item "$dir\uf-admin.txt" -Force -ErrorAction SilentlyContinue

$app = "$home_\etc\apps\mssp_lotus_inputs\local"
New-Item -ItemType Directory -Force $app | Out-Null
Copy-Item "$dir\inputs.conf" "$app\inputs.conf" -Force
Copy-Item "$dir\outputs.conf" "$home_\etc\system\local\outputs.conf" -Force
Restart-Service SplunkForwarder
Start-Sleep 5
"splunk uf service: $((Get-Service SplunkForwarder).Status)"
