# Sysmon + Elastic Agent (Elastic Defend) on a Lotus Retail Windows host.
# Run through:  python scripts/labps.py dc01|ws01 -f scripts/win-edr-setup.ps1
# Expects (copied by scripts/enroll-windows.py):
#   C:\soclab\edr\ca.crt            lab CA (Elasticsearch / Fleet Server certificates)
#   C:\soclab\edr\sysmonconfig.xml  configs/sysmon/sysmonconfig.xml
#   C:\soclab\edr\token.txt         Fleet enrollment token of policy lotus-windows (deleted after use)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dir = 'C:\soclab\edr'
$agentVersion = '9.6.0'
$fleetUrl = 'https://10.20.30.10:8220'

# Native tools write banners to stderr; run them through cmd and fail on the exit code instead.
function Invoke-Native([string]$cmdline) {
    $out = cmd /c "$cmdline 2>&1"
    if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 5; throw "failed ($LASTEXITCODE): $($cmdline.Split(' ')[0])" }
    $out
}

# --- Sysmon
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile "$dir\Sysmon.zip"
    Expand-Archive "$dir\Sysmon.zip" C:\Tools\Sysmon -Force
    Invoke-Native "C:\Tools\Sysmon\Sysmon64.exe -accepteula -i $dir\sysmonconfig.xml" | Out-Null
    'sysmon: installed'
} else {
    Invoke-Native "C:\Tools\Sysmon\Sysmon64.exe -c $dir\sysmonconfig.xml" | Out-Null
    'sysmon: config updated'
}
"sysmon service: $((Get-Service Sysmon64).Status)"

# --- Trust the lab CA machine-wide (Elastic Defend and the agent also get it explicitly)
Import-Certificate -FilePath "$dir\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null

# --- Elastic Agent
if (Get-Service 'Elastic Agent' -ErrorAction SilentlyContinue) {
    'elastic agent: already installed'
} else {
    $zip = "$dir\elastic-agent.zip"
    Invoke-WebRequest "https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-$agentVersion-windows-x86_64.zip" -OutFile $zip
    Expand-Archive $zip $dir -Force
    $token = (Get-Content "$dir\token.txt" -Raw).Trim()
    Invoke-Native "$dir\elastic-agent-$agentVersion-windows-x86_64\elastic-agent.exe install --non-interactive --url=$fleetUrl --enrollment-token=$token --certificate-authorities=$dir\ca.crt" |
        Select-String -Pattern 'Successfully|Error|error' | ForEach-Object { $_.Line -replace [regex]::Escape($token), '***' }
    Remove-Item $zip, "$dir\elastic-agent-$agentVersion-windows-x86_64" -Recurse -Force
}
Remove-Item "$dir\token.txt" -Force -ErrorAction SilentlyContinue
"elastic agent service: $((Get-Service 'Elastic Agent').Status)"
