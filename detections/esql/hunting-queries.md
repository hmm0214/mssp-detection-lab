# Hunting queries (ES|QL + SPL side by side)

Each query exists in both languages: the same question asked of both SIEMs. Run them in Discover (ES|QL mode) or Splunk Search.

## 1. Rare parent → child process pairs on Lotus workstations
```esql
from logs-endpoint.events.process-lotus
| where event.action == "start"
| stats n = count(*), hosts = count_distinct(host.name) by process.parent.name, process.name
| where n < 5
| sort n asc
```
```spl
index=lotus_sysmon EventCode=1 | stats count dc(Computer) AS hosts BY ParentImage Image | where count<5 | sort count
```

## 2. Accounts logging on to many hosts (lateral movement)
```esql
from logs-system.security-lotus
| where event.code == "4624" and winlog.logon.type in ("Network", "RemoteInteractive")
| stats hosts = count_distinct(host.name) by user.name
| where hosts >= 3
| sort hosts desc
```
```spl
index=lotus_win EventCode=4624 (Logon_Type=3 OR Logon_Type=10) | stats dc(host) AS hosts BY TargetUserName | where hosts>=3 | sort - hosts
```

## 3. Mekong: IPs with many 4xx/5xx responses (scanning / fuzzing)
```esql
from logs-nginx.access-mekong
| stats total = count(*), errors = count(case(http.response.status_code >= 400, 1, null)), paths = count_distinct(url.path) by source.ip
| where errors > 50 or paths > 200
| sort errors desc
```
```spl
index=mekong_web sourcetype=access_combined | stats count AS total count(eval(status>=400)) AS errors dc(uri_path) AS paths BY clientip | where errors>50 OR paths>200 | sort - errors
```

## 4. PowerShell script blocks with download or execution primitives
```esql
from logs-windows.powershell_operational-lotus
| where event.code == "4104"
| where to_lower(powershell.file.script_block_text) rlike ".*(downloadstring|downloadfile|invoke-webrequest|iex|frombase64string).*"
| keep @timestamp, host.name, user.name, powershell.file.script_block_text
```
```spl
index=lotus_win EventCode=4104 | regex ScriptBlockText="(?i)(downloadstring|downloadfile|invoke-webrequest|iex|frombase64string)" | table _time host user ScriptBlockText
```
