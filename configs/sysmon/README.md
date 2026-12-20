# Sysmon config

LR-DC01 and LR-WS01 run the default merged config of [sysmon-modular](https://github.com/olafhartong/sysmon-modular), release `configs-a45dedb13a43`:

```powershell
Invoke-WebRequest https://github.com/olafhartong/sysmon-modular/releases/download/configs-a45dedb13a43/sysmonconfig.xml -OutFile configs\sysmon\sysmonconfig.xml
(Get-FileHash configs\sysmon\sysmonconfig.xml).Hash   # 64BEC37BA849C5F2934A55D2A29E7DDFAE46A30D56F7F2908D1F8A454898797E
```

`scripts/enroll-windows.py` copies it to each host and `scripts/win-edr-setup.ps1` installs Sysmon with it.
