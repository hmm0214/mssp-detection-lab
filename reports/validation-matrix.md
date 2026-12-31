# Detection validation matrix

Emulation window `2026-12-31T07:58:46Z` .. `2026-12-31T08:10:56Z`

**19/22** executed steps detected in at least one SIEM; **19/22** in both. Each cell re-runs the deployed detection over the emulation window.

| Technique | Tenant | Emulated step | Reliability | Elastic | Splunk | Rule |
|---|---|---|---|:--:|:--:|---|
| T1059.001/T1027.010 | lotus | lotus-encoded-powershell | high | ✅ | ✅ | `proc_creation_win_powershell_encoded_command` |
| T1047 | lotus | lotus-wmic-process-create | high | ❌ | ❌ | `proc_creation_win_wmic_process_call_create` |
| T1053.005 | lotus | lotus-schtasks-persistence | high | ✅ | ✅ | `proc_creation_win_schtasks_persistence` |
| T1197 | lotus | lotus-bitsadmin-download | high | ✅ | ✅ | `proc_creation_win_bitsadmin_download` |
| T1218.010 | lotus | lotus-regsvr32-scriptlet | high | ✅ | ✅ | `proc_creation_win_regsvr32_remote_scriptlet` |
| T1105 | lotus | lotus-certutil-download | high | ✅ | ✅ | `proc_creation_win_certutil_download` |
| T1087.002 | lotus | lotus-sharphound-collection | high | ✅ | ✅ | `proc_creation_win_sharphound_collection` |
| T1490 | lotus | lotus-shadow-copy-deletion | high | ✅ | ✅ | `proc_creation_win_shadow_copy_deletion` |
| T1547.001 | lotus | lotus-run-key-persistence | medium | ✅ | ✅ | `registry_set_win_run_key_suspicious_path` |
| T1136.001 | lotus | lotus-net-user-add | high | ✅ | ✅ | `proc_creation_win_net_user_or_group_add` |
| T1003.001 | lotus | lotus-mimikatz-commandline | high | ✅ | ✅ | `proc_creation_win_mimikatz_commandline` |
| T1685 | lotus | lotus-amsi-bypass | medium | ✅ | ✅ | `posh_ps_amsi_bypass` |
| T1558.003 | lotus | lotus-kerberoasting-rc4 | medium | ❌ | ❌ | `win_security_kerberoasting_rc4_service_ticket` |
| T1098 | lotus | lotus-privileged-group-add | medium | ❌ | ❌ | `win_security_privileged_group_member_added` |
| T1685.005 | lotus | lotus-audit-log-cleared | high | ✅ | ✅ | `win_security_audit_log_cleared` |
| T1190 | mekong | mekong-sqli | high | ✅ | ✅ | `web_sqli_patterns` |
| T1190 | mekong | mekong-path-traversal | high | ✅ | ✅ | `web_path_traversal` |
| T1595.002 | mekong | mekong-scanner-ua | high | ✅ | ✅ | `web_scanner_user_agent` |
| T1190 | mekong | mekong-os-command-injection | high | ✅ | ✅ | `web_os_command_injection` |
| T1059.004 | mekong | mekong-download-pipe-shell | high | ✅ | ✅ | `proc_creation_lnx_download_pipe_shell` |
| T1059.004 | mekong | mekong-reverse-shell | high | ✅ | ✅ | `proc_creation_lnx_reverse_shell` |
| T1003.008 | mekong | mekong-shadow-file-access | high | ✅ | ✅ | `proc_creation_lnx_shadow_file_access` |

✅ detected · ❌ not detected · ⚠ query error · — step not run (host offline)
