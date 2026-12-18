# Windows endpoints and mixed estates

Requires `yara64.exe` (from the official YARA release) and the ARTEX YARA rules saved as `artex.yar`.

## 1. Windows agent

Copy files:

| File | Destination |
|---|---|
| `yara64.exe` | `C:\Program Files (x86)\ossec-agent\ruleset\yara\` |
| `artex.yar` | `C:\Program Files (x86)\ossec-agent\ruleset\yara\` |
| `active-response/windows/yara.cmd` | `C:\Program Files (x86)\ossec-agent\active-response\bin\` |
| `active-response/windows/yara.ps1` | `C:\Program Files (x86)\ossec-agent\active-response\bin\` |

Agent `ossec.conf`, inside `<syscheck>`:

```xml
<directories realtime="yes" check_all="yes">C:\inetpub\wwwroot,C:\Windows\Temp,C:\Users\Public,C:\ProgramData</directories>
```

Read the active-response log:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>active-response\active-responses.log</location>
</localfile>
```

IIS logs, if relevant:

```xml
<localfile>
  <log_format>iis</log_format>
  <location>C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log</location>
</localfile>
```

Restart the agent: `Restart-Service WazuhSvc`

## 2. Manager (mixed estate)

Append `artex_wazuh_os_triggers.xml` to `local_rules.xml`. Then replace the active-response block from the README with one block per OS so each script only runs on its own platform:

```xml
<command>
  <name>yara_linux</name>
  <executable>yara.sh</executable>
  <extra_args>-</extra_args>
  <timeout_allowed>no</timeout_allowed>
</command>

<command>
  <name>yara_windows</name>
  <executable>yara.cmd</executable>
  <extra_args>-</extra_args>
  <timeout_allowed>no</timeout_allowed>
</command>

<active-response>
  <command>yara_linux</command>
  <location>local</location>
  <rules_id>100511</rules_id>
</active-response>

<active-response>
  <command>yara_windows</command>
  <location>local</location>
  <rules_id>100510</rules_id>
</active-response>
```

The decoder and rules 100505 and 100506 from the README work unchanged.

Trade-off: FIM events that already match 100503 (probe filename) or 100504 (known hash) alert as those rules and do not also trigger a YARA scan. Both are already detections.

Validate, then restart: `/var/ossec/bin/wazuh-analysisd -t` and `systemctl restart wazuh-manager`

## 3. Test (PowerShell on the Windows agent)

```powershell
Set-Content -Path C:\Windows\Temp\test_probe.txt -Value "ARTEX_WRITE_PROBE"
```

Expected: rule 100505 (YARA match on `ARTEX_Probe_Artifacts_In_Files`).

If nothing fires, check `C:\Program Files (x86)\ossec-agent\active-response\active-responses.log` for a `wazuh-yara: ERROR` line, and `ossec.log` for active-response execution errors.

## Notes

- File paths containing spaces are logged intact but the decoder captures only up to the first space. Rule 100505 still fires on the YARA rule name.
- Untested in production. Validate on a lab agent first.
