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

Sysmon events, needed for rule 100508:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart the agent: `Restart-Service WazuhSvc`

## 2. Sysmon (for rule 100508)

Rule 100508 needs Sysmon Event ID 1 (process creation) from the endpoint.

Install if missing (from an elevated prompt, with a config file of your choice):

```
sysmon64.exe -accepteula -i sysmonconfig.xml
```

If your Sysmon config already logs all process creation (a `ProcessCreate` section with `onmatch="exclude"` and no exclusions), nothing to add.

If your config uses `onmatch="include"` for `ProcessCreate`, add this inside the existing include block so ARTEX-named processes are logged. Merge it into your config; do not replace your config with this snippet, because an include-only config drops every process not listed:

```xml
<ProcessCreate onmatch="include">
  <CommandLine condition="contains any">artex-pentest;artex-worker;artex-readonly;artex-verify;artex-enrich;scopeweaver</CommandLine>
  <Image condition="contains any">artex;scopeweaver</Image>
</ProcessCreate>
```

Apply the updated config: `sysmon64.exe -c sysmonconfig.xml`

Check that events arrive: in Event Viewer, Applications and Services Logs, Microsoft, Windows, Sysmon, Operational.

## 3. IIS user-agent detection (rules 100500 and 100501)

Rules 100500 and 100501 depend on Wazuh classifying IIS lines as web access logs (parent rule 31100). This has not been verified on a live IIS agent, so check it.

1. Confirm IIS logs the user agent. The default W3C fields include `cs(User-Agent)`. In IIS Manager, open Logging, then Select Fields, and verify User Agent is ticked.
2. On the manager, run `/var/ossec/bin/wazuh-logtest` and paste a sample line:

```
2026-12-18 03:00:00 10.0.0.5 GET /index.html - 443 - 203.0.113.9 artex-pentest/1.0 - 200 0 0 15
```

3. Read the result. If it shows rule 100500, nothing more to do. If it shows a different rule or none, append `artex_wazuh_iis_rules.xml` to `local_rules.xml`. Its fallback rules 100512 and 100513 match on the IIS log path (`W3SVC`) instead of the parent rule.
4. Run the sample again and confirm 100512 fires.

If both apply, only one alert fires per event, so you will not see duplicates.

## 4. Manager (mixed estate)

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

## 5. Test (PowerShell on the Windows agent)

YARA path:

```powershell
Set-Content -Path C:\Windows\Temp\test_probe.txt -Value "ARTEX_WRITE_PROBE"
```

Expected: rule 100505 (YARA match on `ARTEX_Probe_Artifacts_In_Files`).

Sysmon path (rule 100508): run a harmless process whose command line contains an ARTEX name, for example:

```powershell
cmd.exe /c echo artex-pentest
```

Expected: rule 100508, if your Sysmon config logs the process (see section 2).

If nothing fires, check `C:\Program Files (x86)\ossec-agent\active-response\active-responses.log` for a `wazuh-yara: ERROR` line, and `ossec.log` for active-response execution errors.

## Notes

- File paths containing spaces are logged intact but the decoder captures only up to the first space. Rule 100505 still fires on the YARA rule name.
- Untested in production. Validate on a lab agent first.
