# ARTEX Wazuh Detection

Wazuh rules, decoder and YARA active-response setup for detecting ARTEX agentic offensive framework activity (operator binaries, web consoles, probe artifacts, scanner traffic).

Contents:

- `artex_wazuh_rules.xml`: Wazuh rules, IDs 100500 to 100509
- `artex_wazuh_os_triggers.xml`: OS-specific YARA trigger rules 100510 and 100511 (mixed estates)
- `artex_wazuh_iis_rules.xml`: fallback IIS web-log rules 100512 and 100513
- `active-response/windows/`: `yara.cmd` and `yara.ps1` for Windows agents
- `WINDOWS.md`: full Windows setup (YARA, Sysmon, IIS, mixed estate, tests)
- This README: Linux deployment steps and the Windows agent configuration summary

## Credits and prerequisites

The YARA rules this set drives (`ARTEX_Operator_Binary_Strings`, `ARTEX_Console_Web_Assets`, `ARTEX_Backdoored_Console_Binary`, `ARTEX_Probe_Artifacts_In_Files`) were authored by ThreatDefence (2026-11-20) and are not redistributed here. Get them from the source and save them as `artex.yar` before deployment:

https://github.com/ThreatDefence/agentic-attack-detections/tree/main/frameworks/artex/yara

Check the repository's LICENSE before redistributing.

Requires: Wazuh 4.x. Linux endpoints need `yara` and `jq`. Windows endpoints need `yara64.exe`.

Untested in production. Validate on a lab agent first.

## What the rules detect

| Rule ID | Detects |
|---|---|
| 100500 | ARTEX user agents in Apache/Nginx access logs |
| 100501 | ARTEX probe placeholders and recon markers in web requests |
| 100502 | 5+ ARTEX user-agent hits from one source in 5 minutes (level 14) |
| 100503 | Probe-marker filenames in FIM |
| 100504 | SHA-256 match on the known backdoored console binary (level 15) |
| 100505 | Any `ARTEX_*` YARA rule match via active response |
| 100506 | Operator or backdoored-binary YARA match (level 14) |
| 100507 | Docker events referencing tomicdd/artex or congdonglinux/artex |
| 100508 | Sysmon process creation with ARTEX naming |
| 100509 | Linux auditd execution referencing ARTEX binaries |
| 100510, 100511 | YARA scan triggers for Windows and Linux FIM events (mixed estates) |
| 100512, 100513 | IIS fallback versions of 100500 and 100501 |

Rules 100507 to 100509 need the Docker listener, Sysmon and auditd respectively. Skip any you do not collect.

## 1. Endpoint (Linux agent)

```
apt install -y yara jq
mkdir -p /var/ossec/ruleset/yara
cp artex.yar /var/ossec/ruleset/yara/artex.yar
```

Active response script `/var/ossec/active-response/bin/yara.sh` (`artex.yar` is plain-text source rules, so no `-C`; that flag is only for rules precompiled with `yarac`):

```bash
#!/bin/bash
LOG=/var/ossec/logs/active-responses.log
RULES=/var/ossec/ruleset/yara/artex.yar
read INPUT_JSON
CMD=$(echo "$INPUT_JSON" | jq -r .command)
FILE=$(echo "$INPUT_JSON" | jq -r .parameters.alert.syscheck.path)

[ "$CMD" = "add" ] || exit 0
[ -f "$FILE" ] || exit 0

yara -w "$RULES" "$FILE" 2>/dev/null | while read -r line; do
  RULE=$(echo "$line" | awk '{print $1}')
  echo "wazuh-yara: INFO - Scan result: $RULE $FILE" >> "$LOG"
done
exit 0
```

```
chown root:wazuh /var/ossec/active-response/bin/yara.sh
chmod 750 /var/ossec/active-response/bin/yara.sh
```

Agent `ossec.conf`, inside `<syscheck>`:

```xml
<directories realtime="yes" check_all="yes">/var/www,/tmp,/opt,/dev/shm</directories>
```

Make sure the agent reads the active-response log:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/ossec/logs/active-responses.log</location>
</localfile>
```

Web servers: collect access logs, e.g.

```xml
<localfile>
  <log_format>apache</log_format>
  <location>/var/log/nginx/access.log</location>
</localfile>
```

## 2. Windows agent configuration (summary)

Full steps, Sysmon setup, IIS verification and tests are in `WINDOWS.md`.

Copy these files on the Windows endpoint:

| File | Destination |
|---|---|
| `yara64.exe` | `C:\Program Files (x86)\ossec-agent\ruleset\yara\` |
| `artex.yar` | `C:\Program Files (x86)\ossec-agent\ruleset\yara\` |
| `active-response/windows/yara.cmd` | `C:\Program Files (x86)\ossec-agent\active-response\bin\` |
| `active-response/windows/yara.ps1` | `C:\Program Files (x86)\ossec-agent\active-response\bin\` |

Agent `ossec.conf` additions:

```xml
<syscheck>
  <directories realtime="yes" check_all="yes">C:\inetpub\wwwroot,C:\Windows\Temp,C:\Users\Public,C:\ProgramData</directories>
</syscheck>

<!-- YARA match results written by yara.ps1 -->
<localfile>
  <log_format>syslog</log_format>
  <location>active-response\active-responses.log</location>
</localfile>

<!-- IIS access logs (web servers only) -->
<localfile>
  <log_format>iis</log_format>
  <location>C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log</location>
</localfile>

<!-- Sysmon process creation, needed for rule 100508 -->
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

If the agent already has a `<syscheck>` block, add the `<directories>` line to it instead of creating a second block. Skip the IIS and Sysmon entries on endpoints that do not have them.

Restart: `Restart-Service WazuhSvc`

Test from PowerShell:

```powershell
Set-Content -Path C:\Windows\Temp\test_probe.txt -Value "ARTEX_WRITE_PROBE"
```

Expected: rule 100505. Check `IIS` detection with `wazuh-logtest` as described in `WINDOWS.md`; use `artex_wazuh_iis_rules.xml` if rule 100500 does not fire.

## 3. Manager

`/var/ossec/etc/decoders/local_decoder.xml`:

```xml
<decoder name="yara_decoder">
  <prematch>wazuh-yara:</prematch>
</decoder>
<decoder name="yara_decoder1">
  <parent>yara_decoder</parent>
  <regex>wazuh-yara: (\S+) - Scan result: (\S+) (\S+)</regex>
  <order>log_type, yara_rule, yara_scanned_file</order>
</decoder>
```

Rules: append `artex_wazuh_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`.

Manager `ossec.conf`, trigger YARA on FIM events (Linux-only estate):

```xml
<command>
  <name>yara_linux</name>
  <executable>yara.sh</executable>
  <extra_args>-</extra_args>
  <timeout_allowed>no</timeout_allowed>
</command>

<active-response>
  <command>yara_linux</command>
  <location>local</location>
  <rules_id>550,554</rules_id>
</active-response>
```

Rules 550 (modified) and 554 (added) fire on all FIM events, so every new or changed file in the watched paths gets scanned. Keep the watched paths tight.

Mixed Windows and Linux estate: do not use the block above. Append `artex_wazuh_os_triggers.xml` and use the per-OS active-response blocks in `WINDOWS.md`.

Restart:

```
systemctl restart wazuh-manager
systemctl restart wazuh-agent    # on Linux endpoints
```

Validate config first: `/var/ossec/bin/wazuh-analysisd -t`

## 4. Test (Linux)

```
echo "ARTEX_WRITE_PROBE" > /tmp/test_probe.txt
curl -A "artex-pentest/1.0" http://<webserver>/
```

Expected: 100505 (YARA content match) and 100500 (user agent). Five curls in 5 minutes triggers 100502.

Dashboard search: `rule.groups: artex`

## Notes

- 100504 needs the SHA-256 field; FIM computes it with `check_all="yes"`.
- On any 100504, 100505 or 100506 hit: isolate, hash and preserve the file before analysis.
- Treat hits as leads. Pentesters' authorised tooling can match user-agent and probe rules.

Maintained by Dr. Abdul Shareef Pallivalappil, TALFOR Cybersecurity & Digital Forensics.
