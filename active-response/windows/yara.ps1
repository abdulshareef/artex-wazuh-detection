# Wazuh active response: scan FIM-flagged file with YARA (ARTEX rules)
# Reads the Wazuh active-response JSON from stdin, logs matches in the format
# the yara_decoder expects: wazuh-yara: INFO - Scan result: <rule> <file>

$Base    = "C:\Program Files (x86)\ossec-agent"
$LogFile = "$Base\active-response\active-responses.log"
$Yara    = "$Base\ruleset\yara\yara64.exe"
$Rules   = "$Base\ruleset\yara\artex.yar"

$raw = [Console]::In.ReadToEnd()
try { $j = $raw | ConvertFrom-Json } catch { exit 0 }

if ($j.command -ne "add") { exit 0 }

$file = $j.parameters.alert.syscheck.path
if (-not $file) { exit 0 }
if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { exit 0 }

if (-not (Test-Path -LiteralPath $Yara) -or -not (Test-Path -LiteralPath $Rules)) {
    Add-Content -Path $LogFile -Value "wazuh-yara: ERROR - yara64.exe or artex.yar missing"
    exit 1
}

$out = & $Yara -w $Rules $file 2>$null
foreach ($line in $out) {
    $rule = ($line -split '\s+')[0]
    if ($rule) {
        Add-Content -Path $LogFile -Value "wazuh-yara: INFO - Scan result: $rule $file"
    }
}
exit 0
