@echo off
REM Wazuh active response wrapper: passes stdin JSON through to yara.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0yara.ps1"
