@ECHO OFF
REM Wrapper: Wazuh runs this .cmd; it starts PowerShell and passes STDIN through.
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0soc-quarantine.ps1"
