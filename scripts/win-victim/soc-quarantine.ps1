# soc-quarantine.ps1 - SOC lab Playbook 2, step 2.5
# Wazuh active response (stateless): move ONE approved file into quarantine.
# Safeguards: only files under C:\SOC-Test\Downloads, the hash must still match,
# no links, move (never delete), every decision is logged.

$ErrorActionPreference = 'Stop'
$AllowedDir    = 'c:\soc-test\downloads\'
$QuarantineDir = 'C:\SOC-Quarantine'
$LogFile       = 'C:\Program Files (x86)\ossec-agent\active-response\soc-quarantine.log'

function Write-Log([string]$Text) {
    $line = '{0} soc-quarantine: {1}' -f (Get-Date -Format 'yyyy/MM/dd HH:mm:ss'), $Text
    Add-Content -LiteralPath $LogFile -Value $line
}

try {
    # 1. Read the one JSON line Wazuh sends on STDIN
    $raw = [Console]::In.ReadLine()
    if ([string]::IsNullOrWhiteSpace($raw)) { Write-Log 'REFUSED: no input on STDIN'; exit 1 }
    $msg = $raw | ConvertFrom-Json

    # 2. Stateless script: only act on "add"
    if ($msg.command -ne 'add') { Write-Log ("IGNORED: command '{0}'" -f $msg.command); exit 0 }

    # 3. Ticket number from extra_args (only used for the log, so keep it clean)
    $ticket = 'none'
    if ($msg.parameters.extra_args) { $ticket = [string]@($msg.parameters.extra_args)[0] }
    if ($ticket -notmatch '^[A-Za-z0-9-]{1,20}$') { $ticket = 'invalid' }

    # 4. File path and expected hash from the alert
    $path = [string]$msg.parameters.alert.syscheck.path
    $sha  = ([string]$msg.parameters.alert.syscheck.sha256_after).ToLower()
    if ($sha -notmatch '^[0-9a-f]{64}$') { Write-Log "REFUSED: invalid SHA-256 (ticket $ticket)"; exit 1 }
    if ([string]::IsNullOrWhiteSpace($path)) { Write-Log "REFUSED: no file path (ticket $ticket)"; exit 1 }

    # 5. Resolve the real path (removes ..\ tricks) and enforce the allowed folder
    $full = [System.IO.Path]::GetFullPath($path)
    if (-not $full.ToLower().StartsWith($AllowedDir)) { Write-Log "REFUSED: outside allowed folder: $full (ticket $ticket)"; exit 1 }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { Write-Log "REFUSED: file not found: $full (ticket $ticket)"; exit 1 }

    # 6. No symbolic links or junctions
    $item = Get-Item -LiteralPath $full -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { Write-Log "REFUSED: link or reparse point: $full (ticket $ticket)"; exit 1 }

    # 7. The file on disk must still be the file the analyst approved
    $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $sha) { Write-Log "REFUSED: hash mismatch for $full (expected $sha, found $actual, ticket $ticket)"; exit 1 }

    # 8. Move (never delete); the new extension stops accidental double-click execution
    if (-not (Test-Path -LiteralPath $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir | Out-Null }
    $dest = Join-Path $QuarantineDir ('{0}_{1}_{2}.quarantined' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $sha.Substring(0,12), $item.Name)
    Move-Item -LiteralPath $full -Destination $dest
    Write-Log "QUARANTINED: $full -> $dest (sha256 $sha, ticket $ticket)"
    exit 0
}
catch {
    Write-Log ('ERROR: {0}' -f $_.Exception.Message)
    exit 1
}
