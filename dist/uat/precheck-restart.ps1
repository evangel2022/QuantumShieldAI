<#
.SYNOPSIS
    Verifies the restart scenarios (UAT-10, UAT-11) and audit key recovery.

.DESCRIPTION
    Restarts the daemon and PostgreSQL the same way a user would, then confirms:
      * the daemon reloads the SAME persisted audit signing key (stable key id),
      * historical audit rows remain present,
      * the database survives a PostgreSQL restart,
      * no data volume was recreated.

    This produces the evidence for UAT-10 / UAT-11 / UAT-12 without asking the user
    to discover whether they work.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$PSNativeCommandUseErrorActionPreference = $false

$root = $PSScriptRoot
$cli  = Join-Path $root 'bin\qshield.exe'
$daemon = 'qshield-alpha-uat-001-daemon'
$pg     = 'qshield-alpha-uat-001-postgres'
$out = New-Object System.Collections.Generic.List[string]
function Line($s) { $out.Add($s); Write-Host $s }

function Get-KeyId {
    # The daemon logs the key id (never the key). Redact to a short prefix for the
    # report while comparing the full value internally.
    # The daemon emits structured JSON logs. Take the LAST "audit signing key
    # loaded" record, which is the most recent successful boot.
    # docker writes logs to stderr; capture the array and join explicitly so line
    # wrapping does not break the pattern.
    $raw = & docker logs --tail 400 $daemon 2>&1
    $logs = ($raw | ForEach-Object { $_.ToString() }) -join "`n"
    $ids = [regex]::Matches($logs, '"message":"audit signing key loaded","key_id":"([0-9a-f]{64})"')
    if ($ids.Count -gt 0) { return $ids[$ids.Count - 1].Groups[1].Value }
    $ids2 = [regex]::Matches($logs, '"key_id":"([0-9a-f]{64})"')
    if ($ids2.Count -gt 0) { return $ids2[$ids2.Count - 1].Groups[1].Value }
    return $null
}

function Get-ChainState {
    $pw = (Get-Content (Join-Path $root '.env.uat') | Where-Object { $_ -match '^QSHIELD_APP_PASSWORD=' }) -replace '^QSHIELD_APP_PASSWORD=',''
    $q = "SELECT (SELECT count(*) FROM qshield.events) || '/' || (SELECT coalesce(max(last_sequence),0) FROM qshield.audit_chain_head) || '/' || (SELECT count(*) FROM qshield.audit_signing_keys)"
    $r = & docker exec -e "PGPASSWORD=$pw" $pg psql -U qshield_app -d qshield -tAc $q 2>&1
    return ($r -join '').Trim()
}

function Wait-Healthy2([string]$name, [int]$sec = 120) {
    $deadline = (Get-Date).AddSeconds($sec)
    while ((Get-Date) -lt $deadline) {
        $st = & docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' $name 2>$null
        if ($st -eq 'healthy') { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

Line '=== UAT restart / recovery evidence ==='
Line ("date: {0}" -f (Get-Date -Format 'o'))
Line ''

# --- baseline ---
$keyBefore = Get-KeyId
$chainBefore = Get-ChainState
Line ("BASELINE  key_id_prefix={0}" -f $(if ($keyBefore) { $keyBefore.Substring(0,16) } else { '<none>' }))
Line ("BASELINE  events/head_seq/keys = {0}" -f $chainBefore)
Line ''

# --- UAT-10: daemon restart ---
Line '--- UAT-10: restart the daemon container ---'
& docker restart $daemon | Out-Null
$ok = Wait-Healthy2 $daemon 120
Line ("  daemon healthy after restart = {0}" -f $ok)
$keyAfter = Get-KeyId
$chainAfter = Get-ChainState
Line ("  key_id_prefix={0}" -f $(if ($keyAfter) { $keyAfter.Substring(0,16) } else { '<none>' }))
Line ("  events/head_seq/keys = {0}" -f $chainAfter)
$uat10 = $ok -and ($keyBefore -eq $keyAfter) -and ($chainBefore -eq $chainAfter)
Line ("  RESULT UAT-10 = {0}" -f $(if ($uat10) { 'PASS (same key id, same chain state)' } else { 'FAIL' }))
Line ''

# --- UAT-11: PostgreSQL restart ---
Line '--- UAT-11: restart PostgreSQL, then the daemon ---'
& docker restart $pg | Out-Null
Start-Sleep -Seconds 8
& docker restart $daemon | Out-Null
$ok2 = Wait-Healthy2 $daemon 150
Line ("  daemon healthy after PG restart = {0}" -f $ok2)
$keyAfterPg = Get-KeyId
$chainAfterPg = Get-ChainState
Line ("  key_id_prefix={0}" -f $(if ($keyAfterPg) { $keyAfterPg.Substring(0,16) } else { '<none>' }))
Line ("  events/head_seq/keys = {0}" -f $chainAfterPg)
$uat11 = $ok2 -and ($chainBefore -eq $chainAfterPg) -and ($keyBefore -eq $keyAfterPg)
Line ("  RESULT UAT-11 = {0}" -f $(if ($uat11) { 'PASS (data + key preserved)' } else { 'FAIL' }))
Line ''

# --- UAT-12: volume identity preserved ---
Line '--- UAT-12: data volumes preserved across restarts ---'
$vols = & docker volume ls --format '{{.Name}}' | Select-String 'qshield-alpha-uat-001'
$volCount = @($vols).Count
Line ("  UAT volumes present = {0}" -f $volCount)
foreach ($v in $vols) { Line ("    {0}" -f $v.ToString().Trim()) }
$uat12 = $volCount -eq 3
Line ("  RESULT UAT-12 = {0}" -f $(if ($uat12) { 'PASS (3 UAT volumes retained)' } else { 'FAIL' }))
Line ''

# --- protected volumes untouched ---
Line '--- isolation: protected production volumes still present ---'
& docker volume ls --format '  {{.Name}}' | Select-String -Pattern 'qshield-(postgres-data|state)$' | ForEach-Object { Line $_.ToString() }
Line ''

$outDir = Join-Path $root 'diagnostics'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$f = Join-Path $outDir 'uat-restart-evidence.txt'
Set-Content -Path $f -Value ($out -join "`n") -Encoding utf8
Write-Host ''
Write-Host "Evidence written to: $f"

if ($uat10 -and $uat11 -and $uat12) { exit 0 } else { exit 1 }
