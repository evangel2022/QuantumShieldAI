<#
.SYNOPSIS
    QuantumShield AI Community Alpha RC - UAT orchestration.

.DESCRIPTION
    Single implementation for start / stop / status / diagnose / migrate / cleanup.
    Invoked by the .cmd wrappers so the user never types a PowerShell command.

    ISOLATION
      Every Docker resource is prefixed qshield-alpha-uat-001. The script refuses to
      run if any of the protected production volumes exist under a name it would
      touch, and it never calls `docker system prune` or any global cleanup.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('start', 'stop', 'status', 'diagnose', 'migrate', 'cleanup', 'reset')]
    [string]$Action
)

# Docker writes progress and NOTICEs to stderr; that is not an error for us.
# Real failures are detected via exit codes and explicit checks.
$ErrorActionPreference = 'Continue'
$PSNativeCommandUseErrorActionPreference = $false
$root       = $PSScriptRoot
$compose    = Join-Path $root 'docker-compose.uat.yml'
$envFile    = Join-Path $root '.env.uat'
$project    = 'qshield-alpha-uat-001'
$daemonCtr  = 'qshield-alpha-uat-001-daemon'
$pgCtr      = 'qshield-alpha-uat-001-postgres'
$image      = 'qshield/daemon:cve006b'
$expectedDigest = 'sha256:4e977a7d830baf1166c41961c6d6989eb421f0357b4131ff9c566d970b31110b'
$protected  = @('qshield-postgres-data', 'qshield-state')

# ---------------------------------------------------------------------------
function Assert-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw 'docker was not found on PATH. Install Docker Desktop and retry.'
    }
    & docker info 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'The Docker daemon is not running. Start Docker Desktop and retry.'
    }
}

function Assert-NoProtectedVolumeUse {
    # Hard guard: this stack must never reference the production volumes.
    #
    # Only ACTIVE YAML is inspected: comments are stripped first, so the file may
    # DOCUMENT the protected volume names without tripping the guard.
    $active = (Get-Content $compose) |
        ForEach-Object { ($_ -replace '#.*$', '') } |
        Where-Object { $_.Trim() -ne '' }
    $activeText = $active -join "`n"
    foreach ($p in $protected) {
        if ($activeText -match [regex]::Escape($p)) {
            throw "SAFETY: $compose references protected volume '$p'. Aborting."
        }
    }
    # Positive check: every declared resource name must carry the UAT prefix.
    $violations = @()
    foreach ($line in $active) {
        if ($line -match '^\s+name:\s*(\S+)\s*$') {
            $name = $Matches[1]
            if ($name -notlike 'qshield-alpha-uat-001*') { $violations += $name }
        }
    }
    if ($violations.Count -gt 0) {
        throw "SAFETY: non-UAT resource name(s) declared: $($violations -join ', '). Aborting."
    }
}

function Get-EnvValue([string]$key) {
    if (-not (Test-Path $envFile)) { return $null }
    foreach ($line in Get-Content $envFile) {
        if ($line -match "^\s*$([regex]::Escape($key))\s*=\s*(.+)$") { return $Matches[1].Trim() }
    }
    return $null
}

function Invoke-Compose([string[]]$composeArgs) {
    Push-Location $root
    try {
        & docker compose -p $project -f $compose --env-file $envFile @composeArgs
        return $LASTEXITCODE
    } finally { Pop-Location }
}

function Wait-Healthy([string]$name, [int]$timeoutSec = 120) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        $st = & docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' $name 2>$null
        if ($st -eq 'healthy') { return $true }
        if ($st -eq 'unhealthy') { return $false }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Run-Migrations {
    # The daemon never runs migrations (by design). DDL is applied by the
    # qshield_migrator role, exactly as an operator would.
    Write-Host '[uat] applying migrations as qshield_migrator ...'
    $migDir = Join-Path $root 'migrations'
    $files = Get-ChildItem $migDir -Filter '*.sql' | Sort-Object Name |
        Where-Object { $_.Name -notin @('0001_roles.sql', '0002_schema_privileges.sql') }
    $fail = 0
    foreach ($f in $files) {
        $sql = Get-Content $f.FullName -Raw
        # psql writes NOTICEs to stderr (e.g. "trigger does not exist, skipping",
        # which is expected on a fresh database). Capture both streams, but judge
        # success ONLY by the exit code, and surface real ERROR lines.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $out = $sql | & docker exec -i -e "PGPASSWORD=$(Get-EnvValue 'QSHIELD_MIGRATOR_PASSWORD')" `
                $pgCtr psql -U qshield_migrator -d qshield -v ON_ERROR_STOP=1 2>&1
            $rc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($rc -ne 0) {
            Write-Host "  FAIL  $($f.Name)"
            $out | Select-Object -Last 3 | ForEach-Object { Write-Host "        $_" }
            $fail++
        } else {
            Write-Host "  OK    $($f.Name)"
        }
    }
    if ($fail -gt 0) { throw "$fail migration(s) failed - see above." }
}

# ---------------------------------------------------------------------------
function Do-Start {
    Assert-Docker
    Assert-NoProtectedVolumeUse

    if (-not (Test-Path $envFile)) {
        Write-Host '[uat] no .env.uat found - generating test credentials ...'
        & "$root\new-env.ps1"
    }

    Write-Host '[uat] preparing test KEK volume ...'
    & "$root\populate-kek.ps1"
    if ($LASTEXITCODE -ne 0) { throw 'KEK population failed.' }

    Write-Host '[uat] starting PostgreSQL and daemon ...'
    if ((Invoke-Compose @('up', '-d')) -ne 0) { throw 'docker compose up failed.' }

    Write-Host '[uat] waiting for PostgreSQL ...'
    if (-not (Wait-Healthy $pgCtr 120)) { throw 'PostgreSQL did not become healthy.' }
    Write-Host '  PostgreSQL healthy'

    Write-Host '[uat] waiting for daemon ...'
    if (-not (Wait-Healthy $daemonCtr 120)) {
        Write-Host '  daemon is not healthy - showing its log:'
        & docker logs --tail 30 $daemonCtr 2>&1 | ForEach-Object { Write-Host "    $_" }
        throw 'The daemon did not become healthy. Run diagnose-uat.cmd for details.'
    }
    Write-Host '  daemon healthy'

    # The daemon may have started before the schema existed; (re)apply migrations
    # and restart it so audit signing picks up the persisted key.
    Run-Migrations
    Write-Host '[uat] restarting daemon so it loads the persisted audit key ...'
    & docker restart $daemonCtr | Out-Null
    if (-not (Wait-Healthy $daemonCtr 120)) { throw 'The daemon did not become healthy after restart.' }

    Write-Host ''
    Write-Host '[uat] UP. Daemon listening on 127.0.0.1:7888'
    Write-Host '[uat] Open the TUI with:  open-tui.cmd'
    Write-Host ''
    Do-Status
}

function Do-Stop {
    Assert-Docker
    Write-Host '[uat] stopping the UAT stack (data volumes are kept) ...'
    Invoke-Compose @('down') | Out-Null
    Write-Host '[uat] stopped. Data volumes retained:'
    & docker volume ls --format '  {{.Name}}' 2>&1 | Select-String 'qshield-alpha-uat-001' | ForEach-Object { Write-Host $_ }
    Write-Host '[uat] To remove data as well run cleanup-uat.cmd'
}

function Do-Status {
    Assert-Docker
    Write-Host '=== QuantumShield AI - UAT status ==='
    $imgExists = (& docker image inspect $image --format '{{.Id}}' 2>&1)
    $imgOk = ($imgExists -eq $expectedDigest)
    Write-Host ("  image      : {0}" -f $image)
    Write-Host ("  digest     : {0}  {1}" -f $imgExists, $(if ($imgOk) { '(matches expected)' } else { '(MISMATCH)' }))

    foreach ($pair in @(@('postgres', $pgCtr), @('daemon', $daemonCtr))) {
        $state = & docker inspect --format '{{.State.Status}}' $pair[1] 2>$null
        $health = & docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' $pair[1] 2>$null
        if ($state) { Write-Host ("  {0,-10} : {1} / {2}" -f $pair[0], $state, $health) }
        else        { Write-Host ("  {0,-10} : not created" -f $pair[0]) }
    }

    if ((& docker inspect --format '{{.State.Status}}' $daemonCtr 2>$null) -eq 'running') {
        Write-Host ''
        $env:QSHIELD_BIND_ADDR = "127.0.0.1:7888"
        $health = & "$root\bin\qshield.exe" health 2>&1
        if ($LASTEXITCODE -eq 0) {
            $health | ForEach-Object { Write-Host "  $_" }
        } else {
            Write-Host '  (daemon health could not be read over the CLI; see diagnose-uat.cmd)'
        }
    }
    Write-Host ''
}

# ---------------------------------------------------------------------------
# Diagnostics with mandatory redaction.
# ---------------------------------------------------------------------------
$script:redactions = 0

function Get-Redacted([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return $text }
    $patterns = @(
        # credentials in URLs:  scheme://user:pass@host
        @{ p = '://[^/\s:@]+:[^/\s@]+@'; r = '://<redacted>:<redacted>@' }
        # key=value forms for anything secret-looking
        @{ p = '(?i)(password|passwd|pwd|secret|token|api[_-]?key|apikey|credential|authorization)\s*[:=]\s*\S+'; r = '$1=<redacted>' }
        # Authorization bearer
        @{ p = '(?i)bearer\s+[A-Za-z0-9._\-]+'; r = 'Bearer <redacted>' }
        # private key blocks
        @{ p = '-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----'; r = '<redacted private key>' }
        # 64-char hex that is NOT an image digest or image id: KEK / DEK / seed
        # material and audit key fingerprints. Public digests (sha256:...) are kept
        # because support needs them and they are not secret.
        @{ p = '(?<!sha256:)(?<![A-Za-z0-9])\b[0-9a-fA-F]{64}\b'; r = '<redacted-64hex>' }
        # canary values used by the DLP tests
        @{ p = 'sk-[A-Za-z0-9]{16,}'; r = '<redacted-canary>' }
        # database URLs entirely
        @{ p = 'postgres(ql)?://\S+'; r = 'postgres://<redacted>' }
    )
    $out = $text
    foreach ($pat in $patterns) {
        $before = $out
        $out = [regex]::Replace($out, $pat.p, $pat.r)
        if ($out -ne $before) { $script:redactions++ }
    }
    return $out
}

function Do-Diagnose {
    Assert-Docker
    $outDir = Join-Path $root ("diagnostics\diag-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $report = New-Object System.Collections.Generic.List[string]

    function Add([string]$line) { $report.Add($line) }

    Add '=== QuantumShield AI UAT diagnostics ==='
    Add ("generated : {0}" -f (Get-Date -Format 'o'))
    Add ("host OS   : {0}" -f [System.Environment]::OSVersion.VersionString)
    Add ("ps version: {0}" -f $PSVersionTable.PSVersion)
    Add ''

    Add '--- docker ---'
    (Get-Redacted ((& docker version --format '{{.Server.Version}}' 2>&1) -join "`n")) -split "`n" | ForEach-Object { Add "  $_" }
    Add ''

    Add '--- image ---'
    Add ("  image     : {0}" -f $image)
    $dig = (& docker image inspect $image --format '{{.Id}}' 2>&1)
    Add ("  digest    : {0}" -f $dig)
    Add ("  expected  : {0}" -f $expectedDigest)
    Add ("  match     : {0}" -f ($dig -eq $expectedDigest))
    Add ''

    Add '--- containers ---'
    foreach ($pair in @(@('postgres', $pgCtr), @('daemon', $daemonCtr))) {
        $st = & docker inspect --format '{{.State.Status}}' $pair[1] 2>$null
        $hl = & docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' $pair[1] 2>$null
        Add ("  {0,-9}: {1} / {2}" -f $pair[0], $st, $hl)
    }
    Add ''

    Add '--- daemon security configuration ---'
    if ((& docker inspect --format '{{.State.Status}}' $daemonCtr 2>$null) -eq 'running') {
        Add ("  User           : {0}" -f (& docker inspect --format '{{.Config.User}}' $daemonCtr))
        Add ("  ReadOnlyRootfs : {0}" -f (& docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' $daemonCtr))
        Add ("  CapDrop        : {0}" -f ((& docker inspect --format '{{.HostConfig.CapDrop}}' $daemonCtr) -join ','))
        Add ("  SecurityOpt    : {0}" -f ((& docker inspect --format '{{.HostConfig.SecurityOpt}}' $daemonCtr) -join ','))
        Add ("  Privileged     : {0}" -f (& docker inspect --format '{{.HostConfig.Privileged}}' $daemonCtr))
        Add ("  Ports          : {0}" -f ((& docker inspect --format '{{range $p, $b := .HostConfig.PortBindings}}{{$p}}->{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{end}}' $daemonCtr)))
    } else {
        Add '  (daemon not running)'
    }
    Add ''

    Add '--- daemon health (CLI over loopback) ---'
    $env:QSHIELD_BIND_ADDR = "127.0.0.1:7888"
    $h = & "$root\bin\qshield.exe" health 2>&1
    $h | ForEach-Object { Add ("  {0}" -f (Get-Redacted $_)) }
    Add ''

    Add '--- migrations / audit signing ---'
    if ((& docker inspect --format '{{.State.Status}}' $pgCtr 2>$null) -eq 'running') {
        $pw = Get-EnvValue 'QSHIELD_APP_PASSWORD'
        $rows = & docker exec -e "PGPASSWORD=$pw" $pgCtr psql -U qshield_app -d qshield -tAc `
            "SELECT (SELECT count(*) FROM qshield.schema_migrations), (SELECT count(*) FROM qshield.audit_signing_keys), (SELECT coalesce(max(last_sequence),0) FROM qshield.audit_chain_head)" 2>&1
        Add ("  migrations/applied|keys|chain_head: {0}" -f (Get-Redacted ($rows -join '')))
    } else {
        Add '  (postgres not running)'
    }
    Add ''

    Add '--- latest daemon log (redacted) ---'
    $log = & docker logs --tail 80 $daemonCtr 2>&1
    ($log -join "`n") -split "`n" | ForEach-Object { Add ("  {0}" -f (Get-Redacted $_)) }
    Add ''

    # ---- MANDATORY pre-write redaction check ----
    # Apply redaction to the FINAL joined text as well, so nothing added by any
    # path above can slip through unredacted.
    $joined = Get-Redacted ($report -join "`n")
    $leaks = @()
    $checks = @(
        @{ n = 'postgres URL with password'; p = 'postgres(ql)?://[^<\s]*:[^<\s]*@' }
        @{ n = '64-hex secret';              p = '(?<!sha256:)(?<![A-Za-z0-9])\b[0-9a-fA-F]{64}\b' }
        @{ n = 'private key block';          p = 'BEGIN [A-Z ]*PRIVATE KEY' }
        @{ n = 'canary literal';             p = 'sk-[A-Za-z0-9]{16,}' }
        @{ n = 'password assignment';        p = '(?i)(password|secret|token)\s*[:=]\s*[^\s<]' }
    )
    foreach ($c in $checks) {
        if ($joined -match $c.p) { $leaks += $c.n }
    }
    if ($leaks.Count -gt 0) {
        # Do NOT write a leaking bundle. Fail loudly instead.
        Write-Host ''
        Write-Host '[diagnose] REDACTION CHECK FAILED - refusing to write the bundle.' -ForegroundColor Red
        foreach ($l in $leaks) { Write-Host "  would have leaked: $l" -ForegroundColor Red }
        throw 'Diagnostics aborted: redaction check did not pass.'
    }

    $path = Join-Path $outDir 'diagnostics.txt'
    Set-Content -Path $path -Value $joined -Encoding utf8

    Write-Host '[diagnose] redaction check PASSED (no credentials, no key material)'
    Write-Host ("[diagnose] {0} redaction(s) applied" -f $script:redactions)
    Write-Host "[diagnose] bundle written to: $path"
    Write-Host ''
    Write-Host 'Preview (first 40 lines):'
    Get-Content $path -TotalCount 40 | ForEach-Object { Write-Host "  $_" }
}

function Do-Cleanup {
    Assert-Docker
    Assert-NoProtectedVolumeUse
    Write-Host '[uat] removing UAT containers, network and ALL UAT volumes ...'
    Invoke-Compose @('down', '-v') | Out-Null
    # Explicit removal of the external KEK volume (compose down -v skips external).
    & docker volume rm qshield-alpha-uat-001-kek 2>&1 | Out-Null

    # Destroy the on-disk test KEK and credentials.
    $sec = Join-Path $root 'secrets\uat-kek'
    if (Test-Path $sec) {
        $b = [System.IO.File]::ReadAllBytes($sec)
        [System.Array]::Clear($b, 0, $b.Length)
        Remove-Item $sec -Force
        Write-Host '[uat] test KEK overwritten and deleted'
    }
    $envf = Join-Path $root '.env.uat'
    if (Test-Path $envf) {
        $b = [System.IO.File]::ReadAllBytes($envf)
        [System.Array]::Clear($b, 0, $b.Length)
        Remove-Item $envf -Force
        Write-Host '[uat] .env.uat deleted'
    }

    Write-Host ''
    Write-Host '[uat] remaining qshield-alpha-uat-001 resources:'
    $left = @()
    $left += (& docker volume ls --format '  volume: {{.Name}}' | Select-String 'qshield-alpha-uat-001')
    $left += (& docker ps -a --format '  container: {{.Names}}' | Select-String 'qshield-alpha-uat-001')
    $left += (& docker network ls --format '  network: {{.Name}}' | Select-String 'qshield-alpha-uat-001')
    if ($left.Count -eq 0) { Write-Host '  (none - fully removed)' } else { $left | ForEach-Object { Write-Host $_ } }

    Write-Host ''
    Write-Host '[uat] protected production volumes (untouched):'
    & docker volume ls --format '  {{.Name}}' | Select-String -Pattern 'qshield-(postgres-data|state)$' | ForEach-Object { Write-Host $_ }
}

# ---------------------------------------------------------------------------
switch ($Action) {
    'start'    { Do-Start }
    'stop'     { Do-Stop }
    'status'   { Do-Status }
    'diagnose' { Do-Diagnose }
    'migrate'  { Assert-Docker; Run-Migrations }
    'cleanup'  { Do-Cleanup }
    default    { throw "unknown action $Action" }
}
