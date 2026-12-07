<#
.SYNOPSIS
    Populates the UAT test KEK into a Docker named volume with correct POSIX
    permissions.

.DESCRIPTION
    WHY A NAMED VOLUME AND NOT A BIND MOUNT
    ---------------------------------------
    Windows NTFS cannot represent POSIX mode bits. A key file bind-mounted from an
    NTFS path always appears inside a Linux container as 0777, and the daemon's
    loader correctly REFUSES it ("master key file permissions are too permissive").
    That refusal is the required fail-closed behaviour and is NOT bypassed here.

    A Docker named volume does carry real POSIX metadata, so this script copies the
    generated key into the volume and sets:

        owner 10001:10001   (the daemon's runtime uid/gid)
        mode  0600

    The volume is then mounted read-only at /run/secrets.

    The KEK is generated locally with a 32-byte random AES-256 key written in the
    daemon's documented v1 keyfile format. It is a TEST key: it lives only inside
    this repository's dist/uat directory and the UAT Docker volume, is never
    committed, and is destroyed by cleanup-uat.cmd.
#>

[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$root      = Split-Path -Parent $PSScriptRoot
$kekDir    = Join-Path $PSScriptRoot 'secrets'
$kekFile   = Join-Path $kekDir 'uat-kek'
$volume    = 'qshield-alpha-uat-001-kek'
$kekId     = 'kek-alpha-uat-001'

function Write-Step($m) { Write-Host "[kek] $m" }

# --- 1. Preconditions -------------------------------------------------------
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'docker was not found on PATH.'
}

# --- 2. Generate the test KEK if absent -------------------------------------
if ((Test-Path $kekFile) -and -not $Force) {
    Write-Step "existing test KEK found, reusing it (use -Force to regenerate)"
} else {
    New-Item -ItemType Directory -Force -Path $kekDir | Out-Null

    $bytes = New-Object 'byte[]' 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $hex = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
    [System.Array]::Clear($bytes, 0, $bytes.Length)

    $content = @(
        '# QuantumShield AI - UAT TEST KEK (v1 keyfile format)'
        '# TEST ONLY. Never use this key for real data.'
        '# Destroyed by cleanup-uat.cmd.'
        'version=1'
        "active=$kekId,1,$hex"
    ) -join "`n"

    Set-Content -Path $kekFile -Value ($content + "`n") -NoNewline -Encoding ascii
    Write-Step "generated new test KEK at $kekFile"
}

# --- 3. Ensure the volume exists (never overwrite another project's) --------
$existingVolumes = & docker volume ls --format '{{.Name}}'
$volExisted = $existingVolumes -contains $volume
if (-not $volExisted) {
    & docker volume create $volume | Out-Null
    Write-Step "created volume $volume"
} else {
    Write-Step "volume $volume already exists, refreshing its content"
}

# --- 4. Copy the key into the volume with 0600 and uid/gid 10001 ------------
# A short-lived alpine container performs the copy; nothing is written to the host
# filesystem other than the generated key file.
$mountSrc = (Resolve-Path $kekDir).Path
# Single-quoted here-string: NO PowerShell interpolation, so shell $vars survive.
$script = @'
set -e
mkdir -p /target
cp /src/uat-kek /target/qshield-kek
chown 10001:10001 /target/qshield-kek
chmod 0600 /target/qshield-kek
mode=$(stat -c '%a' /target/qshield-kek)
owner=$(stat -c '%u:%g' /target/qshield-kek)
size=$(stat -c '%s' /target/qshield-kek)
echo "  mode=$mode owner=$owner size=$size"
'@

$output = $script | & docker run --rm -i `
    -v "${volume}:/target" `
    -v "${mountSrc}:/src:ro" `
    alpine sh -s 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "failed to populate KEK volume: $output"
}
Write-Step 'KEK installed in volume:'
$output | ForEach-Object { Write-Host $_ }

# --- 5. Verify the container can read it and that it is 0600 ----------------
# The check runs from a mounted script so no quoting can mangle it.
$verify = & docker run --rm -v "${volume}:/run/secrets:ro" `
    -v "${PSScriptRoot}:/verify:ro" `
    --user 10001:10001 --entrypoint sh qshield/daemon:cve006b /verify/verify-kek.sh 2>&1
Write-Step 'verification (daemon image, uid 10001):'
$verify | ForEach-Object { Write-Host "  $_" }

$verifyText = ($verify | Out-String)
if ($verifyText -notmatch 'readable=yes') {
    throw 'the KEK is not readable by the daemon uid; aborting'
}
if ($verifyText -notmatch 'mode=600') {
    throw 'the KEK does not have mode 0600; aborting rather than weakening the check'
}

Write-Step 'OK - KEK is readable by uid 10001 with mode 0600'
exit 0
