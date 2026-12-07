<#
.SYNOPSIS
    Generates dist/uat-002/.env.uat with random, per-installation test passwords.

.DESCRIPTION
    Passwords are generated locally and written ONLY to .env.uat (git-ignored,
    destroy by cleanup). No credential is ever written to the docs, the report or
    any log. Re-running keeps existing values so a restart does not orphan the
    database.
#>

[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$envPath = Join-Path $PSScriptRoot '.env.uat'

function New-RandomPassword {
    param([int]$Length = 28)
    $chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $bytes = New-Object 'byte[]' $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $bytes) {
        [void]$sb.Append($chars[$b % $chars.Length])
    }
    return $sb.ToString()
}

if ((Test-Path $envPath) -and -not $Force) {
    Write-Host '[env] .env.uat already exists, keeping existing secrets'
    exit 0
}

$lines = @(
    '# QuantumShield AI - UAT environment'
    '# GENERATED FILE. Contains test credentials. Do not commit or share.'
    '# Remove with cleanup-uat.cmd.'
    ''
    'POSTGRES_USER=qshield_bootstrap'
    "POSTGRES_PASSWORD=$(New-RandomPassword)"
    'POSTGRES_DB=qshield'
    "QSHIELD_APP_PASSWORD=$(New-RandomPassword)"
    "QSHIELD_MIGRATOR_PASSWORD=$(New-RandomPassword)"
    ''
    'POSTGRES_HOST_PORT=55490'
    'QSHIELD_HOST_PORT=7898'
) -join "`n"

Set-Content -Path $envPath -Value ($lines + "`n") -NoNewline -Encoding ascii
Write-Host "[env] wrote $envPath"
Write-Host '[env] passwords generated locally; never printed'
exit 0
