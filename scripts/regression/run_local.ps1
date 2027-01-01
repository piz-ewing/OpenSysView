param(
    [string]$WdkRoot = $env:WDKContentRoot,
    [string]$Config = '',
    [switch]$SkipDriverClippy,
    [switch]$Build
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ([string]::IsNullOrWhiteSpace($Config)) {
    $Config = Join-Path $PSScriptRoot 'config.local.json'
}
if ([string]::IsNullOrWhiteSpace($WdkRoot) -and (Test-Path -LiteralPath $Config)) {
    try {
        $localConfig = Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        throw "Failed to read config ${Config}: $($_.Exception.Message)"
    }
    if ($null -ne $localConfig.wdk_root -and -not [string]::IsNullOrWhiteSpace([string]$localConfig.wdk_root)) {
        $WdkRoot = [string]$localConfig.wdk_root
    }
}

function Invoke-Step {
    param([string]$Name, [scriptblock]$Command)
    Write-Host "=== $Name ==="
    $started = Get-Date
    & $Command
    $exit = $LASTEXITCODE
    $elapsed = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
    if ($exit -ne 0) {
        throw "$Name failed with exit code $exit after ${elapsed}s"
    }
    Write-Host "PASS: $Name (${elapsed}s)"
}

Push-Location $Root
try {
    Invoke-Step 'OpenSysView unit tests' {
        & cargo test --bin OpenSysView -- --test-threads=1
    }
    Invoke-Step 'Protocol tests' {
        & cargo test --manifest-path crates/proto/Cargo.toml
    }
    Invoke-Step 'Workspace check' {
        & cargo check --all-targets
    }
    if (-not $SkipDriverClippy) {
        if ([string]::IsNullOrWhiteSpace($WdkRoot)) {
            throw "Driver clippy needs -WdkRoot, WDKContentRoot, or wdk_root in $Config; pass -SkipDriverClippy to skip it."
        }
        $env:WDKContentRoot = $WdkRoot
        Invoke-Step 'Driver clippy' {
            & cargo clippy --manifest-path driver/Cargo.toml --lib -- -D warnings
        }
    }
    if ($Build) {
        if ([string]::IsNullOrWhiteSpace($WdkRoot)) {
            throw "Release build needs -WdkRoot, WDKContentRoot, or wdk_root in $Config."
        }
        Invoke-Step 'Release build' {
            & (Join-Path $Root 'build.ps1') -Profile release -WdkRoot $WdkRoot
        }
    }
    Write-Host 'Local regression passed.'
} finally {
    Pop-Location
}
