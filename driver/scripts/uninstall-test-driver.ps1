param(
    [string]$ServiceName = 'OpenSysView',
    [switch]$RemoveDriverFile
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw 'This script must be run from an elevated PowerShell session.'
}

& sc.exe stop $ServiceName 2>$null | Out-Null
Start-Sleep -Milliseconds 500
& sc.exe delete $ServiceName 2>$null | Out-Null
Start-Sleep -Milliseconds 300

$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
if (Test-Path -LiteralPath $serviceKey) {
    Remove-Item -LiteralPath $serviceKey -Recurse -Force
}

if ($RemoveDriverFile) {
    $targetPath = Join-Path $env:SystemRoot "System32\drivers\$ServiceName.sys"
    if (Test-Path -LiteralPath $targetPath) {
        Remove-Item -LiteralPath $targetPath -Force
    }
}

Write-Host "Service $ServiceName removed."
Write-Host 'Driver log files were left in place for inspection.'
