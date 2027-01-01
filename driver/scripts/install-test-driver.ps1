param(
    [string]$DriverPath = (Join-Path $PSScriptRoot '..\target\debug\OpenSysView_package\OpenSysView.sys'),
    [string]$ServiceName = 'OpenSysView'
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    throw 'This script must be run from an elevated PowerShell session.'
}

$resolved = (Resolve-Path -LiteralPath $DriverPath).Path
$targetDir = Join-Path $env:SystemRoot 'System32\drivers'
$targetPath = Join-Path $targetDir "$ServiceName.sys"
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"

& sc.exe stop $ServiceName 2>$null | Out-Null
Start-Sleep -Milliseconds 300
if (Test-Path -LiteralPath $serviceKey) {
    & sc.exe delete $ServiceName 2>$null | Out-Null
    Start-Sleep -Milliseconds 300
}

New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
Copy-Item -LiteralPath $resolved -Destination $targetPath -Force

New-Item -Path $serviceKey -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name 'Type' -PropertyType DWord -Value 2 -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name 'Start' -PropertyType DWord -Value 3 -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name 'ErrorControl' -PropertyType DWord -Value 1 -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name 'ImagePath' -PropertyType ExpandString -Value "System32\drivers\$ServiceName.sys" -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name 'DisplayName' -PropertyType String -Value 'OpenSysView Minifilter' -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name 'Group' -PropertyType String -Value 'FSFilter Activity Monitor' -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name 'DependOnService' -PropertyType MultiString -Value @('FltMgr') -Force | Out-Null

foreach ($sub in @('Instances', 'Parameters\Instances')) {
    $path = Join-Path $serviceKey $sub
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}

Write-Host "Installed driver to $targetPath"
Write-Host "Starting service $ServiceName ..."
& sc.exe start $ServiceName
$startExit = $LASTEXITCODE
Start-Sleep -Milliseconds 500

if ($startExit -ne 0) {
    Write-Host "Service start returned exit code $startExit"
} else {
    Write-Host 'Service start returned success.'
}

& sc.exe query $ServiceName
& fltmc.exe filters

$logCandidates = @(
    (Join-Path $env:SystemRoot 'Temp\OpenSysView-driver.log'),
    (Join-Path $env:SystemRoot 'OpenSysView-driver.log'),
    'C:\OpenSysView-driver.log'
)

foreach ($log in $logCandidates) {
    if (Test-Path -LiteralPath $log) {
        Write-Host "Driver log: $log"
        Get-Content -LiteralPath $log -Tail 20
        break
    }
}
