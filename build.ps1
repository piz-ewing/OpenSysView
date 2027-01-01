param(
    [string]$Profile = 'release',
    [string]$WdkRoot = '',
    [ValidateSet('release', 'test')]
    [string]$SignMode = 'release'
)

$ErrorActionPreference = 'Stop'

$Root = $PSScriptRoot
$IsTestSign = $SignMode -eq 'test'
$Dist = Join-Path $Root $(if ($IsTestSign) { 'dist-test' } else { 'dist' })
$DriverDir = Join-Path $Root 'driver'

function Add-PathDir {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return
    }
    $resolved = (Resolve-Path -LiteralPath $Path).Path
    $entries = $env:PATH -split ';'
    if ($entries -notcontains $resolved) {
        $env:PATH = "$resolved;$env:PATH"
    }
}

function Test-WdkContentRoot {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $false
    }
    $include = Join-Path $Path 'Include'
    $lib = Join-Path $Path 'Lib'
    if (-not (Test-Path -LiteralPath $include -PathType Container)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $lib -PathType Container)) {
        return $false
    }
    $hasHeader = $false
    foreach ($versionDir in (Get-ChildItem -LiteralPath $include -Directory -ErrorAction SilentlyContinue)) {
        if ($versionDir.Name -like '10.*' -and (Test-Path -LiteralPath (Join-Path $versionDir.FullName 'km\fltKernel.h') -PathType Leaf)) {
            $hasHeader = $true
            break
        }
    }
    if (-not $hasHeader) {
        return $false
    }
    foreach ($versionDir in (Get-ChildItem -LiteralPath $lib -Directory -ErrorAction SilentlyContinue)) {
        if ($versionDir.Name -like '10.*' -and (Test-Path -LiteralPath (Join-Path $versionDir.FullName 'km\x64\fltMgr.lib') -PathType Leaf)) {
            return $true
        }
    }
    return $false
}

function Find-WdkContentRoot {
    param([string]$Explicit)

    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        $candidates.Add($Explicit)
    }
    if (-not [string]::IsNullOrWhiteSpace($env:WDKContentRoot)) {
        $candidates.Add($env:WDKContentRoot)
    }

    $kitsRoot = $null
    foreach ($key in @(
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots',
        'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots'
    )) {
        try {
            $value = (Get-ItemProperty -Path $key -Name KitsRoot10 -ErrorAction Stop).KitsRoot10
            if (-not [string]::IsNullOrWhiteSpace($value)) {
                $kitsRoot = $value
                $candidates.Add($value)
                break
            }
        } catch {
        }
    }

    $candidates.Add((Join-Path $Root 'tools\wdk'))
    $candidates.Add((Join-Path $Root '.wdk'))

    foreach ($drive in (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
        if ([string]::IsNullOrWhiteSpace($drive.Root)) {
            continue
        }
        $base = Join-Path $drive.Root 'tools\wdk'
        if (-not (Test-Path -LiteralPath $base -PathType Container)) {
            continue
        }
        $candidates.Add($base)
        foreach ($child in (Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue)) {
            $candidates.Add($child.FullName)
            $candidates.Add((Join-Path $child.FullName 'c'))
        }
    }

    foreach ($candidate in ($candidates | Select-Object -Unique)) {
        if (Test-WdkContentRoot -Path $candidate) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    return $null
}

function Add-WdkToolPaths {
    param(
        [string]$WdkContent,
        [string]$SdkRoot
    )

    $searchRoots = New-Object System.Collections.Generic.List[string]
    $searchRoots.Add($WdkContent)
    if (-not [string]::IsNullOrWhiteSpace($SdkRoot)) {
        $searchRoots.Add($SdkRoot)
    }

    foreach ($searchRoot in ($searchRoots | Select-Object -Unique)) {
        $versions = @()
        foreach ($sub in @('Include', 'Lib')) {
            $dir = Join-Path $searchRoot $sub
            if (Test-Path -LiteralPath $dir -PathType Container) {
                $versions += Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -like '10.*' } |
                    Select-Object -ExpandProperty Name
            }
        }
        $versions = $versions | Sort-Object -Unique -Descending

        foreach ($version in $versions) {
            foreach ($dir in @(
                (Join-Path $searchRoot "bin\$version\x64"),
                (Join-Path $searchRoot "bin\$version\x86"),
                (Join-Path $searchRoot "tools\$version\x64"),
                (Join-Path $searchRoot "tools\$version\x86")
            )) {
                Add-PathDir -Path $dir
            }
        }
        foreach ($dir in @(
            (Join-Path $searchRoot 'bin\x64'),
            (Join-Path $searchRoot 'bin\x86'),
            (Join-Path $searchRoot 'tools\x64')
        )) {
            Add-PathDir -Path $dir
        }
    }
}

$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
Add-PathDir -Path $cargoBin

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'cargo was not found in PATH'
}
if (-not (Get-Command cargo-wdk -ErrorAction SilentlyContinue)) {
    throw 'cargo-wdk was not found in PATH'
}

$resolvedWdk = Find-WdkContentRoot -Explicit $WdkRoot
if (-not $resolvedWdk) {
    throw 'WDK content root not found. Install the WDK, extract Microsoft.Windows.WDK.x64 NuGet, or pass -WdkRoot / set WDKContentRoot.'
}
$env:WDKContentRoot = $resolvedWdk

$sdkRoot = $null
foreach ($key in @(
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots',
    'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots'
)) {
    try {
        $value = (Get-ItemProperty -Path $key -Name KitsRoot10 -ErrorAction Stop).KitsRoot10
        if (-not [string]::IsNullOrWhiteSpace($value)) {
            $sdkRoot = $value
            break
        }
    } catch {
    }
}
if (-not $sdkRoot) {
    $sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
}
Add-WdkToolPaths -WdkContent $resolvedWdk -SdkRoot $sdkRoot

if (-not (Get-Command stampinf -ErrorAction SilentlyContinue)) {
    throw 'stampinf was not found in PATH (WDK bin directory missing?)'
}
if (-not (Get-Command inf2cat -ErrorAction SilentlyContinue)) {
    throw 'inf2cat was not found in PATH (WDK bin directory missing?)'
}
if (-not (Get-Command infverif -ErrorAction SilentlyContinue)) {
    throw 'infverif was not found in PATH (WDK tools directory missing?)'
}
if (-not (Get-Command signtool -ErrorAction SilentlyContinue)) {
    throw 'signtool was not found in PATH (Windows SDK bin directory missing?)'
}

$profileName = $Profile.Trim()
if ([string]::IsNullOrWhiteSpace($profileName)) {
    $profileName = 'release'
}
$cargoProfile = $profileName
if ($cargoProfile -eq 'debug') {
    $cargoProfile = 'dev'
}
$targetProfile = $cargoProfile
if ($targetProfile -eq 'dev') {
    $targetProfile = 'debug'
}

function Invoke-Cargo {
    param(
        [string]$WorkDir,
        [string[]]$CargoArgs
    )

    Push-Location -LiteralPath $WorkDir
    try {
        & cargo @CargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo $($CargoArgs -join ' ') failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$driverVersion = '1.0.0.0'
$driverManifest = Get-Content -LiteralPath (Join-Path $DriverDir 'Cargo.toml') -Raw
if ($driverManifest -match '(?m)^version\s*=\s*"([^"]+)"') {
    $version = $Matches[1]
    if ($version -match '^\d+\.\d+\.\d+$') {
        $driverVersion = "$version.0"
    } elseif ($version -match '^\d+\.\d+\.\d+\.\d+$') {
        $driverVersion = $version
    }
}

Write-Host "WDK content root: $resolvedWdk"
Write-Host "Driver version: $driverVersion"
Write-Host "Sign mode: $SignMode (output: $Dist)"

# Default release builds are not test-signed. Pass -SignMode test explicitly
# to produce a test-signed package with the test certificate and install scripts.
$cargoSignMode = if ($IsTestSign) { 'test' } else { 'off' }
Invoke-Cargo -WorkDir $DriverDir -CargoArgs @(
    'wdk', 'build',
    '--profile', $cargoProfile,
    '--sign-mode', $cargoSignMode,
    '--stampinf-args', "-v $driverVersion"
)
Invoke-Cargo -WorkDir $Root -CargoArgs @('build', '--profile', $cargoProfile, '--bin', 'OpenSysView')

$mainExe = Join-Path $Root "target\$targetProfile\OpenSysView.exe"
$driverPackage = Join-Path $DriverDir "target\$targetProfile\OpenSysView_package"
$driverSys = Join-Path $driverPackage 'OpenSysView.sys'
$portProbe = Join-Path $DriverDir 'scripts\port-probe.ps1'

$requiredArtifacts = @(
    @{ Source = $mainExe; Name = 'OpenSysView.exe' },
    @{ Source = $driverSys; Name = 'OpenSysView.sys' },
    @{ Source = $portProbe; Name = 'port-probe.ps1' },
    @{ Source = (Join-Path $driverPackage 'OpenSysView.inf'); Name = 'OpenSysView.inf' },
    @{ Source = (Join-Path $driverPackage 'opensysview.cat'); Name = 'opensysview.cat' },
    @{ Source = (Join-Path $driverPackage 'OpenSysView.pdb'); Name = 'OpenSysView.pdb' }
)
if ($IsTestSign) {
    $requiredArtifacts += @(
        @{ Source = (Join-Path $driverPackage 'WDRLocalTestCert.cer'); Name = 'WDRLocalTestCert.cer' },
        @{ Source = (Join-Path $DriverDir 'scripts\install-test-driver.ps1'); Name = 'install-test-driver.ps1' },
        @{ Source = (Join-Path $DriverDir 'scripts\uninstall-test-driver.ps1'); Name = 'uninstall-test-driver.ps1' }
    )
}

$missing = @($requiredArtifacts | Where-Object {
    -not (Test-Path -LiteralPath $_.Source -PathType Leaf)
})
if ($missing.Count -gt 0) {
    $list = ($missing | ForEach-Object { $_.Source }) -join [Environment]::NewLine
    throw "Required build artifact(s) missing:$([Environment]::NewLine)$list"
}

New-Item -ItemType Directory -Path $Dist -Force | Out-Null
foreach ($artifact in $requiredArtifacts) {
    Copy-Item -LiteralPath $artifact.Source -Destination (Join-Path $Dist $artifact.Name) -Force
}

Write-Host "Build complete: $Dist"
