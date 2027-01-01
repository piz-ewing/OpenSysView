param(
    [Parameter(Mandatory = $true)][string]$StagedDir,
    [string]$InstallDir = '',
    [string]$ServiceName = 'OpenSysView',
    [string]$ProcessName = 'OpenSysView',
    [string]$LogPath = 'C:\Windows\Temp\osv-regression\deploy.log',
    [string]$DriverInstallCommandFile = '',
    [string]$DriverRestoreCommandFile = ''
)

$ErrorActionPreference = 'Stop'

function Write-Log {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    Write-Output $line
}

function Read-CommandFile {
    param([string]$Path, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ''
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "missing $Label file: $Path"
    }
    return ([string](Get-Content -LiteralPath $Path -Raw -Encoding UTF8)).Trim()
}

function Invoke-HookCommand {
    param([string]$Label, [string]$Command, [string]$WorkingDirectory)
    Write-Log "$Label command: $Command"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $env:ComSpec
    $psi.Arguments = "/d /c $Command"
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $process = [System.Diagnostics.Process]::Start($psi)
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    foreach ($line in (($stdout + $stderr) -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($line)) {
            Write-Log "${Label}: $line"
        }
    }
    if ($process.ExitCode -ne 0) {
        throw "$Label command failed with exit $($process.ExitCode)"
    }
}

try {
    $logDir = Split-Path -Parent $LogPath
    if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }
    Set-Content -LiteralPath $LogPath -Value ("[{0}] deploy start" -f (Get-Date -Format 'HH:mm:ss')) -Encoding UTF8

    $installCommand = Read-CommandFile -Path $DriverInstallCommandFile -Label 'driver install command'
    $restoreCommand = Read-CommandFile -Path $DriverRestoreCommandFile -Label 'driver restore command'

    $stagedSys = Join-Path $StagedDir 'OpenSysView_new.sys'
    $stagedExe = Join-Path $StagedDir 'OpenSysView_new.exe'
    if (-not (Test-Path -LiteralPath $stagedSys)) { throw "missing staged driver: $stagedSys" }
    if (-not (Test-Path -LiteralPath $stagedExe)) { throw "missing staged executable: $stagedExe" }

    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        $service = Get-ItemProperty -Path $serviceKey -ErrorAction Stop
        $imagePath = [string]$service.ImagePath
        $imagePath = $imagePath -replace '^\\\?\?\\', ''
        if ([string]::IsNullOrWhiteSpace($imagePath)) {
            throw "service $ServiceName has no ImagePath"
        }
        $InstallDir = Split-Path -Parent $imagePath
    }
    Write-Log "install dir: $InstallDir"

    Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    Start-Sleep -Milliseconds 400

    & sc.exe stop $ServiceName 2>$null | Out-Null
    for ($i = 0; $i -lt 60; $i++) {
        $query = (& sc.exe query $ServiceName 2>$null | Out-String)
        if ($query -notmatch 'RUNNING|STOP_PENDING|START_PENDING') { break }
        Start-Sleep -Milliseconds 200
    }

    $targetSys = Join-Path $InstallDir 'OpenSysView.sys'
    $targetExe = Join-Path $InstallDir 'OpenSysView.exe'
    $copied = $false
    for ($i = 0; $i -lt 20; $i++) {
        try {
            Copy-Item -LiteralPath $stagedSys -Destination $targetSys -Force
            Copy-Item -LiteralPath $stagedExe -Destination $targetExe -Force
            $copied = $true
            break
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if (-not $copied) { throw "failed to replace artifacts in $InstallDir" }
    Write-Log 'artifacts replaced'

    $installCommandAttempted = $false
    $startExit = 1
    try {
        if (-not [string]::IsNullOrWhiteSpace($installCommand)) {
            $installCommandAttempted = $true
            Invoke-HookCommand -Label 'driver install' -Command $installCommand -WorkingDirectory $InstallDir
        }
        $startOutput = (& sc.exe start $ServiceName 2>&1 | Out-String)
        $startExit = $LASTEXITCODE
        Write-Log "sc start exit=$startExit output=$($startOutput.Trim())"
    } finally {
        if ($installCommandAttempted -and -not [string]::IsNullOrWhiteSpace($restoreCommand)) {
            try {
                Invoke-HookCommand -Label 'driver restore' -Command $restoreCommand -WorkingDirectory $InstallDir
            } catch {
                Write-Log "WARN: driver restore command failed: $($_.Exception.Message)"
            }
        }
    }
    if ($startExit -ne 0) { throw "sc start failed with exit $startExit" }

    Start-Sleep -Milliseconds 500
    $after = (& sc.exe query $ServiceName 2>&1 | Out-String)
    Write-Log "service state: $($after.Trim())"
    if ($after -notmatch 'RUNNING') { throw 'service did not reach RUNNING' }

    $interactiveUser = $env:USERNAME
    try {
        $consoleUser = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName
        if (-not [string]::IsNullOrWhiteSpace($consoleUser)) {
            $interactiveUser = ($consoleUser -split '\\')[-1]
        }
    } catch { }
    $taskName = 'OpenSysViewRegressionStart'
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute $targetExe -WorkingDirectory $InstallDir
    $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$interactiveUser" -LogonType Interactive -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
    $started = $null
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 250
        $started = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($started) { break }
    }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    if (-not $started) { throw "OpenSysView did not start in session of $interactiveUser" }
    Write-Log "OpenSysView started (pid=$($started.Id), user=$interactiveUser)"
    Write-Log 'deploy ok'
    exit 0
} catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    exit 1
}
