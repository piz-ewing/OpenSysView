param(
    [ValidateSet('debug', 'release')]
    [string]$Profile = 'release',

    [ValidateRange(0, 5)]
    [int]$ThemeStyle = 5,

    [ValidateRange(0,3)]
    [int]$RefreshCycle = 0,

    [ValidateRange(1, 60)]
    [int]$WarmupSeconds = 6,

    [ValidateRange(1, 120)]
    [int]$DurationSeconds = 10,

    [double]$Width = 1440.0,
    [double]$Height = 900.0,
    [double]$X = 100.0,
    [double]$Y = 80.0,

    [string]$AppDataDir = '',
    [switch]$KeepRunning
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "target\$Profile\OpenSysView.exe"
if (-not (Test-Path $exe)) {
    throw "找不到可执行文件: $exe（先执行 cargo build 或 cargo build --release）"
}

if (-not $AppDataDir) {
    $AppDataDir = Join-Path $root ("target\perf-appdata-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
}
$configDir = Join-Path $AppDataDir 'OpenSysView'
New-Item -ItemType Directory -Force $configDir | Out-Null

$config = @"
defaults_version = 1
language = "zh"
theme_mode = 1
refresh_cycle = $RefreshCycle
main_window_width = $Width
main_window_height = $Height
main_window_x = $X
main_window_y = $Y

[settings]
theme_style = $ThemeStyle
appearance_scale = 0
console_float = false
single_instance = false
ctx_menu = false
"@
Set-Content -Encoding UTF8 (Join-Path $configDir 'config.toml') $config

$started = Get-Date
$oldAppData = $env:APPDATA
$env:APPDATA = $AppDataDir
try {
    Start-Process -FilePath $exe | Out-Null
} finally {
    $env:APPDATA = $oldAppData
}

Start-Sleep -Seconds $WarmupSeconds
$process = Get-Process OpenSysView -ErrorAction SilentlyContinue |
    Where-Object { $_.StartTime -ge $started.AddSeconds(-2) } |
    Sort-Object StartTime -Descending |
    Select-Object -First 1
if (-not $process) {
    throw '测试实例没有启动成功'
}

$process.Refresh()
$before = $process.TotalProcessorTime.TotalMilliseconds
Start-Sleep -Seconds $DurationSeconds
$process.Refresh()
$after = $process.TotalProcessorTime.TotalMilliseconds
$elapsed = $after - $before
$perSecond = $elapsed / $DurationSeconds
$oneCorePercent = $perSecond / 10.0

$result = [pscustomobject]@{
    Profile        = $Profile
    PID            = $process.Id
    ThemeStyle     = $ThemeStyle
    RefreshCycle   = $RefreshCycle
    WarmupSeconds  = $WarmupSeconds
    DurationSeconds = $DurationSeconds
    TotalCPUms     = [math]::Round($elapsed, 1)
    CPUMsPerSecond = [math]::Round($perSecond, 1)
    OneCorePercent = [math]::Round($oneCorePercent, 2)
    AppData        = $AppDataDir
}
$result | Format-List

if (-not $KeepRunning) {
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
}
