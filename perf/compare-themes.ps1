param(
    [ValidateSet('debug', 'release')]
    [string]$Profile = 'release',

    [ValidateRange(0,3)]
    [int]$RefreshCycle = 0,

    [ValidateRange(1, 60)]
    [int]$WarmupSeconds = 6,

    [ValidateRange(1, 120)]
    [int]$DurationSeconds = 10
)

$ErrorActionPreference = 'Stop'
$measure = Join-Path $PSScriptRoot 'measure-cpu.ps1'
$rows = foreach ($theme in @(0, 5)) {
    & $measure -Profile $Profile -ThemeStyle $theme -RefreshCycle $RefreshCycle `
        -WarmupSeconds $WarmupSeconds -DurationSeconds $DurationSeconds |
        Out-String | ForEach-Object {
            $ms = [regex]::Match($_, 'TotalCPUms\s*:\s*([0-9.]+)').Groups[1].Value
            $perSecond = [regex]::Match($_, 'CPUMsPerSecond\s*:\s*([0-9.]+)').Groups[1].Value
            [pscustomobject]@{
                Theme = if ($theme -eq 0) { 'ColdMoon(0)' } else { 'ChinaRed(5)' }
                TotalCPUms = $ms
                CPUMsPerSecond = $perSecond
            }
        }
}
$rows | Format-Table -AutoSize
