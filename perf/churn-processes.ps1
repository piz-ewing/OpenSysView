param(
    [ValidateRange(1, 20)]
    [int]$MaxSpawnPerTick = 3,

    [ValidateRange(50, 5000)]
    [int]$IntervalMs = 300,

    [ValidateRange(0, 3600)]
    [int]$DurationSeconds = 0,

    [ValidateRange(1, 30)]
    [int]$MinLifetimeSeconds = 2,

    [ValidateRange(2, 60)]
    [int]$MaxLifetimeSeconds = 8,

    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'
$ping = Join-Path $env:SystemRoot 'System32\ping.exe'
if (-not (Test-Path $ping)) {
    throw "找不到 ping.exe: $ping"
}

if ($DurationSeconds -eq 0) {
    Write-Host '开始随机创建/关闭进程，按 Ctrl+C 结束...'
} else {
    Write-Host "开始随机创建/关闭进程，持续 $DurationSeconds 秒（Ctrl+C 可提前结束）..."
}

$started = New-Object System.Collections.Generic.List[int]
$spawned = 0
$killed = 0
$startedAt = Get-Date
$lastReport = $startedAt
$rng = [System.Random]::new()

try {
    while ($true) {
        if ($DurationSeconds -gt 0) {
            $elapsed = ((Get-Date) - $startedAt).TotalSeconds
            if ($elapsed -ge $DurationSeconds) {
                break
            }
        }

        # 每轮随机创建 1..MaxSpawnPerTick 个短命 ping 进程。
        $spawnCount = $rng.Next(1, $MaxSpawnPerTick + 1)
        for ($i = 0; $i -lt $spawnCount; $i++) {
            $life = $rng.Next($MinLifetimeSeconds, $MaxLifetimeSeconds + 1)
            try {
                $process = Start-Process -FilePath $ping `
                    -ArgumentList '-n', ($life + 1), '127.0.0.1' `
                    -WindowStyle Hidden -PassThru -ErrorAction SilentlyContinue
                if ($process) {
                    $started.Add($process.Id)
                    $spawned++
                }
            } catch {
                # 极端情况下进程可能瞬间已退出，忽略继续下一轮。
            }
        }

        # 随机提前结束一部分仍存活的测试进程，制造进程列表的增删与行序变化。
        if ($started.Count -gt 0) {
            $alive = @()
            foreach ($id in $started) {
                $p = Get-Process -Id $id -ErrorAction SilentlyContinue
                if ($p) {
                    $alive += $id
                }
            }
            if ($alive.Count -gt 0) {
                $killCount = $rng.Next(0, [Math]::Max(1, [int]($alive.Count * 0.4)) + 1)
                for ($i = 0; $i -lt $killCount; $i++) {
                    $index = $rng.Next(0, $alive.Count)
                    $target = $alive[$index]
                    $alive = $alive | Where-Object { $_ -ne $target }
                    Stop-Process -Id $target -Force -ErrorAction SilentlyContinue
                    $killed++
                }
            }
            $started.Clear()
            foreach ($id in $alive) {
                $started.Add($id)
            }
        }

        if (-not $Quiet) {
            $now = Get-Date
            if (($now - $lastReport).TotalSeconds -ge 1.0) {
                $lastReport = $now
                Write-Host ("已创建 {0}，已提前结束 {1}，当前追踪存活 {2}" -f $spawned, $killed, $started.Count)
            }
        }

        Start-Sleep -Milliseconds $IntervalMs
    }
} finally {
    foreach ($id in $started) {
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
    }
    if (-not $Quiet) {
        Write-Host ("结束：共创建 {0} 个测试进程，提前结束 {1} 个；剩余测试进程已清理。" -f $spawned, $killed)
    }
}
