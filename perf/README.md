# 性能采集脚本

这里放着排查中国红主题卡顿时用到的隔离启动、CPU 采样和窗口截图脚本。脚本只操作自己启动的测试实例，不会结束你正在使用的 OpenSysView。

## 目录

- `measure-cpu.ps1`：用独立的 `APPDATA` 启动指定主题/刷新周期的实例，预热后采样进程总 CPU 时间。
- `compare-themes.ps1`：在相同参数下依次测冷月（0）和中国红（5），适合快速对比主题自身开销。
- `capture-window.ps1`：按物理 DPI 用 `PrintWindow` 截取窗口，避免 125% 缩放下截图被裁切。

## 常用命令

在仓库根目录执行：

```powershell
# 测 release 构建、中国红、1 秒刷新（refresh_cycle=0）的空闲 CPU
.\perf\measure-cpu.ps1 -Profile release -ThemeStyle 5 -RefreshCycle 0 `
    -WarmupSeconds 6 -DurationSeconds 10

# 对比冷月和中国红
.\perf\compare-themes.ps1 -Profile release -RefreshCycle 0 `
    -WarmupSeconds 6 -DurationSeconds 10

# 截取当前运行窗口（PID 可从任务管理器查看）
.\perf\capture-window.ps1 -ProcessId 12345 -Out target\window.png
```

`ThemeStyle`：`0` 冷月、`5` 中国红；`RefreshCycle`：`0` 1 秒、`1` 2 秒、`2` 5 秒、`3` 暂停刷新。

## 输出说明

`measure-cpu.ps1` 输出采样窗口内的：

- `TotalCPUms`：该进程消耗的总 CPU 毫秒数
- `CPUMsPerSecond`：平均每秒消耗的 CPU 毫秒（1000 约等于占满 1 个逻辑核心）
- `OneCorePercent`：按单核折算的百分比

任务管理器按整机所有逻辑核心归一化，所以整机占比通常还要再除以逻辑核心数。

## 之前排查得到的参考值

同一台机器、release 构建、1 秒刷新，预热 6 秒后采样 10 秒：

| 场景 | 冷月 | 中国红 |
| --- | ---: | ---: |
| 空闲、1 秒刷新 | 约 547ms | 约 344–406ms |
| 暂停刷新 | 约 0–31ms | 0ms |

模拟连续滚动（每帧切换进程列表可见行）时，release 下冷月约 1203ms / 5s，中国红约 1359ms / 5s，差别约 13%。该滚动压测是临时在 `process.rs` 里调用 `set_top_row` 并配合 `request_repaint_after(16ms)` 做的，只用于定位，没有留在业务代码里。

## 踩过的坑

- `main_overlay` / 全窗装饰层会覆盖大量底层控件，导致 CPUI 的基础绘制优化失效，每次重绘接近整窗重画；外框改成细边条 + 小圆角图，灯笼改到主标签栏层。
- 装饰位图要用 `ui.local_mut` 在 UI 上下文里固定同一个 `Bitmap` 实例；否则 CPUI 的缩图缓存无法稳定命中，大图会每帧重新缩放。
- 截图必须先用 `SetProcessDpiAwarenessContext` 声明 Per-Monitor DPI 感知，再调用 `GetWindowRect` / `PrintWindow`，否则 125% 缩放下会截少右边和下边。
