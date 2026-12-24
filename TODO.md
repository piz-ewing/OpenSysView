# OpenSysView TODO

本文件跟踪公开发布前的核心开发计划与尚未完成的审查遗留项。

## 内核驱动开发计划

当前 `src/windows/kernel/driver_control.rs` 仍为 `DriverControlStub`（`STUB_DRIVER_BACKEND = true`），内核能力需要真实驱动后端接入。

- [ ] **驱动加载与生命周期**
  - [ ] 实现真实驱动加载、设备打开、权限检查、版本校验与卸载流程
  - [ ] 实现 `connect()` / 断开连接 / 关闭中等待在途 IOCTL 排空的完整生命周期
  - [ ] 启用并统一 `windows/kernel/sys_ops.rs` 的 `enter_kernel_mode` / `exit_kernel_mode`（当前 `#[allow(dead_code)]`）
  - [ ] 真实后端模式下 `call_driver` / `with_driver` 强制要求已连接，未连接返回 `DriverNotConnected`；移除 `STUB_DRIVER_BACKEND` 分叉与直接访问 stub 的路径
  - [ ] 补齐未连接 / 连接中 / 关闭中 / 在途排空 / 版本不匹配测试
- [ ] **IOCTL 协议与内核能力**
  - [ ] 定义用户态/驱动共享的 IOCTL 协议、结构体版本与错误码映射，接入 `windows/kernel/device_io.rs`
  - [ ] 内核表读取（SSDT、回调、Filters、Minifilters、Timers、Workers、WFP Callouts、NetDispatch、NDIS、SystemHandles、Hotkeys、DebugExceptions、Afd、Tcpip 等）
  - [ ] 驱动/设备枚举、IO 派遣视图与开关、已卸载驱动缓存清理
  - [ ] 进程/线程/内核内存读写、物理内存读写、ETHREAD 查询
  - [ ] 内核回调/过滤器/定时器/热键/WFP Callout 修改与删除、GUI Hook 移除
  - [ ] ETW / 回调监控 / 系统拦截规则与驱动端事件采集接线
  - [ ] 将 `README.md` 与程序内“未接入”提示替换为真实能力状态，并更新测试与文档

## 剩余审查遗留项

- [ ] **MCP 结果双份与快照克隆**：`services/mcp/server.rs` 同时返回文本与 `structured_content`；`services/mcp/jobs.rs::snapshot` 每次 `job_status` 深克隆完整结果；按客户端能力协商或缓存序列化结果
- [ ] **MCP 流量历史聚合缓存**：`application/mcp/system.rs` 的 `traffic_history` 每次全量聚合后分页；增加版本化聚合缓存
- [ ] **WMI 连接复用**：`windows/kernel/hardware.rs` 的磁盘/卷/分区查询各自新建 `WMIConnection`；按线程或任务复用连接
- [ ] **PE 资源/.NET 手写解析**：`domain/scanner/pe.rs` 保留资源嵌套与 CLR 流手工边界解析；持续用 fuzz/畸形样本补充测试
- [ ] **配置快照构造**：`app/state.rs::start_config_save_job` 仍在 UI 线程构造完整 `AppConfig` 快照；后续下沉或轻量化（保存失败 dirty 重试已完成）

## 有意保留 / 非 TODO

- MCP 监听 `SO_REUSEADDR`：用于管理员/普通模式切换期间端口交接
- MCP 审计日志记录原始参数、不做脱敏
- `windows/support/compat/undocumented_shell.rs` 的 `RunFileDlg` ordinal 61 隔离实现与键盘回退
- 控制台 `.cmd`、工具库/快捷方式启动 `cmd.exe`、UPX 外部工具调用：属于显式用户动作，不视为 CLI 后端替代
- 隐身模式窗口类名随机化受 cpui/winit 限制暂不做；启动副本索引清理失败时残留路径由下次启动剔除
