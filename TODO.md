# OpenSysView TODO

本文件跟踪公开发布前的核心开发计划与尚未完成的审查遗留项。

## 内核驱动开发计划

内核驱动通过真实 FltMgr 通信端口后端接入；只读/PPL/内核表、规则拦截、事件监控、强制删除及已验证的控制能力已落地。内核只做机制与基础合法性校验，策略与授权留在应用层；客户端可信身份识别暂缓在通信层扩展，未兼容 Windows Build 通过开放式偏移快照扩展。

- 尚未实现项、当前状态与验收标准统一维护在内部开发文档中；完成一项后同步移除条目。
- 未实现入口必须返回明确的 `Unsupported` / `NOT_SUPPORTED`，UI 不得静默失败或清空已有数据；驱动侧无单元测试（`test = false`），本机通过 `cargo check` / `cargo clippy --lib -- -D warnings` / `build.ps1` 验证，运行时以 VM/Driver Verifier 为准。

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
