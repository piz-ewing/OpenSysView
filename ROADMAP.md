# OpenSysView 路线报告与维护计划

本文件记录项目当前路线状态与周期性维护节奏。具体待办与审查遗留项见 [`TODO.md`](TODO.md)，基础行为不变量与回归守护见 [`buglist.md`](buglist.md)。

## 路线报告

- **内核驱动后端**：Phase 0 已完成，真实 FltMgr 通信端口与只读/PPL/内核表、规则拦截、事件监控、强制删除及已实测控制能力均已接入；驱动仅做机制与基础边界校验，危险操作策略在应用层，通信层保留调用者与映像路径指纹校验。
- **UI 框架**：使用本地 `cpui` fork（分支 `local/OpenSysView`），涉及 CPUI 的改动需同步 cpui 侧的测试与 `Cargo.lock`。
- **质量守护**：用户可见修复需附先红后绿的回归测试；列表、树、表格、浮层与异步刷新相关的漂移按 `buglist.md` 规则维护。驱动侧无单元测试（`test = false`），本机设置 `WDKContentRoot` 后已通过 `cargo check` / `cargo clippy --lib -- -D warnings` / `build.ps1` 编译打包验证；测试数量以实际命令输出为准，基线漂移与已知限制见 [`buglist.md`](buglist.md)。

## 维护计划

| 项目 | 周期 | 内容 |
| --- | --- | --- |
| 日常 issues 问题维护 | 工作日 | 跟进新提交的 issues，复现与分类问题，按需补充回归测试并更新 `buglist.md`。 |
| cpui 周期维护 | 每周 | 跟进本地 `cpui` fork 的修复与升级，回归 `[OpenSysView cpui extension]` 标记行为，同步两侧测试与 `Cargo.lock`。 |
| 新功能开发 | 每周 | 按 `TODO.md` 推进功能与内核驱动接入，遵循 `agent.md` 中的分层、异步与交付检查清单。 |
