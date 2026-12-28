# OpenSysView 路线报告与维护计划

本文件记录项目当前路线状态与周期性维护节奏。具体待办与审查遗留项见 [`TODO.md`](TODO.md)，基础行为不变量与回归守护见 [`buglist.md`](buglist.md)。

## 路线报告

- **内核驱动后端**：当前 `src/windows/kernel/driver_control.rs` 仍为 `DriverControlStub`，驱动相关能力需待真实驱动接入后开放，详见 `TODO.md` 的「内核驱动开发计划」。
- **UI 框架**：使用本地 `cpui` fork（分支 `local/OpenSysView`），涉及 CPUI 的改动需同步 cpui 侧的测试与 `Cargo.lock`。
- **质量守护**：用户可见修复需附先红后绿的回归测试；列表、树、表格、浮层与异步刷新相关的漂移按 `buglist.md` 规则维护。

## 维护计划

| 项目 | 周期 | 内容 |
| --- | --- | --- |
| 日常 issues 问题维护 | 工作日 | 跟进新提交的 issues，复现与分类问题，按需补充回归测试并更新 `buglist.md`。 |
| cpui 周期维护 | 每周 | 跟进本地 `cpui` fork 的修复与升级，回归 `[OpenSysView cpui extension]` 标记行为，同步两侧测试与 `Cargo.lock`。 |
| 新功能开发 | 每周 | 按 `TODO.md` 推进功能与内核驱动接入，遵循 `agent.md` 中的分层、异步与交付检查清单。 |
