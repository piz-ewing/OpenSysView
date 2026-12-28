<h1 align="center">OpenSysView</h1>

<p align="center">
  <strong>基于 Rust 与 <a href="https://github.com/piz-ewing/cpui">CPUI</a> 构建的 Windows 原生系统分析与反 Rootkit 工具</strong><br />
  单文件原生 EXE · 直调 Win32 / NT API · 内置本地 MCP 服务
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4?style=flat-square" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-Edition%202024-DEA584?style=flat-square" />
  <img alt="UI" src="https://img.shields.io/badge/UI-CPUI%20Native-22C55E?style=flat-square" />
  <img alt="MCP" src="https://img.shields.io/badge/MCP-Streamable%20HTTP-7C3AED?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/license-MITNC--1.1-3B82F6?style=flat-square" />
  <img alt="Downloads" src="https://img.shields.io/github/downloads/piz-ewing/OpenSysView/total?style=flat-square&color=F97316" />
</p>

<p align="center">
  <a href="https://github.com/piz-ewing/OpenSysView/releases/latest">下载最新版本</a> ·
  <a href="https://github.com/piz-ewing/OpenSysView/wiki/架构与开发对接指南">开发文档</a> ·
  <a href="https://github.com/piz-ewing/OpenSysView/wiki">Wiki</a> ·
  <a href="https://github.com/piz-ewing/OpenSysView/issues">问题反馈</a>
</p>

> **开发中版本说明**：内核驱动后端仍在开发中，内核表、回调/拦截、内核与物理内存读写等驱动相关功能暂不可用；更多功能还在开发中。

![OpenSysView 主界面](docs/images/main-window.png)

## 项目简介与核心特性

OpenSysView 源于长期使用 OpenArk 的工作习惯：在延续熟悉的一体化系统分析与逆向体验的同时，致力于提供一个**完全开源、实现透明、构建可复现且可持续维护**的原生替代方案。项目直接调用 Win32 / NT API，源码与依赖链清晰可审计，并针对 Windows 11 与 AI 自动化场景原生内置了本地 MCP 能力。

| 特性 | 说明 |
| --- | --- |
| **原生轻量** | 基于 Rust 与 CPUI 原生渲染，单文件即可运行，无 Electron、WebView2 或额外运行时依赖。 |
| **一站式分析** | 将系统排查与逆向分析整合至统一界面，告别在多款工具间频繁切换的割裂感。 |
| **MCP 自动化** | 内置本地 MCP 服务，让 AI 与自动化客户端直接复用系统分析能力；耗时任务支持异步执行与随时取消。 |
| **高效交互** | 原生即时模式（Immediate Mode）界面搭配多套主题与中英双语，兼顾高频操作效率、权限切换与隐身模式场景。 |

## 快速开始

前往 [GitHub Releases](https://github.com/piz-ewing/OpenSysView/releases/latest) 下载 Windows x64 压缩包，解压后直接运行 `OpenSysView.exe` 即可使用。应用配置与数据默认保存在 `%APPDATA%\OpenSysView`。

## MCP 自动化接入

无需额外部署服务端，即可将 OpenSysView 的系统能力接入主流 AI 客户端：

- **开箱即用**：在软件中打开 **设置 → MCP**，一键复制包含当前 Token 的配置并粘贴至 AI 客户端。
- **广泛兼容**：支持 Codex、DeepSeek、Gemini 以及任意标准 MCP 客户端 / Agent Harness。
- **自然语言驱动**：直接描述排查或逆向目标，AI 将自动编排并调用工具完成查询、定位与操作。

> **安全提示**：MCP 工具具备真实的本地系统控制能力，请妥善保管访问 Token，避免泄露或暴露至不可信网络环境。

## 从源码构建

**环境要求**：Windows 10/11 x64、Rust stable（Edition 2024）、Visual Studio Build Tools、Git。

```powershell
git clone https://github.com/piz-ewing/OpenSysView.git
cd OpenSysView

# 开发模式运行
cargo run

# 编译 Release 版本
cargo build --release

# 可选：使用 UPX 压缩体积
upx --best .\target\release\OpenSysView.exe
```

## 开发计划

* [ ] **内核驱动后端接入**：实现真实驱动加载、设备打开、版本校验与 IOCTL 通信协议，并通过 `with_driver` 统一封装访问。

路线状态与日常/每周维护节奏见 [`ROADMAP.md`](ROADMAP.md)，详细待办见 [`TODO.md`](TODO.md)。

## 社区与致谢

- **[CPUI](https://github.com/piz-ewing/cpui)** — 本项目使用的即时模式 UI 框架，提供原生、轻量、高性能的纯 CPU 渲染基础。
- **[OpenArk](http://openark.blackint3.com:88/zh/)** — 在系统分析工具布局与功能设计上给予了重要启发。
- **goblin / iced-x86 / rmcp / windows-rs** — 感谢这些优秀开源项目与所有依赖库作者。

## License

本项目基于 **MITNC-1.1** 协议开源，完整条款请参阅 [`LICENSE.txt`](LICENSE.txt)。
