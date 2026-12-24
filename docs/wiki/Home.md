# OpenSysView

**基于 Rust 与 [CPUI](https://github.com/piz-ewing/cpui) 构建的 Windows 原生系统分析与反 Rootkit 工具**

单文件原生 EXE · 直调 Win32 / NT API · 内置本地 MCP 服务

> **开发中版本说明**：内核驱动后端仍在开发中，内核表、回调/拦截、内核与物理内存读写等驱动相关功能暂不可用；更多功能还在开发中。

![OpenSysView 主界面](../images/main-window.png)

## 项目简介

OpenSysView 源于长期使用 [OpenArk](http://openark.blackint3.com:88/zh/) 的工作习惯：在延续熟悉的一体化系统分析与逆向体验的同时，提供一个完全开源、实现透明、构建可复现且可持续维护的原生替代方案。

项目直接调用 Win32 / NT API，源码与依赖链清晰可审计，界面使用 Rust 即时模式 UI 框架 CPUI 渲染，不依赖 Electron、WebView2 或额外运行时，并原生内置本地 MCP 服务，便于 AI 与自动化客户端接入。

## 核心特性

| 特性 | 说明 |
| --- | --- |
| **原生轻量** | Rust + CPUI 原生渲染，单文件即可运行，无浏览器内核或额外运行时。 |
| **一站式分析** | 进程、内核、内存、网络、启动项、安全状态、文件扫描与逆向工具集中在同一界面中。 |
| **MCP 自动化** | 内置本地 Streamable HTTP MCP 服务，支持 Bearer Token 认证、耗时任务异步执行与取消。 |
| **高效交互** | 原生即时模式界面，多套主题、中英双语、管理员权限切换、隐身运行模式与进程树过滤。 |

## 主要功能

- **进程与系统**：进程树、实时资源占用与流量、进程属性、线程、模块、句柄、窗口、特权、环境变量、PEB、内存扫描、进程保护等。
- **内核与驱动**：驱动/设备列表、回调、SSDT / ShadowSSDT、对象管理、ETW 监控、事件日志与硬件信息；驱动相关能力随真实驱动后端接入逐步开放。
- **内存与网络**：进程内存读写与搜索、内存区域/统计、端口与连接、路由、WFP、SPI、防火墙与流量统计。
- **存储与安全**：文件/注册表浏览、文件解锁、启动项、计划任务、服务、镜像劫持、Defender 与系统更新管理、垃圾清理。
- **扫描与逆向**：PE / ELF / Mach-O 结构解析、导入导出、资源、重定位、调试信息、.NET、字符串搜索、PE 转储、UPX 与壳检测。
- **辅助工具**：编程助手、系统检测报告、日志分析、控制台命令与可在线更新的工具库。

## 快速开始

1. 前往 [GitHub Releases](https://github.com/piz-ewing/OpenSysView/releases/latest) 下载 Windows x64 压缩包。
2. 解压后直接运行 `OpenSysView.exe`。
3. 应用配置与数据默认保存在 `%APPDATA%\OpenSysView`。

详细说明请参阅 [快速开始](快速开始.md)。

## Wiki 导航

| 页面 | 内容 |
| --- | --- |
| [快速开始](快速开始.md) | 系统要求、首次运行、数据目录与基础设置 |
| [功能指南](功能指南.md) | 各页面与主要功能的使用说明 |
| [MCP 自动化](MCP-自动化.md) | 本地 MCP 服务、客户端接入与安全说明 |
| [隐身模式与权限](隐身模式与权限.md) | 管理员提权、隐身运行模式与单实例行为 |
| [开发指南](开发指南.md) | 从源码构建、测试命令与日常开发约定 |
| [架构与开发对接指南](架构与开发对接指南.md) | 完整分层边界、操作管线、异步与交付检查清单 |
| [常见问题](常见问题.md) | 驱动状态、MCP 连接、权限与数据重置等问题 |

## 相关链接

- [GitHub 仓库](https://github.com/piz-ewing/OpenSysView)
- [问题反馈](https://github.com/piz-ewing/OpenSysView/issues)

## License

本项目基于 **MITNC-1.0** 协议开源，完整条款请参阅仓库中的 [`LICENSE.txt`](https://github.com/piz-ewing/OpenSysView/blob/main/LICENSE.txt)。
