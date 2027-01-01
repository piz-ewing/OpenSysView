# OpenSysView driver (Phase 0 + Phase 1 + Phase 2 core)

Phase 0 的 Rust 微过滤器底座：`filesystem-kernel-filter-rs` 迁移为一个独立 Cargo 工程，使用固定版本的 `wdk-sys 0.5.2` / `wdk-build 0.6.0` / `cargo-wdk 0.2.0`，共享协议位于 `../crates/proto`。

## 构建

前置条件：

- Rust `1.100.0`（`rust-toolchain.toml` 已固定），已安装 `x86_64-pc-windows-msvc` 目标。
- Visual Studio Build Tools（MSVC 14.52）与 Windows SDK `10.0.26100.0`。
- WDK `10.0.26100`（安装版或解压 NuGet 包），设置 `WDKContentRoot` 指向包含 `Include`、`Lib` 的目录（解压 NuGet 时通常是 `10.0.26100.<rev>\c`；`build.ps1` 会自动搜索盘符根下的 `tools\wdk\<ver>\c`）。
- `cargo-wdk`：
  ```powershell
  cargo install cargo-wdk --version 0.2.0 --locked
  ```
- `stampinf`、`inf2cat`、`infverif`、`signtool`、`makecert`、`certmgr` 在 `PATH` 中（分别来自 WDK 与 Windows SDK 的 bin/tools 目录）。

正式发布默认构建（未做驱动签名，输出到 `dist\`，不包含测试证书/测试安装脚本；发布前需用正式证书签名）：

```powershell
.\build.ps1
```

显式构建测试签名包（输出到独立目录 `dist-test\`，包含 `WDRLocalTestCert.cer` 与 `install-test-driver.ps1`/`uninstall-test-driver.ps1`；缺少任一必需产物会直接失败）：

```powershell
.\build.ps1 -SignMode test
```

手工只构建测试签名驱动包（仅用于 VM 调试，不建议作为发布流程）：

```powershell
$env:WDKContentRoot = 'C:\Tools\wdk\c'
cargo wdk build --sign-mode test --stampinf-args "-v 0.1.3.0"
```

手工测试包产物位于 `target\debug\OpenSysView_package\`：

- `OpenSysView.sys`
- `OpenSysView.inf`
- `opensysview.cat`
- `WDRLocalTestCert.cer`（仅 `--sign-mode test` 生成）
- `OpenSysView.pdb`

仅编译/检查：

```powershell
$env:WDKContentRoot = 'C:\path\to\wdk-content\c'  # 解压 NuGet 中实际含 Include/Lib 的目录
cargo check
cargo clippy --lib -- -D warnings
```

协议 crate 测试：

```powershell
cargo test --manifest-path ..\crates\proto\Cargo.toml
```

说明：当前 `driver/src` 没有 `#[cfg(test)]`/`#[test]`（驱动单元测试数为 0，且 `driver/Cargo.toml` 设置 `test = false`，`wdk-panic` 与测试 harness 冲突）；本机已通过 `cargo check`、`cargo clippy --lib -- -D warnings` 和 `cargo wdk build` 打包验证，运行时验证（VM、Driver Verifier、循环装卸等）仍需在目标 VM 完成。

## 虚拟机测试步骤

1. 在测试 VM 中开启测试签名并重启（Secure Boot 开启时需先关闭）：
   ```powershell
   bcdedit /set testsigning on
   ```
2. 导入测试证书（管理员 PowerShell）：
   ```powershell
   certutil -addstore -f Root WDRLocalTestCert.cer
   certutil -addstore -f TrustedPublisher WDRLocalTestCert.cer
   ```
3. 以管理员身份安装/启动服务和驱动（脚本只创建标准服务键，不预写 `Instances`，用于验证驱动内自补逻辑）：
   ```powershell
   .\scripts\install-test-driver.ps1 -DriverPath .\OpenSysView_package\OpenSysView.sys
   ```
4. 验证协议端口（管理员）：
   ```powershell
   .\scripts\port-probe.ps1
   .\scripts\port-probe.ps1 -EnableFileMonitoring
   .\scripts\port-probe.ps1 -Phase1
   ```
   脚本会依次发送 `HELLO`、`GET_CAPABILITIES`、`GET_DRIVER_VERSION`、`GET_STATUS`、可选 `ENABLE_FILE_MONITORING`、`DISCONNECT`，并打印响应字段。
5. 卸载服务：
   ```powershell
   .\scripts\uninstall-test-driver.ps1 -RemoveDriverFile
   ```

## 驱动日志

驱动写入管理员/SYSTEM 目录下的文件日志（追加写，拒绝重解析点，单次加载最多写 4 MiB；当前关闭 Info 级日志，默认仅记录错误/警告等）：

1. `\SystemRoot\System32\LogFiles\OpenSysView-driver.log`
2. `\SystemRoot\System32\drivers\OpenSysView-driver.log`

日志内容：错误/告警、注册表自补失败、连接/断开告警、危险操作拒绝/审计记录等；Info 级诊断（如 `DriverEntry`/`ENABLE_FILE_MONITORING` 阶段日志）当前关闭，不再逐请求写文件，也不输出内核指针。

## 注册表布局说明

- 默认不调用 `FltStartFiltering`：`DriverEntry` 只做实例配置自补、`FltRegisterFilter`、`FltCreateCommunicationPort`，加载后为零挂卷状态。
- 实例配置读取时同时检查 `<ServiceKey>\Instances` 与 `<ServiceKey>\Parameters\Instances`。
- 两处都不存在时：Windows 11 24H2（build >= 26100）写入 `Parameters\Instances`，更早版本写入 `Instances`；不覆盖已有 `DefaultInstance`、`Altitude`、`Flags`。
- `ENABLE_FILE_MONITORING` 才会调用一次 `FltStartFiltering`；卸载回调先 `FltCloseCommunicationPort`、排空客户端，再注销进程/映像/句柄/注册表回调并 disarm 规则/事件监控，最后 `FltUnregisterFilter`。
- 通信端口最大并发连接数为 `16`（`DEFAULT_MAX_CONNECTIONS = 16`，系统级硬上限，不是单会话上限）；连接拒绝与接受均记录连接序号、PID 和当前连接数。所有请求经 `driver/src/authorize.rs::authorize_request` 校验活动连接槽位 PID+StartKey，并复核连接时记录的客户端进程映像路径指纹；危险操作分级不在内核实现（由应用层 MCP/UI 策略控制）。驱动内只读请求共享 `ERESOURCE`、变更/规则/事件请求独占以保护共享状态；最后一个客户端断开自动清空规则并停止监控。同指纹同摘要的 `BIND_MODULE_OFFSETS` 视为幂等成功，同指纹不同摘要返回 `STATUS_REVISION_MISMATCH` 拒绝覆盖。
- 危险写策略仅在应用层：`WRITE_VIRTUAL_MEMORY`、`CLEAR_UNLOADED_DRIVER_CACHE`、`FORCE_DELETE_FILE` 在驱动侧只做参数/地址/锁校验并直接可用，`MEMORY_WRITE`/`FORCE_DELETE`/`PHYSICAL_WRITE` 按已实现能力宣告；`WRITE_PHYSICAL_MEMORY` 按页映射写入，仅校验 0 地址/溢出/长度/RAM 范围。
- 命令行加载需先勾选安全须知（默认不勾选）：切换到命令行加载方式及以命令行模式加载驱动前都会弹出安全须知确认；未勾选时不能以命令行模式进入内核模式；驱动工具箱的加载入口走标准驱动加载路径。`defaults.toml` 提供默认可编辑的加载/卸载脚本。`run_driver_command` 严格校验服务名 `[A-Za-z0-9_.-]{1,64}`、限制脚本大小与内容（拒绝 NUL/控制字符），脚本写入 `%ProgramData%\OpenSysView\driver-commands`（仅 Administrators/SYSTEM 受保护 DACL、随机文件名、`CREATE_NEW`、拒绝重解析点），经绝对路径 `cmd.exe` 执行并在结束后删除。

## Phase 1 能力与验证范围

- 新增协议 opcode：虚拟内存读/写（`0x0201`/`0x0202`）、物理内存只读（`0x0203`）、页表翻译（`0x0205`）、进程摘要/令牌/模块/内存映射/句柄/保护（`0x0301`/`0x0302`/`0x0303`/`0x0304`/`0x0305`/`0x0307`）、线程详情（`0x0306`）、进程 VAD（`0x030A`）、系统句柄分页（`0x030B`）、表查询（`0x0401`）、驱动设备/IO 派遣（`0x0501`/`0x0502`）、NDIS 块属性（`0x0503`）。
- 表查询支持：IDT、GDT、SSDT、ShadowSSDT、内核定时器/DPC、Worker 线程、调试回调/异常回调、minifilter 与 Minifilter 操作回调（`_FLT_FILTER.Operations` → `_FLT_OPERATION_REGISTRATION` 遍历，`table_id 13`）、NDIS Filter/Miniport/Protocol 块表、SystemHandles、Afd/Tdx/NsiProxy/Tcpip dispatch；SSDT/ShadowSSDT 通过 `KeServiceDescriptorTable` / `KeServiceDescriptorTableShadow` 的 PDB DataRva 槽位定位，按 x64 相对偏移解码服务地址并校验目标模块（R3 再用 PDB 解析函数名）。内核定时器通过 `_KPRCB.TimerTable` / `_KTIMER_TABLE.TimerEntries` / `_KTIMER` / `_KDPC` 槽位与 `KiProcessorBlock`、`KiWaitNever`、`KiWaitAlways` 数据符号遍历各 CPU 的定时器表，解码 `KTIMER.Dpc` 后读取 `_KDPC.DeferredRoutine`；独立 DPC 通过 `_KPRCB.DpcData` → `_KDPC_DATA.DpcList` → `_KDPC_LIST.ListHead.Next` / `_KDPC.DpcListEntry.Next` 遍历并读取 `_KDPC.DeferredRoutine`；IO 定时器通过 `IopTimerQueueHead` 列表遍历 `_IO_TIMER`（`TimerRoutine`/`DeviceObject`/`TimerFlag`）。这些行共用 `table_id 6`，返回回调入口/类型/周期/状态/驱动路径/DPC或设备对象/定时器对象（`notifyTimers`）。Worker 线程表通过 PDB `CODE_RVA` 槽位解析 `ExpWorkerThread` 函数地址，调用 `ZwQuerySystemInformation(SystemProcessInformation)` 遍历 `SYSTEM_THREAD_INFORMATION`，按 `StartAddress` 匹配后用 `PsLookupThreadByThreadId` 获取线程对象，返回线程对象/TID/优先级/切换次数/状态/地址（`table_id 7`，`notifyWorkers`）。调试回调/异常回调通过 ntoskrnl PDB 的 `KeBugCheckCallbackListHead` / `KeBugCheckReasonCallbackListHead` 数据符号定位链表头，按 ndis PDB 解析的 `_KBUGCHECK_CALLBACK_RECORD` / `_KBUGCHECK_REASON_CALLBACK_RECORD` 字段遍历并校验双向链表与记录状态，返回回调入口/类型/路径/Callback Extra（`table_id 11` `DebugCallbacks` / `table_id 12` `DebugExceptions`）。NDIS 块表通过 ndis PDB 数据符号 `ndisGlobalFilterList`/`ndisMiniportList`/`ndisProtocolList` 及 `_NDIS_FILTER_BLOCK`/`_NDIS_MINIPORT_BLOCK`/`_NDIS_PROTOCOL_BLOCK`/`_NDIS_M_DRIVER_BLOCK`/`_UNICODE_STRING` 字段槽位遍历，返回类型/Block 地址/下一个 Block/关联 Block 或对象/驱动路径/状态/接口索引/名称（`table_id 24` `Ndis`）。`GET_NDIS_PROPERTIES` 接受块类型与地址，校验目标块存在于对应 NDIS 全局链表且类型一致后，按 PDB 槽位读取并返回属性键值对（Filter/Miniport/Protocol 的上下文、驱动对象、驱动服务、Filter Driver Block/Miniport Block、发送/接收处理函数，以及过滤器 Characteristics 发送/接收回调、绕过状态与绕过计数等）。NDIS 写控制以 LWF Filter Block 为目标：在 `_NDIS_FILTER_BLOCK.Characteristics`、相关过滤块 `NextSend/NextIndicateReceiveNetBufferListsHandler[Context]` 与 `_NDIS_MINIPORT_BLOCK.Next.Send/Indicate` 上安装可逆透传 shim（通过 `NdisFSendNetBufferLists` / `NdisFIndicateReceiveNetBufferLists` 继续下送/上送），状态以非分页原子槽位保存，驱动卸载时自动恢复；仅允许 `LWF Filter Block`，非过滤器块或重复启停返回明确错误。`QUERY_SYSTEM_HANDLES` 通过 `ZwQuerySystemInformation(SystemExtendedHandleInformation)` 构建分页池系统句柄快照（按 PID/句柄排序、ERESOURCE 保护并支持 refresh），以 1024 项/页返回 `SystemHandlesEntry`（可选 PID 过滤）；`QUERY_TABLE table_id 25` 复用该快照返回基础行。网络派遣表同时枚举 `MajorFunction` 与 `FastIoDispatch`，并用目标驱动 PE `.text` 节区校验函数指针，越界行以 `! outside module .text` 标记并保留到公司/描述补全。表页采用 `TablePageHeader + (u16 cell_count,u16 reserved) + u32 byte_len + UTF-16LE` 编码，按 `cursor`/`limit` 分页。
- `QUERY_PROCESS_MEMORY_MAP` 使用内核 `ZwQueryVirtualMemory(MemoryBasicInformation)` 分页返回虚拟内存区域；`QUERY_PROCESS_VAD` 按 `_EPROCESS.VadRoot` / `_RTL_AVL_TREE` / `_RTL_BALANCED_NODE` / `_MMVAD_SHORT` PDB 槽位遍历 AVL 树并校验边界。两者都经双模式 `SysOps` 提供（应用层 `VirtualQueryEx`、内核层驱动），并接入 UI“查看VAD”与 MCP `process_vad`。
- `QUERY_PROCESS_HANDLES` 在驱动中通过 `ZwQuerySystemInformation(SystemExtendedHandleInformation)` 查询系统句柄快照，按目标 PID 过滤后以 `cursor/limit` 分页返回句柄、类型索引、访问掩码、属性与对象地址；缓冲使用分页池并在 `PASSIVE_LEVEL` 查询。R3 通过 `SysOps::query_process_handles` 统一入口：用户态走既有 `NtQuerySystemInformation` + 对象名/文件路径补全，内核态走驱动并映射对象类型名（对象名可为空），UI 句柄页与 MCP `process_handles` 共用该入口。
- 页表翻译结果包含 PTE 状态（Mapped/Table/PageFile/Transition/Prototype/DemandZero/Unmapped），区分 4/5 级页表与 4 KB/2 MB/1 GB 大页；R3 地址转换页与进程内存页表详情均经 `DriverControl::translate_virtual_address` 调用。
- 进程模块枚举支持 64 位与 WOW64 32 位布局；ETHREAD 已返回 `start_address`/`win32_start_address`/`suspend_count`/`state`/`wait_reason`/`cross_thread_flags`/`context_switches`/`kernel_time`/`user_time`（动态 PDB 偏移绑定后），并扩展 `irp_list_count`（按 `_LIST_ENTRY.Flink` 遍历，最多 4096 项，截断置位）、`top_level_irp`、`impersonation_data`（`_ETHREAD.ClientSecurity.ImpersonationData`）与 `detail_flags` 可用性位，相应 PDB 槽位 31–35 由 manifest 下发。令牌 integrity SID 直接读取 `SeQueryInformationToken(TokenIntegrityLevel)` 返回的 RID 值构造 `S-1-16-<rid>`（该类别输出标量 RID，不是池指针，不能释放）。
- `port-probe.ps1 -Phase1` 会对当前进程执行进程摘要/令牌/模块/内存映射/VAD/句柄/保护/线程查询、虚拟内存读、页表翻译与物理内存读、IDT/GDT/SSDT/ShadowSSDT/通知与注册表回调/过滤驱动/热键/GUI 消息钩子/事件钩子/窗口定时器/句柄/内核定时器/Worker 线程/调试回调/异常回调/NDIS/minifilter/Minifilter 操作/WFP Callouts/网络安全 dispatch/SystemHandles 表查询、`QUERY_SYSTEM_HANDLES` 系统句柄分页、`GET_NDIS_PROPERTIES` 属性查询，以及 `\Driver\Null` 的设备和派遣表查询；`-Offsets -ClearOffsets` 额外验证偏移清空与 generation/绑定状态变化。
- 已实现只读能力（驱动→协议→R3/UI/MCP/probe 已接线并完成 VM 验证）包括：通知/注册表回调、过滤驱动/过滤回调、热键、GUI 消息钩子/事件钩子/窗口定时器/句柄、WFP Callouts、已卸载驱动 `MmUnloadedDrivers` / `PiDDBCacheTable` / `g_KernelHashBucketList` / `g_PEProcessHashBucketList` 枚举、minifilter 与操作回调、调试回调/异常回调、网络派遣表、NDIS 表与属性、SystemHandles、VAD/句柄/内存映射等。`CLEAR_UNLOADED_DRIVER_CACHE` 在应用层危险操作 opt-in 开启时可用，支持上述四个清理源（含 26200 `ci.dll` 两个 hash bucket 源）。
- 当前功能缺口已清零：对象回调表与启停/移除、系统回调启停、legacy 过滤驱动删除、GUI Hook 三类对象移除、WFP Callout 启停/删除、NDIS LWF 过滤器绕过/恢复、`SET_DEFENDER_BLOCK_RULES`、WFP ALE 网络规则域（`block_network*` 与 `ip_address`/`port_header`，V4/V6 出站连接与入站接受）以及 `KernelAction` 全部 10 个动作均已实现并通过 VM 与 Driver Verifier 回归；仅保留内部开发文档中的长期/暂缓项。

## Phase 2 核心能力与边界

- 驱动入口仍保持默认零挂卷：`DriverEntry` 注册 filter（`IRP_MJ_CREATE`/`IRP_MJ_SET_INFORMATION` Pre 回调）、通信端口与规则/拦截模块，但不调用 `FltStartFiltering`；文件回调仅在 `ENABLE_FILE_MONITORING` 启动过滤后收到 I/O（R3 启动含 FILE 的监控或提交含启用文件域规则的快照时自动发送该请求）。进程创建/映像加载/对象句柄/注册表回调在入口注册，默认无规则时全局放行。
- 规则协议：`RULE_SET_SNAPSHOT (0x0700)`、`RULE_GET_STATUS (0x0701)`、`MONITOR_START (0x0702)`、`MONITOR_STOP (0x0703)`、`EVENT_PULL (0x0704)`；`driver/src/rules.rs` 使用非分页快照 + `EX_RUNDOWN_REF` + 自旋锁原子替换，校验失败保留旧快照；`driver/src/monitor.rs` 使用 64 槽无锁环形缓冲并合并上报 `dropped_count`，支持在 DISPATCH_LEVEL 记录网络事件。网络规则域通过 `driver/src/network_rules.rs` 注册 4 个 WFP ALE Callout（V4/V6 `ALE_AUTH_CONNECT` 与 `ALE_AUTH_RECV_ACCEPT`），读取五元组/进程元数据并接入 `rules::evaluate_network`，命中 `Block` 返回 `FWP_ACTION_BLOCK` 并记录 `Network` 域事件。
- 拦截动作：`Audit` 记录事件放行；`Block` 在文件 Pre 回调返回 `FLT_PREOP_COMPLETE/ACCESS_DENIED`、进程创建写回 `CreationStatus=ACCESS_DENIED`、句柄将 `DesiredAccess` 清零、注册表返回 `STATUS_ACCESS_DENIED`；`StripAccess` 仅允许 `HANDLE` 域并清除 `strip_mask`；HANDLE 规则目标路径使用目标进程映像基名（`PsGetThreadProcess`/`PsGetProcessImageFileName`），支持进程名通配/target_pid/访问掩码；规则动作只有 `Audit`/`Block`/`StripAccess`（无 `AskUser`）。映像加载通知回调只记录事件；`IMAGE_LOAD` 的 `Block` 由 Minifilter `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` PreOp 在可执行映射前拒绝（VM 实测匹配路径的映像启动返回“拒绝访问”），通知回调本身不能否决加载。受保护进程（PID<=4、System/smss/csrss/wininit/services/lsass/winlogon、当前活动客户端）豁免以防自锁。
- 强制删除：`FORCE_DELETE_FILE (0x0206)` 接收归一化 `\??\...`/`\??\UNC\...` NT 路径（R3 拒绝相对路径、设备命名空间、盘符根/共享根），`ZwCreateFile` 后调用 `FileDispositionInformationEx`（DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE），目录在 `STATUS_FILE_IS_A_DIRECTORY` 时以 `FILE_DIRECTORY_FILE` 重试；该 opcode 属 `Dangerous`，需要 opt-in 且通过映像哈希校验。
- 边界与验证：内核只做机制与基础合法性校验，危险操作策略在应用层；暂缓与长期扩展项见内部开发文档。驱动侧无单元测试（`test = false`），本机通过 `cargo check`、`cargo clippy --lib -- -D warnings`（含 `/INTEGRITYCHECK` 链接参数）与 `build.ps1`/`cargo wdk build` 打包；网络规则、WFP Callout 启停、NDIS 绕过/恢复、GUI Hook 移除、ci hash bucket 清理等已在 Windows 11 测试环境 + Driver Verifier（Special Pool、Force IRQL、Deadlock Detection、Pool Tracking、I/O Verification）下回归通过。

## 协议布局

`crates/proto/src/lib.rs` 是唯一真源；所有结构体为 `#[repr(C)]` 小端固定宽度字段，`size_of` 在编译期断言。Phase 0 请求头与响应头均为 40 字节：

```text
RequestHeader  : magic u32 | proto_version u32 | opcode u32 | flags u32 | request_id u64 | payload_len u32 | auth_len u32 | reserved u64
ResponseHeader : magic u32 | proto_version u32 | opcode u32 | flags u32 | request_id u64 | status i32 | payload_len u32 | reserved u64
```

magic = `0x4F535650`，proto_version = `1`，最大消息 64 KiB。
