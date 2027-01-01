[简体中文](功能指南.md) · **English**

# Feature Guide

This page introduces OpenSysView's main features by primary page. Some system-level operations require administrator privileges; see [Invisible Mode & Permissions](Invisible-Mode-and-Permissions-en.md).

## Process

The Process page provides a real-time process list and process tree view. You can filter by process name/path/PID with wildcards or regular expressions, and optionally show exited processes. The list displays PID, parent process, CPU, memory, upload/download rate, cumulative traffic, and other metrics.

Main supported operations include:

- Kill processes, suspend/resume threads, restart processes
- Run or restart as administrator
- Copy cells/selected rows, export the process list
- Create full dumps or minidumps
- Advanced operations such as remote thread injection and process protection (use with caution as prompted)

After selecting a process, the inspector on the right provides 13 property tabs:

| Tab | Description |
| --- | --- |
| Basic Info | Process path, command line, version, start time, PID/PPID, etc. |
| Threads | Thread list, state, priority, TEB/ETHREAD/stack, etc. |
| Modules | Loaded modules, path, base address, size, version, and company information |
| Handles | File, registry, event, and other handles, with close/copy/permission-change actions |
| Memory | Memory regions, protection attributes, statistics, and layout |
| Network | Process-related connection/port information |
| Windows | Process windows, class names, WndProc, and visibility |
| Security | Token, privileges, integrity level, and security attributes |
| Environment Variables | Process environment block contents |
| Kernel Callback Table | Process-related kernel callbacks and driver information |
| PEB | Process PEB structure and key fields |
| Memory Scan | Module memory scanning and hook detection |
| Process Protection | Process protection settings and status view |

Available actions in the context menu and toolbar are enabled dynamically based on the selected object and permissions.

## Kernel

The left side of the Kernel page contains the following sections:

- **Kernel Entry**: system information, hardware information, and common entries
- **Driver Management**: driver list, unloaded drivers, driver toolbox
- **System Callbacks**: Callbacks, Filters, Minifilters, Timers, worker threads, and system threads
- **System Hotkeys**: kernel hotkey list
- **I/O Management**: SSDT, ShadowSSDT, IDT, GDT, and IOCTLS
- **Object Management**: object type table, memory section objects, and system handles
- **GUI Management**: message hooks, event hooks, window timers, window list, GUI handles, and Atom table
- **Memory Management**: memory statistics, memory layout, address translation, memory search, and memory read/write
- **Storage Management**: file management, registry management, file unlocking, and file suspension
- **Network Management**: ports, routing table, WFP filters and callbacks, AFD/TDX/NSIProxy/TCPIP/NDIS/SPI extension tables, Hosts file, and firewall
- **Security Management**: antivirus software, Windows Update, Defender control, and Hyper-V
- **Debugging Components**: symbol management, debug callbacks, exception callbacks, and plugin management
- **Startup Management**: startup items, scheduled tasks, services, and image hijacking
- **Dynamic Monitoring**: ETW monitoring, callback monitoring, and system interception

The top of the Kernel page also provides shortcuts for traffic statistics, local IP, port scan, and traffic details.

## Memory

Memory-related capabilities are distributed across process properties, kernel memory management, and the console:

- View process memory regions, protection attributes, commit/reserve state, and memory statistics
- Read, write, and search process memory by bytes/strings/patterns
- View memory layout and address translation information
- Scan module exports, PE sections, and in-memory hooks
- Dump sections or modules to files
- The console `.mm` command provides memory information, read, and write entries

Writing memory or opening protected processes usually requires administrator privileges; on failure, underlying error details are preserved for diagnosis.

## Network

Network-related features include:

- **Ports and connections**: TCP/UDP ports, protocol, local/remote address, state, bytes sent/received, and rate
- **Routing table**: destination network, mask, gateway, interface index, and metric
- **WFP**: filter and callback lists
- **SPI / extended network tables**: AFD, TDX, NSIProxy, TCPIP, NDIS, and properties
- **Firewall**: view, save/delete rules, and toggle operations
- **Traffic statistics**: upload/download summary, today's traffic, history, and traffic details
- **Other**: flush DNS cache, view local IP, port scan, and network interface information

## Storage and Cleanup

- **Files and registry**: file system browsing, shortcuts to common paths, file unlocking, registry tree and value viewing
- **Junk cleanup**: scan junk files/directories and clean them, showing folders, file count, total size, and cleanup status
- **Toolbox directory**: view and run local tools, manage Toolbox repository updates
- **Prefetch / Recent files** and related system data viewers

## Security and Startup

In **Kernel → Security Management / Startup Management**, you can view and manage:

- Startup items, scheduled tasks, services, image hijacking, and driver services
- Antivirus software and firewall status
- Windows Update status and pause/enable controls
- Defender status, real-time protection, and exclusions
- Hyper-V related information

These operations may modify system state. Confirm the target and impact scope before running them, and make sure you have administrator privileges.

## File Scanning and Reverse Engineering

The **File Scanner** page analyzes PE, ELF, Mach-O, and other binary files:

- File summary and hashes, file type identification
- PE headers, sections, data directories, imports, exports, relocations, debug information, load configuration, and resources
- .NET field and stream information
- ELF / Mach-O headers, segments, sections, symbols, dynamic information, relocations, and notes
- String search (regular expressions supported)
- PE dumping and module dumping
- UPX packing/unpacking
- Packer and PE structure anomaly detection, WinCheckSec checks, and VirusTotal lookup entry
- Conversions between RVA / VA / file offset / image base

Resource previews and some scan results can be saved or copied for further analysis.

## CoderKit

The **CoderKit** page contains five tool sections:

- **Text Encoding**: common encoding/decoding, code page conversion, and multi-byte viewer
- **Math Calculations**: expression evaluation and numeric base/format conversion
- **Constants**: DOS error codes, NTSTATUS, HRESULT lookup, and Windows message ID lookup
- **Cryptographic Algorithms**: common hash/encoding/cryptography helper calculations
- **Assembly Tools**: x86/x64 assemble and disassemble, endianness, and expression helpers

## System Check

The **System Check** page includes:

- **Log Analysis**: application, system, security, and blue-screen logs with details
- **Data Collection**: collect system information by category: system/process/kernel/network/startup/security/storage
- Export TXT / JSON / HTML reports
- View historical check records and saved results

## Toolbox

The **Toolbox** page provides:

- Tool search and category browsing: Windows, Linux, Android, development dependencies, system tools, and other tools
- Refresh, update, and download the built-in tool repository catalog
- Tool run-count statistics and sorting by run count
- Fixed tool/debugger path settings
- Junk cleanup panel

Whether tools are downloaded and paths configured is shown in the list; if missing, configure the directory or download as prompted in Toolbox settings.

## Console

Open the console via **View → Console**. It supports built-in commands and argument completion. Common commands include:

- `.help`: view help (optionally filter by keyword)
- `.cls` / `.history`: clear or view command history
- `.ps`: process list, filtering, module view, restart, kill, and injection
- `.pstree`: show the process tree
- `.ts` / `.fmt`: timestamp and number format conversion
- `.err`: show recent errors or query LastError / NTSTATUS
- `.msg` / `.wnd`: window message IDs and window list queries
- `.cmd` / `.start`: run commands synchronously or start external programs asynchronously
- `.mm` / `.fs`: memory and file information, read, and write
- `.mcp [start [port] | stop | status | token]`: control the local MCP service
- `.restart` / `.exit`: restart or exit OpenSysView

## Appearance and Interaction

- Multiple themes with light/dark/follow-system modes
- Font, scale, opacity, theme colors (accent/hover), and system color preset configuration
- Chinese/English interface switching
- Table sorting, filtering, search history, multi-select, tree expansion, and column resizing
- Secondary window position/size persistence with debounced saving
- Log level, single instance, start with Windows, tray, and context menu integration
