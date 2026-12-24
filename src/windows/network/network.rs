//! 网络管理：真实 TCP/UDP 端点、IPv4 路由表与 Windows 防火墙规则。

use crate::application::error::{AppError, BackendError, BackgroundError};

use crate::windows::process::process::{
    TcpConnectionKey, connection_traffic_snapshot, format_rate, format_total, is_trackable_state,
};
use crate::windows::system::gui::process_path;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::ptr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, CreateIpForwardEntry2,
    DeleteIpForwardEntry2, FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIfTable2, GetIpForwardTable2,
    IP_ADAPTER_ADDRESSES_LH, InitializeIpForwardEntry, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};
use windows_sys::Win32::System::Registry::KEY_SET_VALUE;

fn tcp_state_text(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn endpoint(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

/// 进程列表缓存中的进程信息；端口表用于复用路径与连接实例标识。
#[derive(Clone, Debug, Default)]
pub struct PortProcessInfo {
    pub create_time: Option<u64>,
    pub path: String,
}

struct PortRowEntry {
    cells: Vec<String>,
    traffic_key: Option<TcpConnectionKey>,
}

fn tcp_traffic_placeholder(state: u32) -> [String; 4] {
    if state == MIB_TCP_STATE_LISTEN as u32 {
        ["0 B".into(), "0 B".into(), "0 B/s".into(), "0 B/s".into()]
    } else {
        ["-".into(), "-".into(), "-".into(), "-".into()]
    }
}

pub fn port_rows() -> Result<Vec<Vec<String>>, BackendError> {
    port_rows_with_cache(None)
}

/// 枚举 TCP/UDP 端点并填充流量列。`processes` 来自进程列表缓存时直接复用
/// 路径与进程创建时间，流量统计复用进程列表采样发布的连接快照。
pub fn port_rows_with_cache(
    processes: Option<&HashMap<u32, PortProcessInfo>>,
) -> Result<Vec<Vec<String>>, BackendError> {
    let mut entries: Vec<PortRowEntry> = Vec::new();
    let mut paths: HashMap<u32, String> = HashMap::new();
    let mut path_for = |pid: u32| -> String {
        if let Some(info) = processes.and_then(|map| map.get(&pid)) {
            let path = info.path.trim();
            if !path.is_empty() && path != "-" {
                return path.to_owned();
            }
        }
        paths
            .entry(pid)
            .or_insert_with(|| {
                let path = process_path(pid);
                if path == "-" { String::new() } else { path }
            })
            .clone()
    };
    let create_time_for = |pid: u32| -> u64 {
        processes
            .and_then(|map| map.get(&pid))
            .and_then(|info| info.create_time)
            .unwrap_or(0)
    };
    for (family, is_v6) in [(AF_INET as u32, false), (AF_INET6 as u32, true)] {
        if is_v6 {
            let tcp_rows =
                match crate::windows::network::tables::tcp_table::<MIB_TCP6ROW_OWNER_PID>(family) {
                    Ok(rows) => rows,
                    Err(error) => {
                        log::warn!("无法查询 TCP 端口表：{error}；该表将显示为空");
                        Vec::new()
                    }
                };
            for row in tcp_rows {
                let local_ip = Ipv6Addr::from(row.ucLocalAddr).to_string();
                let remote_ip = Ipv6Addr::from(row.ucRemoteAddr).to_string();
                let local_port = u16::from_be(row.dwLocalPort as u16);
                let remote_port = u16::from_be(row.dwRemotePort as u16);
                let traffic_key = is_trackable_state(row.dwState).then(|| TcpConnectionKey::V6 {
                    instance: (row.dwOwningPid, create_time_for(row.dwOwningPid)),
                    local_addr: row.ucLocalAddr,
                    local_scope: row.dwLocalScopeId,
                    local_port: row.dwLocalPort as u16,
                    remote_addr: row.ucRemoteAddr,
                    remote_scope: row.dwRemoteScopeId,
                    remote_port: row.dwRemotePort as u16,
                });
                let [sent, received, upload, download] = tcp_traffic_placeholder(row.dwState);
                entries.push(PortRowEntry {
                    cells: vec![
                        "TCP".into(),
                        endpoint(&local_ip, local_port),
                        endpoint(&remote_ip, remote_port),
                        tcp_state_text(row.dwState).into(),
                        sent,
                        received,
                        upload,
                        download,
                        row.dwOwningPid.to_string(),
                        path_for(row.dwOwningPid),
                    ],
                    traffic_key,
                });
            }
            let udp_rows =
                match crate::windows::network::tables::udp_table::<MIB_UDP6ROW_OWNER_PID>(family) {
                    Ok(rows) => rows,
                    Err(error) => {
                        log::warn!("无法查询 UDP 端口表：{error}；该表将显示为空");
                        Vec::new()
                    }
                };
            for row in udp_rows {
                let local_ip = Ipv6Addr::from(row.ucLocalAddr).to_string();
                let local_port = u16::from_be(row.dwLocalPort as u16);
                entries.push(PortRowEntry {
                    cells: vec![
                        "UDP".into(),
                        endpoint(&local_ip, local_port),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        row.dwOwningPid.to_string(),
                        path_for(row.dwOwningPid),
                    ],
                    traffic_key: None,
                });
            }
        } else {
            let tcp_rows =
                match crate::windows::network::tables::tcp_table::<MIB_TCPROW_OWNER_PID>(family) {
                    Ok(rows) => rows,
                    Err(error) => {
                        log::warn!("无法查询 TCP 端口表：{error}；该表将显示为空");
                        Vec::new()
                    }
                };
            for row in tcp_rows {
                let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
                let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string();
                let local_port = u16::from_be(row.dwLocalPort as u16);
                let remote_port = u16::from_be(row.dwRemotePort as u16);
                let traffic_key = is_trackable_state(row.dwState).then(|| TcpConnectionKey::V4 {
                    instance: (row.dwOwningPid, create_time_for(row.dwOwningPid)),
                    local_addr: row.dwLocalAddr,
                    local_port: row.dwLocalPort as u16,
                    remote_addr: row.dwRemoteAddr,
                    remote_port: row.dwRemotePort as u16,
                });
                let [sent, received, upload, download] = tcp_traffic_placeholder(row.dwState);
                entries.push(PortRowEntry {
                    cells: vec![
                        "TCP".into(),
                        endpoint(&local_ip, local_port),
                        endpoint(&remote_ip, remote_port),
                        tcp_state_text(row.dwState).into(),
                        sent,
                        received,
                        upload,
                        download,
                        row.dwOwningPid.to_string(),
                        path_for(row.dwOwningPid),
                    ],
                    traffic_key,
                });
            }
            let udp_rows =
                match crate::windows::network::tables::udp_table::<MIB_UDPROW_OWNER_PID>(family) {
                    Ok(rows) => rows,
                    Err(error) => {
                        log::warn!("无法查询 UDP 端口表：{error}；该表将显示为空");
                        Vec::new()
                    }
                };
            for row in udp_rows {
                let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
                let local_port = u16::from_be(row.dwLocalPort as u16);
                entries.push(PortRowEntry {
                    cells: vec![
                        "UDP".into(),
                        endpoint(&local_ip, local_port),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        row.dwOwningPid.to_string(),
                        path_for(row.dwOwningPid),
                    ],
                    traffic_key: None,
                });
            }
        }
    }
    let traffic = connection_traffic_snapshot();
    for entry in &mut entries {
        let Some(key) = entry.traffic_key.take() else {
            continue;
        };
        let Some(stats) = traffic.get(&key) else {
            continue;
        };
        entry.cells[4] = format_total(stats.sent_total);
        entry.cells[5] = format_total(stats.received_total);
        entry.cells[6] = format_rate(stats.sent_rate);
        entry.cells[7] = format_rate(stats.received_rate);
    }
    let mut rows: Vec<Vec<String>> = entries.into_iter().map(|entry| entry.cells).collect();
    rows.sort_by(|left, right| {
        left[0]
            .cmp(&right[0])
            .then_with(|| left[1].cmp(&right[1]))
            .then_with(|| left[8].cmp(&right[8]))
    });
    Ok(rows)
}

#[derive(Clone, Debug)]
pub struct PortScanResult {
    pub ip: String,
    pub hostname: String,
    pub port: u16,
    pub service: String,
    pub banner: String,
}

/// 单次端口扫描允许的最大 probe 总数，避免目标 × 端口组合爆炸。
pub const MAX_PORT_SCAN_PROBES: usize = 1_000_000;
/// 单次端口扫描的最坏情况总耗时预算（按并发 worker × 单 probe 超时估算）。
pub const MAX_PORT_SCAN_WORST_CASE_MS: u64 = 30 * 60 * 1000;
/// 端口扫描探测线程上限。
pub const MAX_PORT_SCAN_WORKERS: usize = 16;
/// 单次扫描保留的开放端口结果上限。
pub const MAX_PORT_SCAN_RESULTS: usize = 10_000;
/// 单次扫描累计保存的 banner 字节上限。
pub const MAX_PORT_SCAN_BANNER_BYTES: usize = 2 * 1024 * 1024;

type CancelHook = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Default)]
pub struct PortScanProgress {
    total: AtomicUsize,
    done: AtomicUsize,
    cancel: AtomicBool,
    cancel_hook: Option<CancelHook>,
    truncated: AtomicBool,
}

impl PortScanProgress {
    pub fn new() -> Self {
        Self::default()
    }

    /// 直接轮询外部取消源，避免为每个扫描任务额外起守护线程。
    pub fn with_cancel_hook(mut self, hook: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.cancel_hook = Some(Arc::new(hook));
        self
    }

    pub fn set_total(&self, total: usize) {
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn advance(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (usize, usize) {
        (
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        )
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || self.cancel_hook.as_ref().is_some_and(|hook| hook())
    }

    pub fn mark_truncated(&self) {
        self.truncated.store(true, Ordering::Relaxed);
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Debug)]
pub struct PortScanOptions {
    pub targets: String,
    pub ports: String,
    pub threads: usize,
    pub timeout_ms: u64,
    pub resolve_hostname: bool,
    pub probe_alive: bool,
    pub group_by_ip: bool,
}

/// 枚举本机局域网网段（IPv4 /24），供端口扫描窗口的“本机网段”下拉框使用。
pub fn local_subnets() -> Vec<String> {
    let mut subnets = Vec::new();
    for (label, address) in adapter_addresses() {
        if !label.starts_with("IPv4") {
            continue;
        }
        let Ok(ip) = address.parse::<Ipv4Addr>() else {
            continue;
        };
        if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
            continue;
        }
        let octets = ip.octets();
        let subnet = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);
        if !subnets.contains(&subnet) {
            subnets.push(subnet);
        }
    }
    subnets
}

fn parse_port_spec(spec: &str) -> Result<Vec<u16>, BackendError> {
    let mut ports = Vec::new();
    for part in spec.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u16 = start
                .trim()
                .parse()
                .map_err(|_| BackendError::invalid_request("port"))?;
            let end: u16 = end
                .trim()
                .parse()
                .map_err(|_| BackendError::invalid_request("port"))?;
            if start == 0 || start > end {
                return Err(BackendError::out_of_range("port_range"));
            }
            ports.extend(start..=end);
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| BackendError::invalid_request("port"))?;
            if port == 0 {
                return Err(BackendError::invalid_request("port"));
            }
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err(BackendError::invalid_request("port"));
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

fn parse_targets(spec: &str) -> Result<Vec<IpAddr>, BackendError> {
    const MAX_TARGETS: usize = 65_536;
    let mut targets = Vec::new();
    for token in spec.split(|c: char| c == '|' || c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((address, prefix)) = token.split_once('/') {
            let Ok(base) = address.parse::<Ipv4Addr>() else {
                return Err(BackendError::invalid_request("targets"));
            };
            let prefix: u32 = prefix
                .parse()
                .map_err(|_| BackendError::invalid_request("targets"))?;
            if prefix > 32 {
                return Err(BackendError::out_of_range("targets"));
            }
            let count = 1u64 << (32 - prefix);
            if count > MAX_TARGETS as u64 {
                return Err(BackendError::out_of_range("targets"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let base = (u32::from(base) & mask) as u64;
            let (start, end) = if prefix <= 30 {
                (base + 1, base + count - 2)
            } else {
                (base, base + count - 1)
            };
            for value in start..=end {
                if targets.len() >= MAX_TARGETS {
                    return Err(BackendError::out_of_range("targets"));
                }
                targets.push(IpAddr::V4(Ipv4Addr::from(value as u32)));
            }
        } else if let Some((start_text, end_text)) = token.split_once('-') {
            if let Ok(start) = start_text.trim().parse::<Ipv4Addr>() {
                let end: Ipv4Addr = end_text
                    .trim()
                    .parse()
                    .map_err(|_| BackendError::invalid_request("targets"))?;
                let start = u32::from(start);
                let end = u32::from(end);
                if start > end || (end - start) as u64 + 1 > MAX_TARGETS as u64 {
                    return Err(BackendError::out_of_range("targets"));
                }
                for value in start..=end {
                    targets.push(IpAddr::V4(Ipv4Addr::from(value)));
                }
            } else if let Ok(ip) = token.parse::<IpAddr>() {
                targets.push(ip);
            } else {
                let resolved: Vec<IpAddr> = (token, 0u16)
                    .to_socket_addrs()
                    .map_err(|error| BackendError::other(format!("无法解析主机 {token}: {error}")))?
                    .map(|addr| addr.ip())
                    .collect();
                if resolved.is_empty() {
                    return Err(BackendError::not_found("host"));
                }
                targets.extend(resolved);
            }
        } else if let Ok(ip) = token.parse::<IpAddr>() {
            targets.push(ip);
        } else {
            let resolved: Vec<IpAddr> = (token, 0u16)
                .to_socket_addrs()
                .map_err(|error| BackendError::other(format!("无法解析主机 {token}: {error}")))?
                .map(|addr| addr.ip())
                .collect();
            if resolved.is_empty() {
                return Err(BackendError::not_found("host"));
            }
            targets.extend(resolved);
        }
    }
    targets.sort();
    targets.dedup();
    if targets.is_empty() {
        return Err(BackendError::invalid_request("targets"));
    }
    Ok(targets)
}

fn service_name(port: u16) -> &'static str {
    match port {
        20 => "ftp-data",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        993 => "imaps",
        995 => "pop3s",
        1433 => "ms-sql-s",
        1521 => "oracle",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-proxy",
        8443 => "https-alt",
        27017 => "mongodb",
        _ => "-",
    }
}

fn read_banner(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut buffer = [0u8; 256];
    match stream.read(&mut buffer) {
        Ok(0) | Err(_) => String::new(),
        Ok(count) => {
            let text: String = buffer[..count]
                .iter()
                .map(|&byte| match byte {
                    b'\r' | b'\n' | b'\t' => ' ',
                    0x20..=0x7e => byte as char,
                    _ => '.',
                })
                .collect();
            let compact = text.split_whitespace().collect::<Vec<_>>().join(" ");
            compact.chars().take(200).collect()
        }
    }
}

fn reverse_lookup(ip: IpAddr) -> String {
    use windows_sys::Win32::Networking::WinSock::{
        NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, getnameinfo,
    };
    let mut storage: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    let length = match ip {
        IpAddr::V4(v4) => {
            storage.Ipv4.sin_family = AF_INET;
            storage.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
            size_of::<SOCKADDR_IN>()
        }
        IpAddr::V6(v6) => {
            storage.Ipv6.sin6_family = AF_INET6;
            storage.Ipv6.sin6_addr.u.Byte = v6.octets();
            size_of::<SOCKADDR_IN6>()
        }
    };
    let mut host = [0u8; 256];
    let status = unsafe {
        getnameinfo(
            &storage as *const SOCKADDR_INET as *const SOCKADDR,
            length as i32,
            host.as_mut_ptr().cast(),
            host.len() as u32,
            ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    if status != 0 {
        return String::new();
    }
    let length = host
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(host.len());
    String::from_utf8_lossy(&host[..length]).into_owned()
}

fn ping_ipv4(ip: Ipv4Addr, timeout_ms: u64) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() {
        return true;
    }
    let payload = *b"OpenSysView";
    let options = IP_OPTION_INFORMATION::default();
    let mut reply = [0u8; size_of::<ICMP_ECHO_REPLY>() + 64];
    let timeout = timeout_ms.clamp(100, 5000) as u32;
    let replies = unsafe {
        IcmpSendEcho(
            handle,
            u32::from_ne_bytes(ip.octets()),
            payload.as_ptr().cast(),
            payload.len() as u16,
            &options,
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            timeout,
        )
    };
    unsafe { IcmpCloseHandle(handle) };
    replies > 0
}

fn ip_sort_key(text: &str) -> IpAddr {
    text.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortScanEstimate {
    pub probes: usize,
    pub workers: usize,
    pub timeout_ms: u64,
    pub worst_case_ms: u64,
}

fn prepare_port_scan(
    options: &PortScanOptions,
) -> Result<(Vec<IpAddr>, Vec<u16>, PortScanEstimate), AppError> {
    let targets = parse_targets(&options.targets)?;
    let ports = parse_port_spec(&options.ports)?;
    let probes = targets
        .len()
        .checked_mul(ports.len())
        .ok_or_else(|| BackendError::out_of_range("probe_count"))?;
    if probes > MAX_PORT_SCAN_PROBES {
        return Err(BackendError::out_of_range("probe_count").into());
    }
    let timeout_ms = options.timeout_ms.clamp(50, 10_000);
    let workers = options
        .threads
        .clamp(1, MAX_PORT_SCAN_WORKERS)
        .min(probes.max(1));
    let probe_wait_ms = (probes as u64)
        .div_ceil(workers as u64)
        .saturating_mul(timeout_ms);
    let alive_wait_ms = if options.probe_alive {
        (targets.len() as u64).saturating_mul(timeout_ms)
    } else {
        0
    };
    let estimate = PortScanEstimate {
        probes,
        workers,
        timeout_ms,
        worst_case_ms: probe_wait_ms.saturating_add(alive_wait_ms),
    };
    Ok((targets, ports, estimate))
}

/// 在提交扫描前估算 probe 数、并发度与最坏情况耗时。
pub fn estimate_port_scan(options: &PortScanOptions) -> Result<PortScanEstimate, AppError> {
    Ok(prepare_port_scan(options)?.2)
}

pub fn scan_ports_detailed(
    options: &PortScanOptions,
    progress: &PortScanProgress,
) -> Result<Vec<PortScanResult>, AppError> {
    let (targets, ports, estimate) = prepare_port_scan(options)?;
    if estimate.worst_case_ms > MAX_PORT_SCAN_WORST_CASE_MS {
        return Err(BackendError::out_of_range("scan_budget").into());
    }
    let total = estimate.probes;
    let worker_count = estimate.workers;
    progress.set_total(total);
    let timeout = Duration::from_millis(estimate.timeout_ms);
    let next = AtomicUsize::new(0);
    let results = Mutex::new((Vec::new(), 0usize));
    let alive_cache: HashMap<IpAddr, bool> = if options.probe_alive {
        let mut map = HashMap::new();
        for &ip in &targets {
            if progress.is_cancelled() {
                break;
            }
            if let IpAddr::V4(v4) = ip {
                map.insert(ip, ping_ipv4(v4, timeout.as_millis() as u64));
            }
        }
        map
    } else {
        HashMap::new()
    };
    // 探测是 I/O 等待型任务：限制在较小的并发集合内，并遵守全局嵌套工作预算。
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                let _permit = crate::services::background::acquire_work_permit();
                loop {
                    if progress.is_cancelled() || progress.is_truncated() {
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= total {
                        break;
                    }
                    let ip = targets[index / ports.len()];
                    let port = ports[index % ports.len()];
                    let alive =
                        !options.probe_alive || alive_cache.get(&ip).copied().unwrap_or(true);
                    if alive {
                        let address = SocketAddr::new(ip, port);
                        if let Ok(mut stream) = TcpStream::connect_timeout(&address, timeout) {
                            let banner = read_banner(&mut stream);
                            let mut results =
                                results.lock().unwrap_or_else(|poison| poison.into_inner());
                            let (rows, banner_bytes) = &mut *results;
                            if rows.len() >= MAX_PORT_SCAN_RESULTS
                                || banner_bytes.saturating_add(banner.len())
                                    > MAX_PORT_SCAN_BANNER_BYTES
                            {
                                progress.mark_truncated();
                                break;
                            }
                            *banner_bytes += banner.len();
                            rows.push(PortScanResult {
                                ip: ip.to_string(),
                                hostname: "-".into(),
                                port,
                                service: service_name(port).into(),
                                banner,
                            });
                        }
                    }
                    progress.advance();
                }
            });
        }
    });
    if progress.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    let mut results = results
        .into_inner()
        .unwrap_or_else(|poison| poison.into_inner())
        .0;
    if options.resolve_hostname {
        let mut names: HashMap<IpAddr, String> = HashMap::new();
        for result in &mut results {
            if progress.is_cancelled() {
                return Err(AppError::Background(BackgroundError::Cancelled));
            }
            let ip = ip_sort_key(&result.ip);
            let name = names.entry(ip).or_insert_with(|| {
                let name = reverse_lookup(ip);
                if name.is_empty() { "-".into() } else { name }
            });
            result.hostname = name.clone();
        }
    }
    if options.group_by_ip {
        results.sort_by_cached_key(|item| (ip_sort_key(&item.ip), item.port));
    } else {
        results.sort_by_cached_key(|item| (item.port, ip_sort_key(&item.ip)));
    }
    Ok(results)
}

fn ipv4_from_sockaddr(address: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET) -> String {
    unsafe {
        if address.si_family == AF_INET {
            Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).to_string()
        } else {
            "-".into()
        }
    }
}

const PERSISTENT_ROUTES_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes";

#[derive(Clone, Debug)]
pub struct RouteInterface {
    pub index: u32,
    pub alias: String,
}

/// 通过 IpHelper `GetAdaptersAddresses` 枚举各网络适配器的 IPv4/IPv6 地址。
pub fn adapter_addresses() -> Vec<(String, String)> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    loop {
        let mut buffer = vec![0u8; size as usize];
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null_mut(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW {
            size = size.max(16 * 1024);
            continue;
        }
        if status != 0 {
            log::warn!("GetAdaptersAddresses 失败：{status}");
            return Vec::new();
        }
        let mut rows = Vec::new();
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let entry = unsafe { &*adapter };
            let adapter_name = if entry.FriendlyName.is_null() {
                String::new()
            } else {
                let mut name_len = 0usize;
                while unsafe { *entry.FriendlyName.add(name_len) } != 0 {
                    name_len += 1;
                }
                String::from_utf16_lossy(unsafe {
                    std::slice::from_raw_parts(entry.FriendlyName, name_len)
                })
            };
            let mut unicast = entry.FirstUnicastAddress;
            while !unicast.is_null() {
                let address_entry = unsafe { &*unicast };
                if !address_entry.Address.lpSockaddr.is_null() {
                    let sockaddr =
                        unsafe { &*(address_entry.Address.lpSockaddr as *const SOCKADDR_INET) };
                    let (family, text) = unsafe {
                        match sockaddr.si_family {
                            AF_INET => {
                                let ip = sockaddr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                                ("IPv4", std::net::Ipv4Addr::from(ip).to_string())
                            }
                            AF_INET6 => {
                                let ip = sockaddr.Ipv6.sin6_addr.u.Byte;
                                ("IPv6", std::net::Ipv6Addr::from(ip).to_string())
                            }
                            _ => ("", String::new()),
                        }
                    };
                    if !text.is_empty() {
                        rows.push((
                            if adapter_name.is_empty() {
                                family.to_owned()
                            } else {
                                format!("{family} - {adapter_name}")
                            },
                            text,
                        ));
                    }
                }
                unicast = address_entry.Next;
            }
            adapter = entry.Next;
        }
        return rows;
    }
}

/// 枚举本机接口（索引与别名），供添加/编辑路由时选择接口别名。
pub fn route_interfaces() -> Result<Vec<RouteInterface>, BackendError> {
    let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
    let status = unsafe { GetIfTable2(&mut table) };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    let mut interfaces = Vec::new();
    if !table.is_null() {
        let count = unsafe { (*table).NumEntries as usize };
        let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in entries {
            let alias_len = row
                .Alias
                .iter()
                .position(|ch| *ch == 0)
                .unwrap_or(row.Alias.len());
            let alias = String::from_utf16_lossy(&row.Alias[..alias_len]);
            if alias.is_empty() {
                continue;
            }
            interfaces.push(RouteInterface {
                index: row.InterfaceIndex,
                alias,
            });
        }
        unsafe { FreeMibTable(table as *const _) };
    }
    interfaces.sort_by_key(|interface| interface.index);
    Ok(interfaces)
}

fn persistent_route_name(dest: &str, mask: &str, gateway: &str, metric: u32) -> String {
    format!("{dest},{mask},{gateway},{metric}")
}

fn read_persistent_route_names() -> HashSet<String> {
    let mut names = HashSet::new();
    let key = match windows_registry::LOCAL_MACHINE.open(PERSISTENT_ROUTES_KEY) {
        Ok(key) => key,
        Err(error)
            if crate::windows::storage::registry_ext::is_missing_key_code(error.code().0) =>
        {
            return names;
        }
        Err(error) => {
            log::warn!("打开持久路由键失败：{error}");
            return names;
        }
    };
    match key.values() {
        Ok(values) => {
            for (name, _) in values {
                names.insert(name);
            }
        }
        Err(error) => log::warn!("枚举持久路由失败：{error}"),
    }
    names
}

fn set_persistent_route(name: &str) -> Result<(), BackendError> {
    let key = windows_registry::LOCAL_MACHINE
        .options()
        .access(KEY_SET_VALUE)
        .create()
        .open(PERSISTENT_ROUTES_KEY)
        .map_err(|error| BackendError::other(error.to_string()))?;
    key.set_bytes(
        name,
        windows_registry::Type::from(windows_sys::Win32::System::Registry::REG_SZ),
        &[0u8, 0, 0, 0],
    )
    .map_err(|error| BackendError::other(error.to_string()))
}

fn remove_persistent_route(name: &str) -> Result<(), BackendError> {
    let key = match windows_registry::LOCAL_MACHINE
        .options()
        .access(KEY_SET_VALUE)
        .open(PERSISTENT_ROUTES_KEY)
    {
        Ok(key) => key,
        Err(error)
            if crate::windows::storage::registry_ext::is_missing_key_code(error.code().0) =>
        {
            return Ok(());
        }
        Err(error) => return Err(BackendError::from_hresult("registry", error.code().0)),
    };
    match key.remove_value(name) {
        Ok(()) => Ok(()),
        Err(error)
            if crate::windows::storage::registry_ext::is_missing_key_code(error.code().0) =>
        {
            Ok(())
        }
        Err(error) => Err(BackendError::from_hresult("registry", error.code().0)),
    }
}

pub fn sort_route_rows(rows: &mut [Vec<String>]) {
    rows.sort_by(|left, right| {
        left.get(0)
            .cmp(&right.get(0))
            .then_with(|| left.get(1).cmp(&right.get(1)))
            .then_with(|| left.get(2).cmp(&right.get(2)))
            .then_with(|| left.get(3).cmp(&right.get(3)))
            .then_with(|| left.get(4).cmp(&right.get(4)))
            .then_with(|| left.get(5).cmp(&right.get(5)))
            .then_with(|| left.get(6).cmp(&right.get(6)))
            .then_with(|| left.get(7).cmp(&right.get(7)))
            .then_with(|| left.cmp(right))
    });
}

fn route_identity_cell<'a>(row: &'a [String], index: usize) -> &'a str {
    row.get(index).map(|value| value.trim()).unwrap_or("")
}

/// 比较两条路由的关键字段（协议、目标、掩码、网关、接口索引、跃点数），忽略别名与持久性列。
pub fn route_rows_match(left: &[String], right: &[String]) -> bool {
    [0usize, 1, 2, 3, 4, 6]
        .iter()
        .all(|&index| route_identity_cell(left, index) == route_identity_cell(right, index))
}

pub fn route_row_matches_fields(
    cells: &[String],
    destination: &str,
    mask: &str,
    gateway: &str,
    interface_index: u32,
    metric: u32,
) -> bool {
    route_identity_cell(cells, 1) == destination.trim()
        && route_identity_cell(cells, 2) == mask.trim()
        && route_identity_cell(cells, 3) == gateway.trim()
        && route_identity_cell(cells, 4) == interface_index.to_string()
        && route_identity_cell(cells, 6) == metric.to_string()
}

fn format_ipv4_mask(prefix: u8) -> String {
    let bits = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    };
    Ipv4Addr::from(bits).to_string()
}

pub fn route_rows() -> Result<Vec<Vec<String>>, BackendError> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    let mut rows = Vec::new();
    let mut alias_failures = 0usize;
    let persistent_names = read_persistent_route_names();
    if !table.is_null() {
        let count = unsafe { (*table).NumEntries as usize };
        let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in entries {
            let destination = ipv4_from_sockaddr(&row.DestinationPrefix.Prefix);
            let prefix = row.DestinationPrefix.PrefixLength;
            let mask_text = format_ipv4_mask(prefix);
            let gateway = ipv4_from_sockaddr(&row.NextHop);
            let mut alias_buf = vec![0u16; 256];
            let alias = unsafe {
                ConvertInterfaceLuidToAlias(
                    &row.InterfaceLuid,
                    alias_buf.as_mut_ptr(),
                    alias_buf.len(),
                )
            };
            let alias_text = if alias == 0 {
                let len = alias_buf.iter().position(|ch| *ch == 0).unwrap_or(0);
                String::from_utf16_lossy(&alias_buf[..len])
            } else {
                alias_failures += 1;
                "-".into()
            };
            let dest_text = if prefix == 0 {
                "0.0.0.0".to_owned()
            } else {
                destination
            };
            let persistent = persistent_names.contains(&persistent_route_name(
                &dest_text, &mask_text, &gateway, row.Metric,
            ));
            rows.push(vec![
                "IPv4".into(),
                dest_text,
                mask_text,
                gateway,
                row.InterfaceIndex.to_string(),
                alias_text,
                row.Metric.to_string(),
                if persistent { "持久" } else { "临时" }.into(),
            ]);
        }
        unsafe { FreeMibTable(table as *const _) };
    }
    if alias_failures > 0 {
        log::warn!("ConvertInterfaceLuidToAlias 失败；这些路由的接口别名显示为 '-'");
    }
    // 路由表由系统返回，排序保证默认列表稳定。
    sort_route_rows(&mut rows);
    Ok(rows)
}

pub struct FirewallRuleList {
    pub rows: Vec<Vec<String>>,
    pub row_classes: Vec<Option<&'static str>>,
    pub enabled: Option<bool>,
}

fn firewall_row_class(enabled: bool, action: &str) -> Option<&'static str> {
    if !enabled {
        Some("row-gray")
    } else if action == "阻止" {
        Some("row-yellow")
    } else {
        None
    }
}

pub fn firewall_rule_rows() -> Result<FirewallRuleList, BackendError> {
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN, NetFwPolicy2,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IDispatch};
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::Interface;
    crate::windows::system::desktop::ensure_com();
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| BackendError::other(format!("CoCreateInstance(NetFwPolicy2) failed: {error}")),
        )?;
    let mut firewall_all_enabled = true;
    let mut firewall_state_ok = true;
    for profile in [
        NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC,
    ] {
        match unsafe { policy.get_FirewallEnabled(profile) } {
            Ok(value) => {
                if value.0 == 0 {
                    firewall_all_enabled = false;
                }
            }
            Err(error) => {
                firewall_state_ok = false;
                log::warn!("无法读取防火墙启用状态：{error}");
            }
        }
    }
    let rules = unsafe { policy.Rules() }
        .map_err(|error| BackendError::other(format!("INetFwPolicy2.Rules failed: {error}")))?;
    let enumerator = unsafe { rules._NewEnum() }
        .map_err(|error| BackendError::other(format!("INetFwRules._NewEnum failed: {error}")))?;
    let iterator: IEnumVARIANT = enumerator
        .cast()
        .map_err(|error| BackendError::other(format!("IEnumVARIANT cast failed: {error}")))?;
    let mut entries: Vec<(Vec<String>, Option<&'static str>)> = Vec::new();
    loop {
        let mut variants = [VARIANT::default()];
        let mut fetched = 0u32;
        let hr = unsafe { iterator.Next(&mut variants, &mut fetched) };
        if hr.is_err() {
            log::warn!("枚举防火墙规则中断；规则列表可能不完整");
            break;
        }
        if fetched == 0 {
            break;
        }
        let Ok(dispatch) = <&VARIANT as TryInto<IDispatch>>::try_into(&variants[0]) else {
            log::warn!("无法将防火墙规则枚举项转换为 IDispatch；已跳过该规则");
            continue;
        };
        let Ok(rule) = dispatch.cast::<INetFwRule>() else {
            log::warn!("无法将防火墙规则枚举项转换为 INetFwRule；已跳过该规则");
            continue;
        };
        let name = unsafe { rule.Name() }
            .inspect_err(|error| log::warn!("无法读取防火墙规则名称：{error}"))
            .map(|value| value.to_string())
            .unwrap_or_default();
        let direction = match unsafe { rule.Direction() } {
            Ok(value) if value == NET_FW_RULE_DIR_IN => "入站",
            Ok(_) => "出站",
            Err(error) => {
                log::warn!("无法读取防火墙规则方向：{error}");
                "-"
            }
        };
        let action = match unsafe { rule.Action() } {
            Ok(value) if value == NET_FW_ACTION_ALLOW => "允许",
            Ok(_) => "阻止",
            Err(error) => {
                log::warn!("无法读取防火墙规则动作：{error}");
                "-"
            }
        };
        let protocol = unsafe { rule.Protocol() }
            .inspect_err(|error| log::warn!("无法读取防火墙规则协议：{error}"))
            .map(|value| match value {
                6 => "TCP".to_owned(),
                17 => "UDP".to_owned(),
                1 => "ICMPv4".to_owned(),
                58 => "ICMPv6".to_owned(),
                256 => "任何".to_owned(),
                other => other.to_string(),
            })
            .unwrap_or_else(|_| "-".into());
        let local_ports = unsafe { rule.LocalPorts() }
            .inspect_err(|error| log::warn!("无法读取防火墙规则本地端口：{error}"))
            .map(|value| value.to_string())
            .unwrap_or_default();
        let remote_ports = unsafe { rule.RemotePorts() }
            .inspect_err(|error| log::warn!("无法读取防火墙规则远程端口：{error}"))
            .map(|value| value.to_string())
            .unwrap_or_default();
        let enabled = unsafe { rule.Enabled() }
            .inspect_err(|error| log::warn!("无法读取防火墙规则启用状态：{error}"))
            .map(|value| value.0 != 0)
            .unwrap_or(true);
        let application = unsafe { rule.ApplicationName() }
            .inspect_err(|error| log::warn!("无法读取防火墙规则应用程序名：{error}"))
            .map(|value| value.to_string())
            .unwrap_or_default();
        let profiles_mask = unsafe { rule.Profiles() }
            .inspect_err(|error| log::warn!("无法读取防火墙规则配置文件：{error}"))
            .unwrap_or(0);
        let mut profiles = Vec::new();
        if profiles_mask & 1 != 0 {
            profiles.push("域");
        }
        if profiles_mask & 2 != 0 {
            profiles.push("专用");
        }
        if profiles_mask & 4 != 0 {
            profiles.push("公用");
        }
        let profile_text = if profiles_mask == 7 {
            "All".to_owned()
        } else if profiles.is_empty() {
            "-".into()
        } else {
            profiles.join("/")
        };
        let class = firewall_row_class(enabled, &action);
        entries.push((
            vec![
                if name.is_empty() { "-".into() } else { name },
                direction.into(),
                action.into(),
                protocol,
                if local_ports.is_empty() {
                    "*".into()
                } else {
                    local_ports
                },
                if remote_ports.is_empty() {
                    "*".into()
                } else {
                    remote_ports
                },
                application,
                profile_text,
            ],
            class,
        ));
    }
    entries.sort_by_cached_key(|(row, _)| {
        row.first()
            .map(|value| value.to_lowercase())
            .unwrap_or_default()
    });
    let (rows, row_classes): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
    Ok(FirewallRuleList {
        rows,
        row_classes,
        enabled: firewall_state_ok.then_some(firewall_all_enabled),
    })
}

pub fn set_firewall_enabled(enabled: bool) -> Result<(), BackendError> {
    use windows::Win32::Foundation::VARIANT_BOOL;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
        NetFwPolicy2,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    crate::windows::system::desktop::ensure_com();
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| BackendError::other(format!("CoCreateInstance(NetFwPolicy2) failed: {error}")),
        )?;
    let value = VARIANT_BOOL(if enabled { -1 } else { 0 });
    for profile in [
        NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC,
    ] {
        unsafe { policy.put_FirewallEnabled(profile, value) }.map_err(|error| {
            BackendError::other(format!("INetFwPolicy2.FirewallEnabled failed: {error}"))
        })?;
    }
    Ok(())
}

fn parse_endpoint(text: &str) -> Option<(Ipv4Addr, u16)> {
    let text = text.trim();
    let (address, port) = text.rsplit_once(':')?;
    let address = address.parse::<Ipv4Addr>().ok()?;
    let port = port.parse::<u16>().ok()?;
    Some((address, port))
}

pub fn close_tcp_connection(local: &str, remote: &str) -> Result<(), BackendError> {
    let (local_ip, local_port) =
        parse_endpoint(local).ok_or_else(|| BackendError::invalid_request("endpoint"))?;
    let (remote_ip, remote_port) =
        parse_endpoint(remote).ok_or_else(|| BackendError::invalid_request("endpoint"))?;
    let connection = crate::domain::process_details::Tcp4Connection {
        local_addr: u32::from_ne_bytes(local_ip.octets()),
        local_port: (local_port.to_be() as u32) & 0xFFFF,
        remote_addr: u32::from_ne_bytes(remote_ip.octets()),
        remote_port: (remote_port.to_be() as u32) & 0xFFFF,
    };
    crate::windows::process::process_details::close_tcp_connection(&connection)
}

fn parse_ipv4(text: &str) -> Result<Ipv4Addr, BackendError> {
    text.trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| BackendError::invalid_request("ipv4"))
}

fn parse_mask_prefix(text: &str) -> Result<u8, BackendError> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix('/') {
        let prefix = rest
            .parse::<u8>()
            .map_err(|_| BackendError::invalid_request("network_mask"))?;
        if prefix > 32 {
            return Err(BackendError::out_of_range("network_mask"));
        }
        return Ok(prefix);
    }
    if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit()) {
        let prefix = text
            .parse::<u8>()
            .map_err(|_| BackendError::invalid_request("network_mask"))?;
        if prefix > 32 {
            return Err(BackendError::out_of_range("network_mask"));
        }
        return Ok(prefix);
    }
    let address = parse_ipv4(text)?;
    let bits = u32::from_be_bytes(address.octets());
    let prefix = bits.leading_ones() as u8;
    let expected = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    if bits != expected {
        return Err(BackendError::invalid_request("network_mask"));
    }
    Ok(prefix)
}

fn ipv4_to_sockaddr(address: Ipv4Addr) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET {
    let mut addr: windows_sys::Win32::Networking::WinSock::SOCKADDR_INET =
        unsafe { std::mem::zeroed() };
    addr.si_family = AF_INET;
    addr.Ipv4.sin_family = AF_INET;
    addr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
    addr
}

pub fn add_route(
    destination: &str,
    mask: &str,
    gateway: &str,
    interface_index: u32,
    metric: u32,
    persistent: bool,
) -> Result<(), BackendError> {
    let destination = parse_ipv4(destination)?;
    let prefix = parse_mask_prefix(mask)?;
    let mask_text = format_ipv4_mask(prefix);
    let gateway = parse_ipv4(gateway)?;
    if interface_index == 0 {
        return Err(BackendError::out_of_range("interface_index"));
    }
    let mut luid = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
    let status = unsafe { ConvertInterfaceIndexToLuid(interface_index, &mut luid) };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.InterfaceIndex = interface_index;
    row.DestinationPrefix.Prefix = ipv4_to_sockaddr(destination);
    row.DestinationPrefix.PrefixLength = prefix;
    row.NextHop = ipv4_to_sockaddr(gateway);
    row.Metric = metric;
    let status = unsafe { CreateIpForwardEntry2(&row) };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    if persistent {
        let name = persistent_route_name(
            &destination.to_string(),
            &mask_text,
            &gateway.to_string(),
            metric,
        );
        if let Err(error) = set_persistent_route(&name) {
            unsafe { DeleteIpForwardEntry2(&row) };
            return Err(BackendError::other(format!("写入持久路由失败: {error}")));
        }
    }
    Ok(())
}

pub fn delete_route(
    destination: &str,
    mask: &str,
    gateway: &str,
    interface_index: u32,
    metric: u32,
) -> Result<(), BackendError> {
    let destination = parse_ipv4(destination)?;
    let prefix = parse_mask_prefix(mask)?;
    let mask_text = format_ipv4_mask(prefix);
    let gateway = parse_ipv4(gateway)?;
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    let mut found = None;
    if !table.is_null() {
        let count = unsafe { (*table).NumEntries as usize };
        let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in entries {
            if row.InterfaceIndex != interface_index || row.Metric != metric {
                continue;
            }
            if row.DestinationPrefix.PrefixLength != prefix {
                continue;
            }
            if ipv4_from_sockaddr(&row.DestinationPrefix.Prefix) != destination.to_string() {
                continue;
            }
            if ipv4_from_sockaddr(&row.NextHop) != gateway.to_string() {
                continue;
            }
            found = Some(*row);
            break;
        }
        unsafe { FreeMibTable(table as *const _) };
    }
    let Some(row) = found else {
        return Err(BackendError::not_found("route"));
    };
    let status = unsafe { DeleteIpForwardEntry2(&row) };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    let name = persistent_route_name(
        &destination.to_string(),
        &mask_text,
        &gateway.to_string(),
        metric,
    );
    remove_persistent_route(&name)
}

pub struct FirewallRuleInput<'a> {
    pub original_name: Option<&'a str>,
    pub name: &'a str,
    pub direction: &'a str,
    pub action: &'a str,
    pub protocol: &'a str,
    pub local_ports: &'a str,
    pub remote_ports: &'a str,
    pub program: &'a str,
    pub profiles: &'a str,
}

fn parse_bool_text(text: &str, true_tokens: &[&str]) -> bool {
    let lower = text.trim().to_lowercase();
    true_tokens.iter().any(|token| lower.contains(token))
}

pub fn save_firewall_rule(input: FirewallRuleInput<'_>) -> Result<(), BackendError> {
    use windows::Win32::Foundation::VARIANT_BOOL;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NET_FW_ACTION, NET_FW_RULE_DIRECTION, NetFwPolicy2, NetFwRule,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::core::BSTR;
    let name = input.name.trim();
    if name.is_empty() {
        return Err(BackendError::invalid_request("rule_name"));
    }
    let direction = if parse_bool_text(input.direction, &["入", "in"]) {
        1
    } else {
        2
    };
    let action = if parse_bool_text(input.action, &["允许", "allow"]) {
        1
    } else {
        2
    };
    let protocol = match input.protocol.trim().to_uppercase().as_str() {
        "TCP" | "6" => 6,
        "UDP" | "17" => 17,
        "ICMPV4" | "ICMP" | "1" => 1,
        "ICMPV6" | "58" => 58,
        _ => 256,
    };
    let mut profiles = 0i32;
    let profile_lower = input.profiles.trim().to_lowercase();
    if profile_lower.is_empty()
        || profile_lower.contains("all")
        || profile_lower.contains("全部")
        || profile_lower == "7"
    {
        profiles = 7;
    } else {
        if profile_lower.contains("域") || profile_lower.contains("domain") || profile_lower == "1"
        {
            profiles |= 1;
        }
        if profile_lower.contains("专用")
            || profile_lower.contains("private")
            || profile_lower == "2"
        {
            profiles |= 2;
        }
        if profile_lower.contains("公用")
            || profile_lower.contains("public")
            || profile_lower == "4"
        {
            profiles |= 4;
        }
        if profiles == 0 {
            profiles = 7;
        }
    }
    crate::windows::system::desktop::ensure_com();
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| BackendError::other(format!("CoCreateInstance(NetFwPolicy2) failed: {error}")),
        )?;
    let rules = unsafe { policy.Rules() }
        .map_err(|error| BackendError::other(format!("INetFwPolicy2.Rules failed: {error}")))?;
    if let Some(original) = input.original_name.filter(|old| !old.trim().is_empty())
        && let Err(error) = unsafe { rules.Remove(&BSTR::from(original)) }
    {
        if original.eq_ignore_ascii_case(name) {
            log::debug!("原防火墙规则不存在，将直接创建同名规则：{error}");
        } else {
            log::warn!("无法删除原防火墙规则：{error}；将继续保存新规则");
        }
    }
    let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
        .map_err(|error| {
            BackendError::other(format!("CoCreateInstance(NetFwRule) failed: {error}"))
        })?;
    let local_ports = if input.local_ports.trim().is_empty() {
        String::new()
    } else {
        input.local_ports.trim().to_owned()
    };
    let remote_ports = if input.remote_ports.trim().is_empty() {
        String::new()
    } else {
        input.remote_ports.trim().to_owned()
    };
    let program = input.program.trim();
    unsafe {
        rule.SetName(&BSTR::from(name))
            .map_err(|error| BackendError::other(format!("SetName failed: {error}")))?;
        rule.SetDirection(NET_FW_RULE_DIRECTION(direction))
            .map_err(|error| BackendError::other(format!("SetDirection failed: {error}")))?;
        rule.SetAction(NET_FW_ACTION(action))
            .map_err(|error| BackendError::other(format!("SetAction failed: {error}")))?;
        rule.SetProtocol(protocol)
            .map_err(|error| BackendError::other(format!("SetProtocol failed: {error}")))?;
        rule.SetLocalPorts(&BSTR::from(local_ports.as_str()))
            .map_err(|error| BackendError::other(format!("SetLocalPorts failed: {error}")))?;
        rule.SetRemotePorts(&BSTR::from(remote_ports.as_str()))
            .map_err(|error| BackendError::other(format!("SetRemotePorts failed: {error}")))?;
        rule.SetApplicationName(&BSTR::from(program))
            .map_err(|error| BackendError::other(format!("SetApplicationName failed: {error}")))?;
        rule.SetProfiles(profiles)
            .map_err(|error| BackendError::other(format!("SetProfiles failed: {error}")))?;
        rule.SetEnabled(VARIANT_BOOL(-1))
            .map_err(|error| BackendError::other(format!("SetEnabled failed: {error}")))?;
        rules
            .Add(&rule)
            .map_err(|error| BackendError::other(format!("INetFwRules.Add failed: {error}")))?;
    }
    Ok(())
}

pub const FIREWALL_BLOCK_RULE_PREFIX: &str = "OpenSysView Block ";

/// 删除由 OpenSysView 为指定程序创建的防火墙阻止规则，返回删除数量。
pub fn delete_firewall_rules_for_program(program: &str) -> Result<usize, BackendError> {
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IDispatch};
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{BSTR, Interface};
    let program = program.trim();
    if program.is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    crate::windows::system::desktop::ensure_com();
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| BackendError::other(format!("CoCreateInstance(NetFwPolicy2) failed: {error}")),
        )?;
    let rules = unsafe { policy.Rules() }
        .map_err(|error| BackendError::other(format!("INetFwPolicy2.Rules failed: {error}")))?;
    let enumerator = unsafe { rules._NewEnum() }
        .map_err(|error| BackendError::other(format!("INetFwRules._NewEnum failed: {error}")))?;
    let iterator: IEnumVARIANT = enumerator
        .cast()
        .map_err(|error| BackendError::other(format!("IEnumVARIANT cast failed: {error}")))?;
    let mut to_delete = Vec::new();
    loop {
        let mut variants = [VARIANT::default()];
        let mut fetched = 0u32;
        if unsafe { iterator.Next(&mut variants, &mut fetched) }.is_err() || fetched == 0 {
            break;
        }
        let Ok(dispatch) = <&VARIANT as TryInto<IDispatch>>::try_into(&variants[0]) else {
            continue;
        };
        let Ok(rule) = dispatch.cast::<INetFwRule>() else {
            continue;
        };
        let name = unsafe { rule.Name() }
            .map(|value| value.to_string())
            .unwrap_or_default();
        if !name.starts_with(FIREWALL_BLOCK_RULE_PREFIX) {
            continue;
        }
        let application = unsafe { rule.ApplicationName() }
            .map(|value| value.to_string())
            .unwrap_or_default();
        if application.eq_ignore_ascii_case(program) {
            to_delete.push(name);
        }
    }
    let mut deleted = 0usize;
    for name in to_delete {
        unsafe { rules.Remove(&BSTR::from(name.as_str())) }
            .map_err(|error| BackendError::other(format!("INetFwRules.Remove failed: {error}")))?;
        deleted += 1;
    }
    Ok(deleted)
}

pub fn delete_firewall_rule(name: &str) -> Result<(), BackendError> {
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::core::BSTR;
    crate::windows::system::desktop::ensure_com();
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| BackendError::other(format!("CoCreateInstance(NetFwPolicy2) failed: {error}")),
        )?;
    let rules = unsafe { policy.Rules() }
        .map_err(|error| BackendError::other(format!("INetFwPolicy2.Rules failed: {error}")))?;
    unsafe { rules.Remove(&BSTR::from(name)) }
        .map_err(|error| BackendError::other(format!("INetFwRules.Remove failed: {error}")))
}

#[cfg(test)]
mod firewall_tests {
    use super::*;

    #[test]
    fn firewall_row_classes_mark_disabled_gray_and_block_yellow() {
        assert_eq!(firewall_row_class(false, "允许"), Some("row-gray"));
        assert_eq!(firewall_row_class(false, "阻止"), Some("row-gray"));
        assert_eq!(firewall_row_class(true, "阻止"), Some("row-yellow"));
        assert_eq!(firewall_row_class(true, "允许"), None);
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn mask_accepts_dotted_and_prefix_forms() {
        assert_eq!(parse_mask_prefix("255.255.255.0").unwrap(), 24);
        assert_eq!(parse_mask_prefix("/24").unwrap(), 24);
        assert_eq!(parse_mask_prefix("24").unwrap(), 24);
        assert_eq!(parse_mask_prefix("0.0.0.0").unwrap(), 0);
        assert_eq!(parse_mask_prefix("255.255.255.255").unwrap(), 32);
        assert!(parse_mask_prefix("255.0.255.0").is_err());
        assert!(parse_mask_prefix("/33").is_err());
    }

    #[test]
    fn route_identity_matches_key_fields_only() {
        let left = vec![
            "IPv4".into(),
            "0.0.0.0".into(),
            "0.0.0.0".into(),
            "192.168.1.1".into(),
            "10".into(),
            "VMnet8".into(),
            "25".into(),
            "临时".into(),
        ];
        let mut right = left.clone();
        right[5] = "Renamed Adapter".into();
        right[7] = "持久".into();
        assert!(route_rows_match(&left, &right));
        assert!(route_row_matches_fields(
            &left,
            "0.0.0.0",
            "0.0.0.0",
            "192.168.1.1",
            10,
            25
        ));
        right[6] = "26".into();
        assert!(!route_rows_match(&left, &right));
        let mut persisted = left.clone();
        persisted[7] = "持久".into();
        assert!(matches!(persisted[7].trim(), "持久"));
    }
}

#[cfg(test)]
mod port_scan_tests {
    use super::*;

    #[test]
    fn excessive_worst_case_work_is_rejected_before_scanning() {
        let options = PortScanOptions {
            targets: "10.0.0.0/24".into(),
            ports: "1-400".into(),
            threads: 1,
            timeout_ms: 10_000,
            resolve_hostname: false,
            probe_alive: false,
            group_by_ip: false,
        };
        let estimate = estimate_port_scan(&options).unwrap();
        assert_eq!(estimate.probes, 254 * 400);
        assert!(estimate.worst_case_ms > MAX_PORT_SCAN_WORST_CASE_MS);
        let progress = PortScanProgress::new();
        let error = scan_ports_detailed(&options, &progress).unwrap_err();
        assert!(
            matches!(
                error,
                AppError::Backend(BackendError::OutOfRange {
                    field: "scan_budget"
                })
            ),
            "{error}"
        );
        assert_eq!(progress.snapshot(), (0, 0));
    }

    #[test]
    fn port_scan_estimate_counts_worker_parallelism_and_alive_probe() {
        let base = PortScanOptions {
            targets: "192.168.1.1,192.168.1.2".into(),
            ports: "80,443".into(),
            threads: 4,
            timeout_ms: 1000,
            resolve_hostname: false,
            probe_alive: false,
            group_by_ip: false,
        };
        let estimate = estimate_port_scan(&base).unwrap();
        assert_eq!(estimate.probes, 4);
        assert_eq!(estimate.workers, 4);
        assert_eq!(estimate.worst_case_ms, 1000);
        let with_alive = PortScanOptions {
            probe_alive: true,
            ..base
        };
        let alive_estimate = estimate_port_scan(&with_alive).unwrap();
        assert_eq!(alive_estimate.worst_case_ms, 1000 + 2 * 1000);
    }

    #[test]
    fn oversized_probe_product_is_rejected_before_scanning() {
        let options = PortScanOptions {
            targets: "10.0.0.0/16".into(),
            ports: "1-65535".into(),
            threads: 4,
            timeout_ms: 50,
            resolve_hostname: false,
            probe_alive: false,
            group_by_ip: false,
        };
        let progress = PortScanProgress::new();
        let error = scan_ports_detailed(&options, &progress).unwrap_err();
        assert!(
            matches!(
                error,
                AppError::Backend(BackendError::OutOfRange {
                    field: "probe_count"
                })
            ),
            "{error}"
        );
        assert_eq!(progress.snapshot(), (0, 0));
    }

    #[test]
    fn cidr_expansion_handles_network_broadcast_and_point_to_point() {
        let single = parse_targets("192.168.1.10/32").unwrap();
        assert_eq!(single, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))]);
        let slash31 = parse_targets("192.168.1.10/31").unwrap();
        assert_eq!(
            slash31,
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11)),
            ]
        );
        let slash30 = parse_targets("192.168.1.8/30").unwrap();
        assert_eq!(
            slash30,
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            ]
        );
    }

    #[test]
    fn cidr_and_range_reject_invalid_or_oversized_inputs() {
        assert!(parse_targets("10.0.0.0/33").is_err());
        assert!(parse_targets("10.0.0.0/8").is_err());
        assert!(parse_targets("10.0.0.10-10.0.0.1").is_err());
        assert!(parse_targets("10.0.0.0-10.1.0.0").is_err());
        assert!(parse_targets("not-an-ip").is_err());
    }
}
