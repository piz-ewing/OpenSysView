use super::super::{Handle, filetime_ticks, format_local_filetime};
use crate::domain::process::ProcessNode;
use crate::windows::process::process_codec;
use cpui::Bitmap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{OnceLock, RwLock};
use std::{
    collections::{HashMap, HashSet},
    io,
    mem::size_of,
    ptr, thread,
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, WSAEAFNOSUPPORT},
    System::{
        ProcessStatus::*,
        SystemInformation::*,
        Threading::*,
        WindowsProgramming::{SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION},
    },
};

#[derive(Clone, Default)]
pub struct ProcessTrafficDelta {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Clone, Default)]
pub struct EndpointTrafficDelta {
    pub pid: u32,
    pub remote: String,
    pub port: u16,
    pub path: String,
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Default)]
pub struct Sample {
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub upload: Option<f64>,
    pub download: Option<f64>,
    pub process_traffic: Vec<ProcessTrafficDelta>,
    pub endpoint_traffic: Vec<EndpointTrafficDelta>,
    pub processes: Vec<ProcessNode>,
    pub count: usize,
}

#[derive(Clone, Default)]
struct CachedProcess {
    name: String,
    ppid: u32,
    is_wow64: bool,
    create_time: Option<u64>,
    path: String,
    description: String,
    company: String,
    version: String,
    command_line: String,
    user: String,
    session: String,
    integrity: String,
    start_time: String,
    cpu_total: u64,
    icon: Option<Bitmap>,
    /// 驱动摘要只在首次出现/驱动刚连接时查询一次。
    driver_summary_loaded: bool,
    /// 用户态令牌不可用时，驱动令牌只在首次出现/驱动刚连接时查询一次。
    driver_token_loaded: bool,
}

#[derive(Default)]
pub struct Collector {
    cpu: Option<(u64, u64)>,
    tcp_connections: HashMap<TcpConnectionKey, (u64, u64)>,
    tcp_totals: HashMap<(u32, u64), (u64, u64)>,
    tcp_unavailable_warned: bool,
    process_cache: HashMap<(u32, u64), CachedProcess>,
    icon_cache: HashMap<String, Option<Bitmap>>,
    last: Option<Instant>,
    brute_hidden: Vec<(u32, u32, String)>,
    last_brute_scan: Option<Instant>,
}

/// 把 FILETIME 转成本地时间 `yyyy/mm/dd hh:mm:ss`。
fn format_start_time(ticks: u64) -> String {
    let text = format_local_filetime(ticks);
    if text == "-" { String::new() } else { text }
}

/// 一次 NtQuerySystemInformation 快照同时得到全挂起进程 PID 与所有进程的创建时间
/// （用于无法 OpenProcess 的 PPL 进程仍能以 `(pid, start_key)` 稳定缓存）。
fn process_snapshot_metadata() -> (HashSet<u32>, HashMap<u32, u64>) {
    const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
    unsafe {
        let Ok(buffer) = crate::windows::kernel::nt_query::query_system_information(
            SYSTEM_PROCESS_INFORMATION_CLASS,
            64 * 1024,
            256 * 1024 * 1024,
        ) else {
            return (HashSet::new(), HashMap::new());
        };
        let mut suspended = HashSet::new();
        let mut create_times = HashMap::new();
        let bytes = buffer.bytes();
        let total = bytes.len();
        let base = bytes.as_ptr();
        let mut offset = 0usize;
        loop {
            if offset + size_of::<SYSTEM_PROCESS_INFORMATION>() > total {
                break;
            }
            let info = ptr::read_unaligned(base.add(offset).cast::<SYSTEM_PROCESS_INFORMATION>());
            let pid = info.UniqueProcessId as usize as u32;
            // windows-sys 将 x64/ARM64 的 CreateTime（结构偏移 0x20）折叠进从偏移 8
            // 开始的 Reserved1，因此 CreateTime 位于 Reserved1[24..32]。
            let mut raw_create_time = [0u8; 8];
            raw_create_time.copy_from_slice(&info.Reserved1[24..32]);
            let create_time = u64::from_ne_bytes(raw_create_time);
            if create_time != 0 {
                create_times.insert(pid, create_time);
            }
            let count = info.NumberOfThreads as usize;
            if count > 0 && count <= 65536 {
                let threads = base
                    .add(offset + size_of::<SYSTEM_PROCESS_INFORMATION>())
                    .cast::<SYSTEM_THREAD_INFORMATION>();
                let mut all_suspended = true;
                for index in 0..count {
                    let thread = ptr::read_unaligned(threads.add(index));
                    if thread.ThreadState != 5 || thread.WaitReason != 5 {
                        all_suspended = false;
                        break;
                    }
                }
                if all_suspended {
                    suspended.insert(pid);
                }
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
        (suspended, create_times)
    }
}

pub(crate) fn format_rate(bytes_per_second: f64) -> String {
    const KIB: f64 = 1024.0;
    if bytes_per_second >= KIB * KIB * KIB * KIB {
        format!("{:.2} TB/s", bytes_per_second / (KIB * KIB * KIB * KIB))
    } else if bytes_per_second >= KIB * KIB * KIB {
        format!("{:.2} GB/s", bytes_per_second / (KIB * KIB * KIB))
    } else if bytes_per_second >= KIB * KIB {
        format!("{:.2} MB/s", bytes_per_second / (KIB * KIB))
    } else if bytes_per_second >= KIB {
        format!("{:.2} KB/s", bytes_per_second / KIB)
    } else {
        format!("{bytes_per_second:.0} B/s")
    }
}

pub(crate) use crate::domain::common::format_size as format_total;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum TcpConnectionKey {
    V4 {
        instance: (u32, u64),
        local_addr: u32,
        local_port: u16,
        remote_addr: u32,
        remote_port: u16,
    },
    V6 {
        instance: (u32, u64),
        local_addr: [u8; 16],
        local_scope: u32,
        local_port: u16,
        remote_addr: [u8; 16],
        remote_scope: u32,
        remote_port: u16,
    },
}

struct TcpDeltas {
    deltas: HashMap<(u32, u64), (u64, u64)>,
    endpoints: HashMap<(u32, String, u16), (u64, u64)>,
    unavailable: HashSet<(u32, u64)>,
    received_delta: u64,
    sent_delta: u64,
    complete: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum EStatsRead {
    /// Collection was already enabled and returned `(DataBytesIn, DataBytesOut)`.
    Sample(u64, u64),
    /// Collection was just enabled; this sample is the `(0, 0)` baseline.
    EnabledNow,
    /// The connection closed between table enumeration and the EStats query.
    Closed,
    /// A real failure such as missing privileges.
    Unavailable,
}

#[inline]
pub(crate) fn is_trackable_state(state: u32) -> bool {
    matches!(
        state as i32,
        MIB_TCP_STATE_ESTAB
            | MIB_TCP_STATE_FIN_WAIT1
            | MIB_TCP_STATE_FIN_WAIT2
            | MIB_TCP_STATE_CLOSE_WAIT
            | MIB_TCP_STATE_CLOSING
            | MIB_TCP_STATE_LAST_ACK
    )
}

pub(crate) fn tcp_table_v6_optional() -> io::Result<Vec<MIB_TCP6ROW_OWNER_PID>> {
    match tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6 as u32) {
        Ok(rows) => Ok(rows),
        Err(err)
            if err.raw_os_error().is_some_and(|code| {
                let code = code as u32;
                matches!(code, ERROR_NOT_SUPPORTED | ERROR_NO_DATA)
                    || code == WSAEAFNOSUPPORT as u32
            }) =>
        {
            Ok(Vec::new())
        }
        Err(err) => Err(err),
    }
}

/// 进程列表采样得到的单连接流量快照；端口页等只读消费者直接复用，
/// 避免各自再查询 ESTATS、建立独立基线导致速率/统计不一致。
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ConnectionTraffic {
    pub received_total: u64,
    pub sent_total: u64,
    pub received_rate: f64,
    pub sent_rate: f64,
}

fn connection_traffic_state() -> &'static RwLock<HashMap<TcpConnectionKey, ConnectionTraffic>> {
    static STATE: OnceLock<RwLock<HashMap<TcpConnectionKey, ConnectionTraffic>>> = OnceLock::new();
    STATE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub(crate) fn connection_traffic_snapshot() -> HashMap<TcpConnectionKey, ConnectionTraffic> {
    connection_traffic_state()
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone()
}

fn connection_traffic_stats(
    read: EStatsRead,
    previous: Option<(u64, u64)>,
    seconds: f64,
) -> Option<ConnectionTraffic> {
    let seconds = seconds.max(0.001);
    match read {
        EStatsRead::Sample(received, sent) => {
            let (delta_in, delta_out) = previous
                .map(|previous| estats_delta(previous, (received, sent)))
                .unwrap_or((0, 0));
            Some(ConnectionTraffic {
                received_total: received,
                sent_total: sent,
                received_rate: delta_in as f64 / seconds,
                sent_rate: delta_out as f64 / seconds,
            })
        }
        EStatsRead::EnabledNow => Some(ConnectionTraffic::default()),
        EStatsRead::Closed | EStatsRead::Unavailable => None,
    }
}

/// ESTATS counter delta shared by process-list aggregation and per-connection
/// network-tab rates. A reused four-tuple restarts counters from zero, so a
/// smaller current value is itself the delta.
pub(crate) fn estats_delta(previous: (u64, u64), current: (u64, u64)) -> (u64, u64) {
    let d_in = if current.0 >= previous.0 {
        current.0 - previous.0
    } else {
        current.0
    };
    let d_out = if current.1 >= previous.1 {
        current.1 - previous.1
    } else {
        current.1
    };
    (d_in, d_out)
}

#[allow(clippy::too_many_arguments)]
fn apply_estats_read(
    cache: &mut HashMap<TcpConnectionKey, (u64, u64)>,
    active: &mut HashSet<TcpConnectionKey>,
    unavailable: &mut HashSet<(u32, u64)>,
    deltas: &mut HashMap<(u32, u64), (u64, u64)>,
    endpoints: &mut HashMap<(u32, String, u16), (u64, u64)>,
    totals: &mut (u64, u64),
    initial_totals: &mut HashMap<(u32, u64), (u64, u64)>,
    had_hard_error: &mut bool,
    instance: (u32, u64),
    remote: (&str, u16),
    key: TcpConnectionKey,
    read: EStatsRead,
) {
    // Keep any enumerated connection in the cache even if this read failed,
    // so a transient failure does not reset the baseline on the next sample.
    active.insert(key.clone());
    match read {
        EStatsRead::Sample(curr_in, curr_out) => {
            if let Some((prev_in, prev_out)) = cache.insert(key.clone(), (curr_in, curr_out)) {
                let (d_in, d_out) = estats_delta((prev_in, prev_out), (curr_in, curr_out));
                if d_in > 0 || d_out > 0 {
                    let entry = deltas.entry(instance).or_default();
                    entry.0 = entry.0.saturating_add(d_in);
                    entry.1 = entry.1.saturating_add(d_out);
                    let endpoint = endpoints
                        .entry((instance.0, remote.0.to_owned(), remote.1))
                        .or_default();
                    endpoint.0 = endpoint.0.saturating_add(d_in);
                    endpoint.1 = endpoint.1.saturating_add(d_out);
                    totals.0 = totals.0.saturating_add(d_in);
                    totals.1 = totals.1.saturating_add(d_out);
                }
            } else if curr_in > 0 || curr_out > 0 {
                // The connection already had collection enabled before this
                // monitor observed it; its existing counters belong in the
                // per-process totals, but not in this sample's rate delta.
                let entry = initial_totals.entry(instance).or_default();
                entry.0 = entry.0.saturating_add(curr_in);
                entry.1 = entry.1.saturating_add(curr_out);
            }
        }
        EStatsRead::EnabledNow => {
            cache.insert(key, (0, 0));
        }
        EStatsRead::Closed => {}
        EStatsRead::Unavailable => {
            unavailable.insert(instance);
            *had_hard_error = true;
        }
    }
}

pub(crate) use crate::windows::network::tables::tcp_table;
pub(crate) unsafe fn tcp4_payload(row: &MIB_TCPROW_OWNER_PID, allow_enable: bool) -> EStatsRead {
    let connection = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            dwState: row.dwState,
        },
        dwLocalAddr: row.dwLocalAddr,
        dwLocalPort: row.dwLocalPort & 0xFFFF,
        dwRemoteAddr: row.dwRemoteAddr,
        dwRemotePort: row.dwRemotePort & 0xFFFF,
    };
    let mut settings = TCP_ESTATS_DATA_RW_v0::default();
    let mut data = TCP_ESTATS_DATA_ROD_v0::default();
    let status = unsafe {
        GetPerTcpConnectionEStats(
            &connection,
            TcpConnectionEstatsData,
            (&mut settings as *mut TCP_ESTATS_DATA_RW_v0).cast(),
            0,
            size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            ptr::null_mut(),
            0,
            0,
            (&mut data as *mut TCP_ESTATS_DATA_ROD_v0).cast(),
            0,
            size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
        )
    };
    if status != NO_ERROR {
        return match status {
            ERROR_NOT_FOUND => EStatsRead::Closed,
            ERROR_INVALID_PARAMETER if !allow_enable => EStatsRead::Closed,
            _ => EStatsRead::Unavailable,
        };
    }
    if settings.EnableCollection != 0 {
        return EStatsRead::Sample(data.DataBytesIn, data.DataBytesOut);
    }
    if !allow_enable {
        return EStatsRead::Closed;
    }
    let mut enable = TCP_ESTATS_DATA_RW_v0 {
        EnableCollection: TcpBoolOptEnabled as u8,
    };
    let set_status = unsafe {
        SetPerTcpConnectionEStats(
            &connection,
            TcpConnectionEstatsData,
            (&mut enable as *mut TCP_ESTATS_DATA_RW_v0).cast(),
            0,
            size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            0,
        )
    };
    match set_status {
        NO_ERROR => EStatsRead::EnabledNow,
        ERROR_NOT_FOUND => EStatsRead::Closed,
        ERROR_ACCESS_DENIED => EStatsRead::Unavailable,
        _ => EStatsRead::Unavailable,
    }
}

pub(crate) unsafe fn tcp6_payload(row: &MIB_TCP6ROW_OWNER_PID, allow_enable: bool) -> EStatsRead {
    // MIB_TCP6ROW puts State first while MIB_TCP6ROW_OWNER_PID has it near the
    // end, so the struct must be rebuilt field by field instead of transmuted.
    let connection = MIB_TCP6ROW {
        State: row.dwState as _,
        LocalAddr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: row.ucLocalAddr,
            },
        },
        dwLocalScopeId: row.dwLocalScopeId,
        dwLocalPort: row.dwLocalPort & 0xFFFF,
        RemoteAddr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: row.ucRemoteAddr,
            },
        },
        dwRemoteScopeId: row.dwRemoteScopeId,
        dwRemotePort: row.dwRemotePort & 0xFFFF,
    };
    let mut settings = TCP_ESTATS_DATA_RW_v0::default();
    let mut data = TCP_ESTATS_DATA_ROD_v0::default();
    let status = unsafe {
        GetPerTcp6ConnectionEStats(
            &connection,
            TcpConnectionEstatsData,
            (&mut settings as *mut TCP_ESTATS_DATA_RW_v0).cast(),
            0,
            size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            ptr::null_mut(),
            0,
            0,
            (&mut data as *mut TCP_ESTATS_DATA_ROD_v0).cast(),
            0,
            size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
        )
    };
    if status != NO_ERROR {
        return match status {
            ERROR_NOT_FOUND => EStatsRead::Closed,
            ERROR_INVALID_PARAMETER if !allow_enable => EStatsRead::Closed,
            _ => EStatsRead::Unavailable,
        };
    }
    if settings.EnableCollection != 0 {
        return EStatsRead::Sample(data.DataBytesIn, data.DataBytesOut);
    }
    if !allow_enable {
        return EStatsRead::Closed;
    }
    let mut enable = TCP_ESTATS_DATA_RW_v0 {
        EnableCollection: TcpBoolOptEnabled as u8,
    };
    let set_status = unsafe {
        SetPerTcp6ConnectionEStats(
            &connection,
            TcpConnectionEstatsData,
            (&mut enable as *mut TCP_ESTATS_DATA_RW_v0).cast(),
            0,
            size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            0,
        )
    };
    match set_status {
        NO_ERROR => EStatsRead::EnabledNow,
        ERROR_NOT_FOUND => EStatsRead::Closed,
        ERROR_ACCESS_DENIED => EStatsRead::Unavailable,
        _ => EStatsRead::Unavailable,
    }
}

impl Collector {
    #[cfg(test)]
    pub fn collect(&mut self, brute_pid: bool) -> io::Result<Sample> {
        self.collect_inner(brute_pid, None)
    }

    pub fn collect_with_cancel(
        &mut self,
        brute_pid: bool,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> io::Result<Sample> {
        self.collect_inner(brute_pid, Some(cancel))
    }

    fn collect_inner(
        &mut self,
        brute_pid: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> io::Result<Sample> {
        let now = Instant::now();
        let elapsed = self.last.map(|last| now.duration_since(last).as_secs_f64());
        self.last = Some(now);
        let mut sample = Sample::default();
        unsafe {
            let (mut idle, mut kernel, mut user) = (
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
            );
            if GetSystemTimes(&mut idle, &mut kernel, &mut user) != 0 {
                let current = (
                    filetime_ticks(idle),
                    filetime_ticks(kernel) + filetime_ticks(user),
                );
                sample.cpu = self.cpu.and_then(|old| {
                    current
                        .1
                        .checked_sub(old.1)
                        .filter(|delta| *delta > 0)
                        .map(|delta| {
                            (1.0 - current.0.saturating_sub(old.0) as f64 / delta as f64)
                                .clamp(0.0, 1.0)
                                * 100.0
                        })
                });
                self.cpu = Some(current);
            }
            let mut memory = MEMORYSTATUSEX {
                dwLength: size_of::<MEMORYSTATUSEX>() as u32,
                ..Default::default()
            };
            if GlobalMemoryStatusEx(&mut memory) != 0 && memory.ullTotalPhys > 0 {
                sample.memory = Some(
                    (memory.ullTotalPhys - memory.ullAvailPhys) as f64 * 100.0
                        / memory.ullTotalPhys as f64,
                );
            }
        }
        let mut flat = self.processes(elapsed, brute_pid, cancel)?;
        sample.count = flat.len();
        let rate_interval = elapsed.filter(|seconds| *seconds > 0.0);
        let tcp = self.tcp_payload_deltas(&flat, rate_interval.unwrap_or(1.0))?;
        if !tcp.complete && !self.tcp_unavailable_warned {
            log::debug!(
                "TCP ESTATS is unavailable for one or more established connections; traffic totals only include measurable connections"
            );
            self.tcp_unavailable_warned = true;
        }
        if let Some(seconds) = rate_interval {
            sample.upload = Some(tcp.sent_delta as f64 / seconds);
            sample.download = Some(tcp.received_delta as f64 / seconds);
        }
        let rate_interval = rate_interval.unwrap_or(1.0);
        let process_index: HashMap<u32, usize> = flat
            .iter()
            .enumerate()
            .filter_map(|(index, node)| Some((node.pid.parse::<u32>().ok()?, index)))
            .collect();
        for (&(pid, _), &(received, sent)) in &tcp.deltas {
            if received == 0 && sent == 0 {
                continue;
            }
            let Some(&index) = process_index.get(&pid) else {
                continue;
            };
            let node = &flat[index];
            sample.process_traffic.push(ProcessTrafficDelta {
                pid,
                name: node.name.clone(),
                path: node.path.clone(),
                uploaded: sent,
                downloaded: received,
            });
        }
        for (&(pid, ref remote, port), &(received, sent)) in &tcp.endpoints {
            if received == 0 && sent == 0 {
                continue;
            }
            let Some(&index) = process_index.get(&pid) else {
                continue;
            };
            sample.endpoint_traffic.push(EndpointTrafficDelta {
                pid,
                remote: remote.clone(),
                port,
                path: flat[index].path.clone(),
                uploaded: sent,
                downloaded: received,
            });
        }
        for node in &mut flat {
            let instance = (
                node.pid.parse::<u32>().unwrap_or(0),
                node.create_time.unwrap_or(0),
            );
            if tcp.unavailable.contains(&instance) {
                continue;
            }
            let (received, sent) = tcp.deltas.get(&instance).copied().unwrap_or_default();
            let (total_received, total_sent) =
                self.tcp_totals.get(&instance).copied().unwrap_or_default();
            node.tcp_sent_rate = format_rate(sent as f64 / rate_interval);
            node.tcp_received_rate = format_rate(received as f64 / rate_interval);
            node.tcp_sent_total = format_total(total_sent);
            node.tcp_received_total = format_total(total_received);
        }
        sample.processes = build_tree(flat);
        Ok(sample)
    }

    fn tcp_payload_deltas(
        &mut self,
        processes: &[ProcessNode],
        rate_interval: f64,
    ) -> io::Result<TcpDeltas> {
        let instances: HashMap<u32, (u32, u64)> = processes
            .iter()
            .filter_map(|node| {
                let pid: u32 = node.pid.parse().ok()?;
                Some((pid, (pid, node.create_time.unwrap_or(0))))
            })
            .collect();
        let rows4 = tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET as u32)?;
        let rows6 = tcp_table_v6_optional()?;
        let mut deltas: HashMap<(u32, u64), (u64, u64)> = HashMap::new();
        let mut endpoints: HashMap<(u32, String, u16), (u64, u64)> = HashMap::new();
        let mut initial_totals: HashMap<(u32, u64), (u64, u64)> = HashMap::new();
        let mut totals = (0u64, 0u64);
        let mut active = HashSet::new();
        let mut unavailable = HashSet::new();
        let mut had_hard_error = false;
        let mut published = HashMap::new();

        for row in rows4.iter().filter(|row| is_trackable_state(row.dwState)) {
            let Some(instance) = instances.get(&row.dwOwningPid).copied() else {
                // A process created after the snapshot was taken; skip it
                // instead of poisoning the global completeness flag.
                continue;
            };
            let key = TcpConnectionKey::V4 {
                instance,
                local_addr: row.dwLocalAddr,
                local_port: row.dwLocalPort as u16,
                remote_addr: row.dwRemoteAddr,
                remote_port: row.dwRemotePort as u16,
            };
            let allow_enable = row.dwState == MIB_TCP_STATE_ESTAB as u32;
            let previous = self.tcp_connections.get(&key).copied();
            let read = unsafe { tcp4_payload(row, allow_enable) };
            if let Some(stats) = connection_traffic_stats(read, previous, rate_interval) {
                published.insert(key.clone(), stats);
            }
            let remote = (
                Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string(),
                u16::from_be(row.dwRemotePort as u16),
            );
            apply_estats_read(
                &mut self.tcp_connections,
                &mut active,
                &mut unavailable,
                &mut deltas,
                &mut endpoints,
                &mut totals,
                &mut initial_totals,
                &mut had_hard_error,
                instance,
                (&remote.0, remote.1),
                key,
                read,
            );
        }
        for row in rows6.iter().filter(|row| is_trackable_state(row.dwState)) {
            let Some(instance) = instances.get(&row.dwOwningPid).copied() else {
                continue;
            };
            let key = TcpConnectionKey::V6 {
                instance,
                local_addr: row.ucLocalAddr,
                local_scope: row.dwLocalScopeId,
                local_port: row.dwLocalPort as u16,
                remote_addr: row.ucRemoteAddr,
                remote_scope: row.dwRemoteScopeId,
                remote_port: row.dwRemotePort as u16,
            };
            let allow_enable = row.dwState == MIB_TCP_STATE_ESTAB as u32;
            let previous = self.tcp_connections.get(&key).copied();
            let read = unsafe { tcp6_payload(row, allow_enable) };
            if let Some(stats) = connection_traffic_stats(read, previous, rate_interval) {
                published.insert(key.clone(), stats);
            }
            let remote = (
                Ipv6Addr::from(row.ucRemoteAddr).to_string(),
                u16::from_be(row.dwRemotePort as u16),
            );
            apply_estats_read(
                &mut self.tcp_connections,
                &mut active,
                &mut unavailable,
                &mut deltas,
                &mut endpoints,
                &mut totals,
                &mut initial_totals,
                &mut had_hard_error,
                instance,
                (&remote.0, remote.1),
                key,
                read,
            );
        }

        self.tcp_connections.retain(|key, _| active.contains(key));
        *connection_traffic_state()
            .write()
            .unwrap_or_else(|poison| poison.into_inner()) = published;
        let live: HashSet<_> = instances.values().copied().collect();
        self.tcp_totals
            .retain(|instance, _| live.contains(instance));
        for (&instance, &(received, sent)) in initial_totals.iter().chain(deltas.iter()) {
            let total = self.tcp_totals.entry(instance).or_default();
            total.0 = total.0.saturating_add(received);
            total.1 = total.1.saturating_add(sent);
        }
        Ok(TcpDeltas {
            deltas,
            endpoints,
            unavailable,
            received_delta: totals.0,
            sent_delta: totals.1,
            complete: !had_hard_error,
        })
    }

    fn processes(
        &mut self,
        elapsed: Option<f64>,
        brute_pid: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> io::Result<Vec<ProcessNode>> {
        let candidates = process_candidates(
            brute_pid,
            &mut self.brute_hidden,
            &mut self.last_brute_scan,
            cancel,
        )?;
        let (suspended, create_times) = process_snapshot_metadata();
        let cpus = thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        let mut result = Vec::new();
        let mut live = HashSet::new();
        let mut live_paths = HashSet::new();
        let driver_connected = crate::windows::kernel::driver_control::is_connected();
        let process_cache = &mut self.process_cache;
        let icon_cache = &mut self.icon_cache;
        for candidate in candidates {
            let ProcCandidate {
                pid,
                name,
                ppid,
                handle,
            } = candidate;
            let process = handle.or_else(|| open_process_for_info(pid));
            let mut node = ProcessNode {
                suspended: suspended.contains(&pid),
                name,
                is_wow64: false,
                pid: pid.to_string(),
                ppid: ppid.to_string(),
                path: String::new(),
                mem: "-".into(),
                cpu: "-".into(),
                disk_r: "-".into(),
                disk_w: "-".into(),
                tcp_sent_rate: "-".into(),
                tcp_received_rate: "-".into(),
                tcp_sent_total: "-".into(),
                tcp_received_total: "-".into(),
                il: "-".into(),
                session: "-".into(),
                user: "-".into(),
                command_line: "-".into(),
                description: "-".into(),
                company: "-".into(),
                version: "-".into(),
                start_time: "-".into(),
                create_time: None,
                signature: None,
                icon: None,
                children: Vec::new(),
            };
            let mut handle_created = None;
            let mut handle_wow64 = false;
            let mut cpu_total = None;
            if let Some(process) = &process {
                unsafe {
                    let mut wow64 = 0i32;
                    handle_wow64 = IsWow64Process(process.0, &mut wow64) != 0 && wow64 != 0;
                    let (mut created, mut exited, mut kernel, mut user_time) = (
                        FILETIME::default(),
                        FILETIME::default(),
                        FILETIME::default(),
                        FILETIME::default(),
                    );
                    if GetProcessTimes(
                        process.0,
                        &mut created,
                        &mut exited,
                        &mut kernel,
                        &mut user_time,
                    ) != 0
                    {
                        handle_created = Some(filetime_ticks(created));
                        cpu_total = Some(filetime_ticks(kernel) + filetime_ticks(user_time));
                    }
                    let mut memory = PROCESS_MEMORY_COUNTERS {
                        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                        ..Default::default()
                    };
                    if K32GetProcessMemoryInfo(
                        process.0,
                        &mut memory,
                        size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                    ) != 0
                    {
                        node.mem = format_total(memory.WorkingSetSize as u64);
                    }
                    let mut io = IO_COUNTERS::default();
                    if GetProcessIoCounters(process.0, &mut io) != 0 {
                        node.disk_r = format_total(io.ReadTransferCount);
                        node.disk_w = format_total(io.WriteTransferCount);
                    }
                }
            }
            // 启动键优先使用 GetProcessTimes 的创建时间；PPL 等无法打开进程时，
            // 使用系统进程快照里同一进程的创建时间，保证缓存键稳定且可识别 PID 复用。
            let created = handle_created.or_else(|| create_times.get(&pid).copied());
            let key = (pid, created.unwrap_or(0));
            let (existed, entry) = match process_cache.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => (true, entry.into_mut()),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    (false, entry.insert(CachedProcess::default()))
                }
            };
            if !existed {
                entry.name = node.name.clone();
                entry.ppid = ppid;
                entry.is_wow64 = handle_wow64;
                entry.create_time = created;
                entry.start_time = created.map(format_start_time).unwrap_or_default();
                if let Some(process) = &process {
                    unsafe {
                        let mut path = vec![0u16; 32768];
                        let mut size = path.len() as u32;
                        entry.path = if QueryFullProcessImageNameW(
                            process.0,
                            0,
                            path.as_mut_ptr(),
                            &mut size,
                        ) != 0
                        {
                            String::from_utf16_lossy(&path[..size as usize])
                        } else {
                            String::new()
                        };
                        let (description, company, version) =
                            crate::windows::process::process_details::version_fields(&entry.path);
                        entry.description = description;
                        entry.company = company;
                        entry.version = version;
                        entry.command_line =
                            crate::windows::process::process_details::command_line_for_handle(
                                process.0,
                            );
                        let (user, integrity) =
                            crate::windows::process::process_details::token_user_and_integrity(
                                process.0,
                            );
                        entry.user = user;
                        entry.integrity = integrity.unwrap_or_default().to_owned();
                    }
                }
                entry.session = crate::windows::process::process_details::session_id_for_pid(pid);
                entry.icon = if entry.path.is_empty() {
                    None
                } else if let Some(cached) = icon_cache.get(&entry.path) {
                    cached.clone()
                } else {
                    let icon = crate::windows::process::process_icons::icon_for_path(&entry.path);
                    icon_cache.insert(entry.path.clone(), icon.clone());
                    icon
                };
                entry.driver_token_loaded = !entry.user.is_empty();
                let needs_driver_summary = process.is_none()
                    || entry.path.is_empty()
                    || entry.session.is_empty()
                    || entry.create_time.is_none();
                entry.driver_summary_loaded = !needs_driver_summary;
            }
            if let Some(total) = cpu_total {
                if existed && let Some(seconds) = elapsed.filter(|seconds| *seconds > 0.0) {
                    node.cpu = format!(
                        "{:.2}%",
                        (total.saturating_sub(entry.cpu_total) as f64
                            / 10_000_000.0
                            / seconds
                            / cpus
                            * 100.0)
                            .clamp(0.0, 100.0)
                    );
                }
                entry.cpu_total = total;
            }
            if driver_connected && (!entry.driver_summary_loaded || !entry.driver_token_loaded) {
                fill_entry_from_driver(pid, entry);
            }
            live.insert(key);
            if !entry.path.is_empty() {
                live_paths.insert(entry.path.clone());
            }
            if !entry.name.is_empty() && (node.name.is_empty() || node.name.starts_with("(PID ")) {
                node.name = entry.name.clone();
            }
            if ppid == 0 && entry.ppid != 0 {
                node.ppid = entry.ppid.to_string();
            }
            node.is_wow64 = entry.is_wow64;
            node.create_time = entry.create_time;
            node.icon = entry.icon.clone();
            if !entry.start_time.is_empty() {
                node.start_time = entry.start_time.clone();
            }
            node.path = entry.path.clone();
            if !entry.description.is_empty() {
                node.description = entry.description.clone();
            }
            if !entry.company.is_empty() {
                node.company = entry.company.clone();
            }
            if !entry.version.is_empty() {
                node.version = entry.version.clone();
            }
            if !entry.command_line.is_empty() {
                node.command_line = entry.command_line.clone();
            }
            if !entry.user.is_empty() {
                node.user = entry.user.clone();
            }
            if !entry.session.is_empty() {
                node.session = entry.session.clone();
            }
            if !entry.integrity.is_empty() {
                node.il = entry.integrity.clone();
            }
            result.push(node);
        }
        self.process_cache.retain(|key, _| live.contains(key));
        // 进程全部退出后，对应 exe 路径的图标和版本信息缓存一并释放。
        self.icon_cache.retain(|path, _| live_paths.contains(path));
        Ok(result)
    }
}

/// 用户态字段缺失时通过驱动摘要/令牌补齐；每个进程实例只在缓存未命中或驱动刚连接时调用一次。
fn fill_entry_from_driver(pid: u32, entry: &mut CachedProcess) {
    if !entry.driver_summary_loaded {
        if let Ok(summary) = crate::windows::kernel::driver_control::with_driver(|driver| driver.query_process_summary(pid)) {
            let name = process_codec::process_name(&summary);
            if !name.is_empty() && (entry.name.is_empty() || entry.name.starts_with("(PID ")) {
                entry.name = name;
            }
            if entry.ppid == 0 && summary.ppid != 0 {
                entry.ppid = summary.ppid;
            }
            if entry.session.is_empty() {
                entry.session = summary.session_id.to_string();
            }
            if summary.image_bits == 32 {
                entry.is_wow64 = true;
            }
            let path = process_codec::process_path(&summary);
            if entry.path.is_empty() && !path.is_empty() {
                let (description, company, version) =
                    crate::windows::process::process_details::version_fields(&path);
                entry.path = path;
                entry.description = description;
                entry.company = company;
                entry.version = version;
                entry.icon = crate::windows::process::process_icons::icon_for_path(&entry.path);
            }
            if entry.create_time.is_none() && summary.create_time != 0 {
                entry.create_time = Some(summary.create_time);
                entry.start_time = format_start_time(summary.create_time);
            }
        }
        entry.driver_summary_loaded = true;
    }
    if !entry.driver_token_loaded {
        if let Some((user, integrity)) =
            crate::windows::process::process_details::driver_token_user_integrity(pid)
        {
            if entry.user.is_empty() {
                entry.user = user;
            }
            if entry.integrity.is_empty() {
                entry.integrity = integrity;
            }
        }
        entry.driver_token_loaded = true;
    }
}

struct ProcCandidate {
    pid: u32,
    name: String,
    ppid: u32,
    handle: Option<Handle>,
}

fn open_process_limited(pid: u32) -> Option<Handle> {
    Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }).ok()
}

fn open_process_for_info(pid: u32) -> Option<Handle> {
    Handle::new(unsafe {
        OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    })
    .or_else(|_| {
        Handle::new(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid)
        })
    })
    .or_else(|_| Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }))
    .ok()
}

fn process_candidates(
    brute_pid: bool,
    hidden_cache: &mut Vec<(u32, u32, String)>,
    last_scan: &mut Option<Instant>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<Vec<ProcCandidate>> {
    let snapshot = snapshot_processes()?;
    let mut known: HashSet<u32> = snapshot.iter().map(|(pid, _, _)| *pid).collect();
    let mut candidates: Vec<ProcCandidate> = snapshot
        .into_iter()
        .map(|(pid, ppid, name)| ProcCandidate {
            pid,
            name,
            ppid,
            handle: None,
        })
        .collect();
    if !brute_pid {
        hidden_cache.clear();
        *last_scan = None;
        return Ok(candidates);
    }
    // 暴力 PID 扫描很昂贵：只低频执行一次全范围探测，结果缓存后每周期仅校验已隐藏 PID。
    // 对未知 PID 只用最小的 QUERY_LIMITED_INFORMATION 权限探测，减少每次候选的 OpenProcess 次数。
    const PID_SCAN_MAX: u32 = 0x200000;
    const FULL_SCAN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);
    let now = Instant::now();
    let cancelled = || cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed));
    let need_full_scan =
        last_scan.is_none_or(|at| now.saturating_duration_since(at) >= FULL_SCAN_INTERVAL);
    if need_full_scan {
        hidden_cache.clear();
        let mut buffer = vec![0u16; 32768];
        let mut scanned = true;
        for pid in (4..=PID_SCAN_MAX).step_by(4) {
            if cancelled() {
                scanned = false;
                break;
            }
            if pid == 4 || known.contains(&pid) {
                continue;
            }
            let Some(handle) = open_process_limited(pid) else {
                continue;
            };
            let mut size = buffer.len() as u32;
            let path = if unsafe {
                QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut size)
            } != 0
            {
                String::from_utf16_lossy(&buffer[..size as usize])
            } else {
                String::new()
            };
            let name = Path::new(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("(PID {pid})"));
            let ppid =
                crate::windows::process::process_details::process_parent_pid(handle.0).unwrap_or(0);
            hidden_cache.push((pid, ppid, name));
        }
        if scanned {
            *last_scan = Some(now);
        } else {
            return Ok(candidates);
        }
    }
    hidden_cache.retain_mut(|(pid, ppid, name)| {
        if known.contains(pid) {
            return false;
        }
        let Some(handle) = open_process_for_info(*pid) else {
            return false;
        };
        let mut size = 32768u32;
        let mut buffer = vec![0u16; size as usize];
        if unsafe { QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut size) } != 0 {
            if let Some(file_name) = Path::new(&String::from_utf16_lossy(&buffer[..size as usize]))
                .file_name()
                .and_then(|value| value.to_str())
            {
                *name = file_name.to_owned();
            }
        }
        if let Some(new_ppid) =
            crate::windows::process::process_details::process_parent_pid(handle.0)
        {
            *ppid = new_ppid;
        }
        candidates.push(ProcCandidate {
            pid: *pid,
            name: name.clone(),
            ppid: *ppid,
            handle: Some(handle),
        });
        known.insert(*pid);
        true
    });
    Ok(candidates)
}

pub(crate) use crate::windows::process::snapshot::snapshot_processes;

fn build_tree(nodes: Vec<ProcessNode>) -> Vec<ProcessNode> {
    // Keep the enumeration order from Toolhelp: default ordering must match the
    // reference process list instead of sorting siblings by PID.
    let pids: Vec<u32> = nodes
        .iter()
        .map(|node| node.pid.parse().unwrap_or(0))
        .collect();
    let by_pid: HashMap<u32, usize> = pids
        .iter()
        .enumerate()
        .map(|(index, pid)| (*pid, index))
        .collect();
    let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut roots = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        let pid = pids[index];
        let parent = node.ppid.parse().unwrap_or(0);
        let parent_index = by_pid.get(&parent).copied();
        if parent != 0
            && pid != parent
            && parent_index.is_some_and(|parent_index| {
                nodes[parent_index]
                    .create_time
                    .zip(node.create_time)
                    .is_none_or(|(p, c)| p <= c)
            })
        {
            children.entry(parent).or_default().push(index);
        } else {
            roots.push(index);
        }
    }
    let mut slots: Vec<Option<ProcessNode>> = nodes.into_iter().map(Some).collect();
    fn take(
        index: usize,
        slots: &mut Vec<Option<ProcessNode>>,
        children: &HashMap<u32, Vec<usize>>,
        pids: &[u32],
        depth: usize,
    ) -> Option<ProcessNode> {
        let mut node = slots.get_mut(index)?.take()?;
        if depth < 128
            && let Some(kids) = children.get(&pids[index])
        {
            node.children = kids
                .iter()
                .filter_map(|&kid| take(kid, slots, children, pids, depth + 1))
                .collect();
        }
        Some(node)
    }
    let mut result: Vec<_> = roots
        .into_iter()
        .filter_map(|index| take(index, &mut slots, &children, &pids, 0))
        .collect();
    // Handle races/cycles without losing entries or recursing indefinitely.
    while let Some(index) = slots.iter().position(Option::is_some) {
        if let Some(node) = take(index, &mut slots, &children, &pids, 0) {
            result.push(node);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::process::{collect_parent_ids, visible_rows};
    use std::process;
    #[test]
    fn windows_api_sampling_returns_the_current_process_and_consistent_count() {
        let mut collector = Collector::default();
        let sample = collector.collect(false).unwrap();
        let mut expanded = HashSet::new();
        collect_parent_ids(&sample.processes, &mut expanded);
        let rows = visible_rows(&sample.processes, &expanded, "", 0, false, true);
        assert_eq!(rows.len(), sample.count);
        let current = rows
            .iter()
            .find(|row| row.cells[1] == process::id().to_string())
            .unwrap();
        assert!(current.id.matches(':').count() >= 2);
        assert_eq!(current.cells[17], "-");
        assert_eq!(current.cells[18], "-");
        assert!(!current.cells[13].is_empty());
        assert_ne!(current.cells[11], "-");
        assert!(matches!(current.cells[12].as_str(), "32" | "64"));
        for col in 14..=16 {
            assert_ne!(current.cells[col], "-", "column {col} should be populated");
        }
        assert_ne!(current.cells[19], "-");
        assert_eq!(current.cells[20].len(), 19);
        assert_eq!(current.cells[20].as_bytes()[4], b'/');
        // ESTATS can be unavailable for a process without a measurable TCP connection; both the
        // fallback "-" and a formatted rate/total are valid for such a session.
        for col in [5usize, 6] {
            let value = &current.cells[col];
            assert!(
                value == "-" || value.ends_with("B/s"),
                "column {col} should be '-' or end with B/s, got {value:?}"
            );
        }
        for col in [7usize, 8] {
            let value = &current.cells[col];
            assert!(
                value == "-" || value.ends_with("B"),
                "column {col} should be '-' or end with B, got {value:?}"
            );
        }
        assert!(
            sample
                .memory
                .is_some_and(|memory| (0.0..=100.0).contains(&memory))
        );
        let next = collector.collect(false).unwrap();
        assert!(next.cpu.is_some_and(|cpu| (0.0..=100.0).contains(&cpu)));
    }

    #[test]
    fn brute_force_pid_scan_populates_current_process() {
        let mut collector = Collector::default();
        let sample = collector.collect(true).unwrap();
        let pid = process::id().to_string();
        let mut stack: Vec<&ProcessNode> = sample.processes.iter().collect();
        let current = loop {
            let node = stack.pop().expect("current process missing from scan");
            if node.pid == pid {
                break node;
            }
            stack.extend(node.children.iter());
        };
        assert!(!current.path.is_empty());
        assert!(!current.name.starts_with("(PID "));
        assert_ne!(current.mem, "-");
        assert!(current.create_time.is_some());
    }

    fn find_node<'a>(nodes: &'a [ProcessNode], pid: &str) -> Option<&'a ProcessNode> {
        for node in nodes {
            if node.pid == pid {
                return Some(node);
            }
            if let Some(found) = find_node(&node.children, pid) {
                return Some(found);
            }
        }
        None
    }

    #[test]
    fn process_snapshot_create_times_match_current_process() {
        let (_, create_times) = process_snapshot_metadata();
        let mut collector = Collector::default();
        let sample = collector.collect(false).unwrap();
        let pid = process::id();
        let node = find_node(&sample.processes, &pid.to_string()).expect("current process");
        let expected = node.create_time.expect("current process create time");
        assert_eq!(create_times.get(&pid).copied(), Some(expected));
    }

    #[test]
    fn process_cache_uses_pid_and_create_time_and_reuses_entries() {
        let mut collector = Collector::default();
        let first = collector.collect(false).unwrap();
        let pid = process::id();
        let node = find_node(&first.processes, &pid.to_string()).expect("current process");
        let create_time = node.create_time.expect("current process create time");
        let key = (pid, create_time);
        let entry = collector
            .process_cache
            .get(&key)
            .expect("cache entry keyed by (pid, create_time)")
            .clone();
        assert!(entry.driver_summary_loaded);
        assert!(entry.driver_token_loaded);
        assert!(!entry.path.is_empty());
        assert_eq!(entry.name, node.name);

        let second = collector.collect(false).unwrap();
        let node_second = find_node(&second.processes, &pid.to_string()).expect("current process");
        assert_eq!(node_second.create_time, Some(create_time));
        assert!(collector.process_cache.contains_key(&key));
        // 当前进程在第二次刷新中不会生成第二份缓存条目。
        assert_eq!(
            collector
                .process_cache
                .keys()
                .filter(|(cached_pid, _)| *cached_pid == pid)
                .count(),
            1
        );
    }

    #[test]
    fn tcp_estats_payload_deltas_are_counted_per_connection_and_process() {
        let instance = (42, 123456);
        let key = TcpConnectionKey::V4 {
            instance,
            local_addr: 1,
            local_port: 50000,
            remote_addr: 2,
            remote_port: 443,
        };
        let mut cache = HashMap::new();
        let mut active = HashSet::new();
        let mut unavailable = HashSet::new();
        let mut deltas = HashMap::new();
        let mut endpoints = HashMap::new();
        let mut totals = (0, 0);
        let mut initial_totals = HashMap::new();
        let mut had_hard_error = false;
        apply_estats_read(
            &mut cache,
            &mut active,
            &mut unavailable,
            &mut deltas,
            &mut endpoints,
            &mut totals,
            &mut initial_totals,
            &mut had_hard_error,
            instance,
            ("203.0.113.1", 443),
            key.clone(),
            EStatsRead::Sample(100, 200),
        );
        apply_estats_read(
            &mut cache,
            &mut active,
            &mut unavailable,
            &mut deltas,
            &mut endpoints,
            &mut totals,
            &mut initial_totals,
            &mut had_hard_error,
            instance,
            ("203.0.113.1", 443),
            key.clone(),
            EStatsRead::Sample(130, 250),
        );
        // Reused four-tuple: counters restart below the cached values.
        apply_estats_read(
            &mut cache,
            &mut active,
            &mut unavailable,
            &mut deltas,
            &mut endpoints,
            &mut totals,
            &mut initial_totals,
            &mut had_hard_error,
            instance,
            ("203.0.113.1", 443),
            key.clone(),
            EStatsRead::Sample(10, 20),
        );
        assert_eq!(initial_totals.get(&instance), Some(&(100, 200)));
        assert_eq!(deltas.get(&instance), Some(&(40, 70)));
        assert_eq!(totals, (40, 70));
        assert!(!had_hard_error);
        assert!(unavailable.is_empty());

        // Normal close race must not poison completeness.
        apply_estats_read(
            &mut cache,
            &mut active,
            &mut unavailable,
            &mut deltas,
            &mut endpoints,
            &mut totals,
            &mut initial_totals,
            &mut had_hard_error,
            instance,
            ("203.0.113.1", 443),
            key,
            EStatsRead::Closed,
        );
        assert!(!had_hard_error);
        assert!(unavailable.is_empty());

        // A real failure marks the process unavailable and completeness false.
        apply_estats_read(
            &mut cache,
            &mut active,
            &mut unavailable,
            &mut deltas,
            &mut endpoints,
            &mut totals,
            &mut initial_totals,
            &mut had_hard_error,
            instance,
            ("203.0.113.1", 443),
            TcpConnectionKey::V4 {
                instance,
                local_addr: 3,
                local_port: 50001,
                remote_addr: 4,
                remote_port: 443,
            },
            EStatsRead::Unavailable,
        );
        assert!(had_hard_error);
        assert!(unavailable.contains(&instance));
        assert_eq!(format_rate(512.0), "512 B/s");
        assert_eq!(format_rate(2048.0), "2.00 KB/s");
        assert_eq!(format_rate(3.0 * 1024.0 * 1024.0), "3.00 MB/s");
        assert_eq!(format_total(512), "512 B");
        assert_eq!(format_total(1024 * 1024), "1.00 MB");
        assert_eq!(format_total(3u64 * 1024 * 1024 * 1024), "3.00 GB");
    }
}
