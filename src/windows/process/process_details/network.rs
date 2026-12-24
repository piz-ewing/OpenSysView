//! 进程网络连接查询与速率统计。

use super::*;
use crate::application::error::BackendError;

use crate::windows::network::tables::udp_table;
fn format_ipv4(address: u32, port: u32) -> String {
    let [a, b, c, d] = address.to_ne_bytes();
    format!("{a}.{b}.{c}.{d}:{}", u16::from_be(port as u16))
}

fn format_ipv6(address: [u8; 16], scope: u32, port: u32) -> String {
    let ip = Ipv6Addr::from(address);
    if scope != 0 {
        format!("[{ip}%{scope}]:{}", u16::from_be(port as u16))
    } else {
        format!("[{ip}]:{}", u16::from_be(port as u16))
    }
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        x if x == MIB_TCP_STATE_CLOSED as u32 => "CLOSED",
        x if x == MIB_TCP_STATE_LISTEN as u32 => "LISTENING",
        x if x == MIB_TCP_STATE_SYN_SENT as u32 => "SYN_SENT",
        x if x == MIB_TCP_STATE_SYN_RCVD as u32 => "SYN_RCVD",
        x if x == MIB_TCP_STATE_ESTAB as u32 => "ESTABLISHED",
        x if x == MIB_TCP_STATE_FIN_WAIT1 as u32 => "FIN_WAIT1",
        x if x == MIB_TCP_STATE_FIN_WAIT2 as u32 => "FIN_WAIT2",
        x if x == MIB_TCP_STATE_CLOSE_WAIT as u32 => "CLOSE_WAIT",
        x if x == MIB_TCP_STATE_CLOSING as u32 => "CLOSING",
        x if x == MIB_TCP_STATE_LAST_ACK as u32 => "LAST_ACK",
        x if x == MIB_TCP_STATE_TIME_WAIT as u32 => "TIME_WAIT",
        x if x == MIB_TCP_STATE_DELETE_TCB as u32 => "DELETE_TCB",
        _ => "-",
    }
}

#[derive(Clone, Copy)]
struct ConnectionRateSample {
    at: Instant,
    sent: u64,
    received: u64,
}

struct ConnectionRateCache {
    samples: HashMap<TcpConnectionKey, ConnectionRateSample>,
    last_prune: Instant,
}

fn connection_rate_cache() -> &'static Mutex<ConnectionRateCache> {
    static CACHE: OnceLock<Mutex<ConnectionRateCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(ConnectionRateCache {
            samples: HashMap::new(),
            last_prune: Instant::now(),
        })
    })
}

fn connection_rates(key: TcpConnectionKey, totals: Option<(u64, u64)>) -> (String, String) {
    let Some((sent, received)) = totals else {
        return ("-".into(), "-".into());
    };
    let now = Instant::now();
    let mut cache = connection_rate_cache()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if now.duration_since(cache.last_prune) >= Duration::from_secs(5) {
        cache
            .samples
            .retain(|_, sample| now.duration_since(sample.at) < Duration::from_secs(60));
        cache.last_prune = now;
    }
    let rates = match cache.samples.get(&key).copied() {
        Some(previous) if now.duration_since(previous.at).as_secs_f64() >= 0.05 => {
            let elapsed = now.duration_since(previous.at).as_secs_f64();
            let (received_delta, sent_delta) =
                estats_delta((previous.received, previous.sent), (received, sent));
            (
                format_rate(sent_delta as f64 / elapsed),
                format_rate(received_delta as f64 / elapsed),
            )
        }
        _ => ("-".into(), "-".into()),
    };
    cache.samples.insert(
        key,
        ConnectionRateSample {
            at: now,
            sent,
            received,
        },
    );
    rates
}

pub fn query_network(pid: u32, path: &str) -> (DetailTable, Vec<NetworkInfo>) {
    let mut table = network_table();
    let mut records: Vec<NetworkInfo> = Vec::new();
    let path = if path.is_empty() { "-" } else { path };
    if let Ok(rows) = tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET as u32).inspect_err(|error| {
        log::warn!("无法查询进程的 TCP IPv4 连接：{error}；TCP IPv4 连接将显示为空");
    }) {
        for row in rows.iter().filter(|row| row.dwOwningPid == pid) {
            let allow_enable = row.dwState == MIB_TCP_STATE_ESTAB as u32;
            let payload = unsafe { tcp4_payload(row, allow_enable) };
            let totals = match payload {
                EStatsRead::Sample(received, sent) => Some((sent, received)),
                _ => None,
            };
            let (sent, received) = match totals {
                Some((sent, received)) => (format_total(sent), format_total(received)),
                None => ("-".into(), "-".into()),
            };
            let (upload, download) = connection_rates(
                TcpConnectionKey::V4 {
                    instance: (pid, 0),
                    local_addr: row.dwLocalAddr,
                    local_port: row.dwLocalPort as u16,
                    remote_addr: row.dwRemoteAddr,
                    remote_port: row.dwRemotePort as u16,
                },
                totals,
            );
            let local = format_ipv4(row.dwLocalAddr, row.dwLocalPort);
            let remote = format_ipv4(row.dwRemoteAddr, row.dwRemotePort);
            let state = tcp_state_name(row.dwState).to_owned();
            table.row_keys.push(records.len().to_string());
            table.push(vec![
                "TCP".into(),
                local.clone(),
                remote.clone(),
                state.clone(),
                sent,
                received,
                upload,
                download,
                pid.to_string(),
                path.to_owned(),
            ]);
            records.push(NetworkInfo {
                path: path.to_owned(),
                tcp4: Some(Tcp4Connection {
                    local_addr: row.dwLocalAddr,
                    local_port: row.dwLocalPort,
                    remote_addr: row.dwRemoteAddr,
                    remote_port: row.dwRemotePort,
                }),
            });
        }
    }
    if let Ok(rows) = tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6 as u32).inspect_err(|error| {
        log::warn!("无法查询进程的 TCP IPv6 连接：{error}；TCP IPv6 连接将显示为空");
    }) {
        for row in rows.iter().filter(|row| row.dwOwningPid == pid) {
            let allow_enable = row.dwState == MIB_TCP_STATE_ESTAB as u32;
            let payload = unsafe { tcp6_payload(row, allow_enable) };
            let totals = match payload {
                EStatsRead::Sample(received, sent) => Some((sent, received)),
                _ => None,
            };
            let (sent, received) = match totals {
                Some((sent, received)) => (format_total(sent), format_total(received)),
                None => ("-".into(), "-".into()),
            };
            let (upload, download) = connection_rates(
                TcpConnectionKey::V6 {
                    instance: (pid, 0),
                    local_addr: row.ucLocalAddr,
                    local_scope: row.dwLocalScopeId,
                    local_port: row.dwLocalPort as u16,
                    remote_addr: row.ucRemoteAddr,
                    remote_scope: row.dwRemoteScopeId,
                    remote_port: row.dwRemotePort as u16,
                },
                totals,
            );
            let local = format_ipv6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
            let remote = format_ipv6(row.ucRemoteAddr, row.dwRemoteScopeId, row.dwRemotePort);
            let state = tcp_state_name(row.dwState).to_owned();
            table.row_keys.push(records.len().to_string());
            table.push(vec![
                "TCP".into(),
                local.clone(),
                remote.clone(),
                state.clone(),
                sent,
                received,
                upload,
                download,
                pid.to_string(),
                path.to_owned(),
            ]);
            records.push(NetworkInfo {
                path: path.to_owned(),
                tcp4: None,
            });
        }
    }
    if let Ok(rows) = udp_table::<MIB_UDPROW_OWNER_PID>(AF_INET as u32).inspect_err(|error| {
        log::warn!("无法查询进程的 UDP IPv4 连接：{error}；UDP IPv4 连接将显示为空");
    }) {
        for row in rows.iter().filter(|row| row.dwOwningPid == pid) {
            let local = format_ipv4(row.dwLocalAddr, row.dwLocalPort);
            table.row_keys.push(records.len().to_string());
            table.push(vec![
                "UDP".into(),
                local.clone(),
                "*:*".into(),
                String::new(),
                "-".into(),
                "-".into(),
                "-".into(),
                "-".into(),
                pid.to_string(),
                path.to_owned(),
            ]);
            records.push(NetworkInfo {
                path: path.to_owned(),
                tcp4: None,
            });
        }
    }
    if let Ok(rows) = udp_table::<MIB_UDP6ROW_OWNER_PID>(AF_INET6 as u32).inspect_err(|error| {
        log::warn!("无法查询进程的 UDP IPv6 连接：{error}；UDP IPv6 连接将显示为空");
    }) {
        for row in rows.iter().filter(|row| row.dwOwningPid == pid) {
            let local = format_ipv6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort);
            table.row_keys.push(records.len().to_string());
            table.push(vec![
                "UDP".into(),
                local.clone(),
                "*:*".into(),
                String::new(),
                "-".into(),
                "-".into(),
                "-".into(),
                "-".into(),
                pid.to_string(),
                path.to_owned(),
            ]);
            records.push(NetworkInfo {
                path: path.to_owned(),
                tcp4: None,
            });
        }
    }
    (table, records)
}

pub fn close_tcp_connection(connection: &Tcp4Connection) -> Result<(), BackendError> {
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            dwState: MIB_TCP_STATE_DELETE_TCB as u32,
        },
        dwLocalAddr: connection.local_addr,
        dwLocalPort: connection.local_port,
        dwRemoteAddr: connection.remote_addr,
        dwRemotePort: connection.remote_port,
    };
    let status = unsafe { SetTcpEntry(&row) };
    if status == NO_ERROR {
        Ok(())
    } else if status == 317 {
        Err(BackendError::other(
            tr("关闭连接需要管理员权限，请以管理员身份运行").into_owned(),
        ))
    } else {
        Err(BackendError::from_raw_os_error(status as i32))
    }
}
