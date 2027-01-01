//! MCP 服务生命周期：独立后台线程、专用 tokio runtime、axum + rmcp。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use axum::middleware;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
};
use tokio_util::sync::CancellationToken;

use crate::services::mcp::auth;
use crate::services::mcp::server::{McpInner, McpServer, SharedMcpServer};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpServiceStatus {
    Stopped,
    Starting,
    Running { addr: String, port: u16 },
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct McpStartConfig {
    pub addr: String,
    pub port: u16,
    pub token: String,
    pub allow_remote: bool,
    pub allow_dangerous_writes: bool,
    pub disabled_tools: Vec<String>,
}

struct ServiceControl {
    cancel: Option<CancellationToken>,
    join: Option<JoinHandle<()>>,
}

struct ServiceInner {
    status: Arc<RwLock<McpServiceStatus>>,
    token: Arc<RwLock<String>>,
    disabled_tools: Arc<RwLock<HashSet<String>>>,
    allow_dangerous_writes: Arc<AtomicBool>,
    control: Mutex<ServiceControl>,
}

#[derive(Clone)]
pub struct McpService {
    inner: Arc<ServiceInner>,
}

const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

fn local_interface_ips() -> Vec<IpAddr> {
    crate::windows::network::network::adapter_addresses()
        .into_iter()
        .filter_map(|(_, address)| address.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_unspecified())
        .collect()
}

fn host_authority(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

/// 把监听地址解析为客户端实际可连接的地址：通配地址映射到本机具体网卡地址，
/// IPv6 使用方括号形式，环回地址保留绑定的地址族。
fn advertised_addr(bind_ip: IpAddr, interface_ips: &[IpAddr]) -> IpAddr {
    if !bind_ip.is_unspecified() {
        return match bind_ip {
            IpAddr::V4(ip) if ip.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            _ => bind_ip,
        };
    }
    if bind_ip.is_ipv4() {
        interface_ips
            .iter()
            .copied()
            .find(|ip| matches!(ip, IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_link_local()))
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    } else {
        interface_ips
            .iter()
            .copied()
            .find(|ip| {
                matches!(ip, IpAddr::V6(ip) if !ip.is_loopback() && !ip.is_unicast_link_local())
            })
            .unwrap_or(IpAddr::V6(Ipv6Addr::LOCALHOST))
    }
}

fn build_allowed_hosts(
    bind_ip: IpAddr,
    allow_remote: bool,
    configured_host: &str,
    interface_ips: &[IpAddr],
    hostname: Option<&str>,
) -> Vec<String> {
    let mut hosts: Vec<String> = LOOPBACK_HOSTS
        .iter()
        .map(|host| (*host).to_owned())
        .collect();
    if !allow_remote {
        return hosts;
    }
    let mut push = |host: String| {
        let host = host.trim().to_owned();
        if !host.is_empty()
            && !hosts
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&host))
        {
            hosts.push(host);
        }
    };
    if !bind_ip.is_unspecified() {
        push(bind_ip.to_string());
    }
    if let Some(name) = hostname {
        push(name.to_owned());
    }
    for ip in interface_ips {
        push(ip.to_string());
    }
    let configured = configured_host.trim();
    let configured_is_wildcard = configured
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified());
    if !configured_is_wildcard {
        push(configured.to_owned());
    }
    hosts
}

fn bind_reusable_listener(target: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if target.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    // Windows 上 SO_REUSEADDR 允许在旧实例尚未退出时绑定同一端口，
    // 避免管理员/普通模式切换重启期间 MCP 启动被端口占用阻断。
    socket.set_reuse_address(true)?;
    socket.bind(&target.into())?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

impl Default for McpService {
    fn default() -> Self {
        Self::new()
    }
}

impl McpService {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ServiceInner {
                status: Arc::new(RwLock::new(McpServiceStatus::Stopped)),
                token: Arc::new(RwLock::new(String::new())),
                disabled_tools: Arc::new(RwLock::new(HashSet::new())),
                allow_dangerous_writes: Arc::new(AtomicBool::new(false)),
                control: Mutex::new(ServiceControl {
                    cancel: None,
                    join: None,
                }),
            }),
        }
    }

    pub fn status(&self) -> McpServiceStatus {
        self.inner
            .status
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn set_token(&self, token: &str) {
        *self
            .inner
            .token
            .write()
            .unwrap_or_else(|error| error.into_inner()) = token.to_owned();
    }

    pub fn set_allow_dangerous_writes(&self, enabled: bool) {
        self.inner
            .allow_dangerous_writes
            .store(enabled, Ordering::Release);
    }

    pub fn set_disabled_tools(&self, tools: &[String]) {
        let mut guard = self
            .inner
            .disabled_tools
            .write()
            .unwrap_or_else(|error| error.into_inner());
        *guard = tools
            .iter()
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect();
    }

    pub fn start(&self, config: McpStartConfig) -> Result<(), String> {
        if config.token.trim().is_empty() {
            return Err("MCP token is empty".into());
        }
        let addr = config.addr.trim();
        if addr.is_empty() {
            return Err("MCP listen address is empty".into());
        }
        let mut control = self
            .inner
            .control
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        {
            let status = self
                .inner
                .status
                .read()
                .unwrap_or_else(|error| error.into_inner());
            if matches!(
                *status,
                McpServiceStatus::Starting | McpServiceStatus::Running { .. }
            ) {
                return Err("MCP service is already running".into());
            }
        }
        if let Some(join) = control.join.take() {
            let _ = join.join();
        }
        control.cancel = None;

        let bind_target = (addr, config.port)
            .to_socket_addrs()
            .map_err(|error| format!("invalid MCP address {addr}: {error}"))?
            .next()
            .ok_or_else(|| format!("invalid MCP address {addr}: no socket address"))?;
        if !bind_target.ip().is_loopback() && !config.allow_remote {
            return Err(format!(
                "refusing to bind non-loopback address {addr}; enable allow remote listening (mcp_allow_remote = true)"
            ));
        }
        let listener = bind_reusable_listener(bind_target).map_err(|error| {
            format!(
                "failed to bind MCP server on {addr}:{0}: {error}",
                config.port
            )
        })?;
        let local = listener
            .local_addr()
            .map_err(|error| format!("failed to query MCP listener address: {error}"))?;
        let interface_ips = local_interface_ips();
        let actual_addr = host_authority(advertised_addr(bind_target.ip(), &interface_ips));
        let actual_port = local.port();
        let hostname = std::env::var("COMPUTERNAME").ok();
        let allowed_hosts = build_allowed_hosts(
            bind_target.ip(),
            config.allow_remote,
            addr,
            &interface_ips,
            hostname.as_deref(),
        );

        self.set_token(&config.token);
        self.set_allow_dangerous_writes(config.allow_dangerous_writes);
        self.set_disabled_tools(&config.disabled_tools);
        *self
            .inner
            .status
            .write()
            .unwrap_or_else(|error| error.into_inner()) = McpServiceStatus::Starting;

        let cancel = CancellationToken::new();
        control.cancel = Some(cancel.clone());
        let status = self.inner.status.clone();
        let token = self.inner.token.clone();
        let disabled = self.inner.disabled_tools.clone();
        let allow_dangerous_writes = self.inner.allow_dangerous_writes.clone();
        let thread_status = status.clone();
        let thread_cancel = cancel.clone();
        let spawn_result = std::thread::Builder::new()
            .name("opensysview-mcp".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        *thread_status.write().unwrap_or_else(|e| e.into_inner()) =
                            McpServiceStatus::Failed(format!("tokio runtime init failed: {error}"));
                        return;
                    }
                };
                let inner = Arc::new(McpInner::new(
                    thread_status.clone(),
                    token,
                    disabled,
                    allow_dangerous_writes,
                ));
                let config_for_service = {
                    StreamableHttpServerConfig::default()
                        .with_legacy_session_mode(false)
                        .with_json_response(true)
                        .with_allowed_hosts(allowed_hosts)
                        .with_max_request_body_bytes(2 * 1024 * 1024)
                        .with_cancellation_token(thread_cancel.child_token())
                };
                let inner_for_service = inner.clone();
                let server = SharedMcpServer::new(McpServer::new(inner_for_service));
                let service = StreamableHttpService::new(
                    move || Ok(server.clone()),
                    Arc::new(NeverSessionManager::default()),
                    config_for_service,
                );
                let auth_inner = inner.clone();
                let router = axum::Router::new().route_service("/mcp", service).layer(
                    middleware::from_fn_with_state(auth_inner, auth::require_bearer),
                );
                *thread_status
                    .write()
                    .unwrap_or_else(|error| error.into_inner()) = McpServiceStatus::Running {
                    addr: actual_addr.clone(),
                    port: actual_port,
                };
                let run_result = runtime.block_on(async move {
                    let listener = match tokio::net::TcpListener::from_std(listener) {
                        Ok(listener) => listener,
                        Err(error) => {
                            return Err(format!("adopt MCP listener failed: {error}"));
                        }
                    };
                    let shutdown_ct = thread_cancel.clone();
                    let force_ct = thread_cancel.clone();
                    let serve = async move {
                        axum::serve(listener, router)
                            .with_graceful_shutdown(async move {
                                shutdown_ct.cancelled_owned().await;
                            })
                            .await
                    };
                    tokio::pin!(serve);
                    tokio::select! {
                        result = &mut serve => result
                            .map_err(|error| format!("MCP HTTP server failed: {error}")),
                        _ = async move {
                            force_ct.cancelled().await;
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                        } => Ok(()),
                    }
                });
                inner.jobs.cancel_all();
                crate::application::mcp::kernel::etw_shutdown();
                crate::application::mcp::handles::release_all_kept_handles();
                let failed = run_result.is_err();
                {
                    let mut guard = thread_status
                        .write()
                        .unwrap_or_else(|error| error.into_inner());
                    if let Err(error) = run_result {
                        *guard = McpServiceStatus::Failed(error);
                    } else if !failed {
                        *guard = McpServiceStatus::Stopped;
                    }
                }
                runtime.shutdown_timeout(std::time::Duration::from_millis(500));
            });
        let join = match spawn_result {
            Ok(join) => join,
            Err(error) => {
                control.cancel = None;
                *self
                    .inner
                    .status
                    .write()
                    .unwrap_or_else(|error| error.into_inner()) =
                    McpServiceStatus::Failed(format!("failed to spawn MCP thread: {error}"));
                return Err(format!("failed to spawn MCP thread: {error}"));
            }
        };
        control.join = Some(join);
        Ok(())
    }

    pub fn stop(&self) {
        let mut control = self
            .inner
            .control
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(cancel) = control.cancel.take() {
            cancel.cancel();
        }
        if let Some(join) = control.join.take() {
            let _ = join.join();
        }
        crate::application::mcp::kernel::etw_shutdown();
        crate::application::mcp::handles::release_all_kept_handles();
        let mut status = self
            .inner
            .status
            .write()
            .unwrap_or_else(|error| error.into_inner());
        *status = McpServiceStatus::Stopped;
    }
}

impl Drop for ServiceInner {
    fn drop(&mut self) {
        if let Ok(mut control) = self.control.lock() {
            if let Some(cancel) = control.cancel.take() {
                cancel.cancel();
            }
            if let Some(join) = control.join.take() {
                let _ = join.join();
            }
        }
        crate::application::mcp::kernel::etw_shutdown();
        crate::application::mcp::handles::release_all_kept_handles();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::ServiceExt;
    use rmcp::model::CallToolRequestParams;
    use rmcp::transport::streamable_http_client::{
        StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
    };

    pub(super) async fn wait_running(service: &McpService) -> (String, u16) {
        for _ in 0..200 {
            if let McpServiceStatus::Running { addr, port } = service.status() {
                return (addr, port);
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("MCP service did not reach Running: {:?}", service.status());
    }

    #[tokio::test]
    async fn rmcp_client_lists_and_calls_tools() {
        let service = McpService::new();
        service
            .start(McpStartConfig {
                addr: "127.0.0.1".into(),
                port: 0,
                token: "test-token".into(),
                allow_remote: false,
                allow_dangerous_writes: false,
                disabled_tools: vec!["disk_info".into()],
            })
            .expect("start MCP service");
        let (addr, port) = wait_running(&service).await;
        let config =
            StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}:{port}/mcp"))
                .auth_header("test-token");
        let transport = StreamableHttpClientTransport::from_config(config);
        let client = ().serve(transport).await.expect("MCP client initialize");

        let tools = client.list_all_tools().await.expect("list tools");
        assert!(
            tools
                .iter()
                .any(|tool| tool.name.as_ref() == "system_status")
        );
        assert!(tools.iter().any(|tool| tool.name.as_ref() == "file_unlock"));
        assert!(
            tools
                .iter()
                .any(|tool| tool.name.as_ref() == "window_flash")
        );
        assert!(tools.iter().all(|tool| tool.name.as_ref() != "disk_info"));
        let result = client
            .call_tool(CallToolRequestParams::new("system_status"))
            .await
            .expect("call system_status");
        assert_eq!(result.is_error, Some(false));
        let structured = result.structured_content.expect("structured content");
        assert_eq!(structured["mcp"]["tools"].as_u64().is_some(), true);
        let disabled = client
            .call_tool(CallToolRequestParams::new("disk_info"))
            .await
            .expect("call disabled tool");
        assert_eq!(disabled.is_error, Some(true));
        let missing = client
            .call_tool(CallToolRequestParams::new("does_not_exist"))
            .await;
        assert!(missing.is_err());
        drop(client);
        service.stop();
        assert_eq!(service.status(), McpServiceStatus::Stopped);
    }

    #[tokio::test]
    async fn invalid_token_is_rejected() {
        let service = McpService::new();
        service
            .start(McpStartConfig {
                addr: "127.0.0.1".into(),
                port: 0,
                token: "secret".into(),
                allow_remote: false,
                allow_dangerous_writes: false,
                disabled_tools: Vec::new(),
            })
            .expect("start MCP service");
        let (addr, port) = wait_running(&service).await;
        let config =
            StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}:{port}/mcp"))
                .auth_header("wrong");
        let transport = StreamableHttpClientTransport::from_config(config);
        let result = ().serve(transport).await;
        assert!(result.is_err());
        service.stop();
    }
}

#[cfg(test)]
mod tool_tests {
    use super::tests::wait_running as wait_running_service;
    use rmcp::ServiceExt;
    use rmcp::model::CallToolRequestParams;
    use rmcp::transport::streamable_http_client::{
        StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
    };
    use serde_json::json;

    fn params(value: serde_json::Value) -> CallToolRequestParams {
        CallToolRequestParams::new("")
            .with_arguments(value.as_object().cloned().unwrap_or_default())
    }

    async fn client() -> (
        rmcp::service::RunningService<rmcp::RoleClient, ()>,
        crate::services::mcp::McpService,
    ) {
        let service = crate::services::mcp::McpService::new();
        service
            .start(crate::services::mcp::McpStartConfig {
                addr: "127.0.0.1".into(),
                port: 0,
                token: "tool-token".into(),
                allow_remote: false,
                allow_dangerous_writes: false,
                disabled_tools: Vec::new(),
            })
            .expect("start MCP service");
        let (addr, port) = wait_running_service(&service).await;
        let config =
            StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}:{port}/mcp"))
                .auth_header("tool-token");
        let transport = StreamableHttpClientTransport::from_config(config);
        let client = ().serve(transport).await.expect("MCP client initialize");
        (client, service)
    }

    async fn call(
        client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
        name: &'static str,
        arguments: serde_json::Value,
    ) -> rmcp::model::CallToolResult {
        let mut request = params(arguments);
        request.name = name.into();
        client.call_tool(request).await.expect("call tool")
    }

    #[tokio::test]
    async fn core_tools_return_structured_content() {
        let (client, service) = client().await;

        let status = call(&client, "system_status", json!({})).await;
        assert_eq!(status.is_error, Some(false));
        assert!(status.structured_content.unwrap()["version"].is_string());

        let processes = call(&client, "process_list", json!({"limit": 3})).await;
        assert_eq!(processes.is_error, Some(false));
        let processes = processes.structured_content.unwrap();
        assert_eq!(processes["limit"], 3);
        assert!(
            processes["processes"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
        );

        let stats = call(&client, "memory_stats", json!({})).await;
        assert_eq!(stats.is_error, Some(false));

        let windows = call(&client, "window_list", json!({"limit": 5})).await;
        assert_eq!(windows.is_error, Some(false));

        let flash = call(
            &client,
            "window_flash",
            json!({"hwnd": "0x1", "mode": "border"}),
        )
        .await;
        assert_eq!(flash.is_error, Some(true));
        let error = flash.structured_content.unwrap();
        assert_eq!(error["error"]["code"], "not_found");

        let invalid = client
            .call_tool(
                CallToolRequestParams::new("process_terminate").with_arguments(
                    json!({"pid": 1, "extra": true})
                        .as_object()
                        .cloned()
                        .unwrap(),
                ),
            )
            .await;
        match invalid {
            Ok(result) => {
                assert_eq!(result.is_error, Some(true));
                let invalid_text = result
                    .content
                    .first()
                    .and_then(|content| content.as_text())
                    .map(|text| text.text.clone())
                    .unwrap_or_default();
                assert!(
                    invalid_text.contains("failed to deserialize parameters"),
                    "{invalid_text}"
                );
            }
            Err(error) => {
                assert!(
                    error
                        .to_string()
                        .contains("failed to deserialize parameters"),
                    "{error}"
                );
            }
        }

        drop(client);
        service.stop();
    }

    #[tokio::test]
    async fn async_job_scan_and_job_tools_work() {
        let path =
            std::env::temp_dir().join(format!("opensysview-mcp-scan-{}.bin", std::process::id()));
        std::fs::write(&path, b"hello opensysview mcp scan").unwrap();
        let (client, service) = client().await;

        let submitted = call(
            &client,
            "file_scan",
            json!({"target": path.to_string_lossy()}),
        )
        .await;
        assert_eq!(submitted.is_error, Some(false));
        let submitted = submitted.structured_content.unwrap();
        let job_id = submitted["jobId"].as_str().expect("jobId").to_owned();
        assert_eq!(submitted["status"], "running");

        let status = call(
            &client,
            "job_status",
            json!({"jobId": job_id, "waitMs": 10000}),
        )
        .await;
        assert_eq!(status.is_error, Some(false));
        let status = status.structured_content.unwrap();
        assert_eq!(status["status"], "completed", "{status}");
        assert_eq!(status["result"]["format"], "generic");
        assert!(
            status["result"]["general"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );

        let missing = call(&client, "job_status", json!({"jobId": "job-missing"})).await;
        assert_eq!(missing.is_error, Some(true));

        let unlock = call(
            &client,
            "file_unlock",
            json!({"path": path.to_string_lossy()}),
        )
        .await;
        assert_eq!(unlock.is_error, Some(false));
        let unlock = unlock.structured_content.unwrap();
        assert!(unlock["jobId"].is_string());

        let _ = std::fs::remove_file(&path);
        drop(client);
        service.stop();
    }

    #[tokio::test]
    async fn coder_and_system_check_tools_work() {
        let (client, service) = client().await;

        let codepoints = call(
            &client,
            "codepoints_convert",
            json!({"text": "AB", "format": "0x", "width": 1}),
        )
        .await;
        assert_eq!(codepoints.is_error, Some(false));
        let codepoints = codepoints.structured_content.unwrap();
        assert_eq!(codepoints["rows"][3]["formatted"], "0x41 0x42");

        let math = call(
            &client,
            "math_eval",
            json!({"expr": "1+2", "size": "DWORD"}),
        )
        .await;
        assert_eq!(math.is_error, Some(false));
        assert_eq!(math.structured_content.unwrap()["result"]["Result"], "3");

        let crc = call(
            &client,
            "algorithms",
            json!({"algorithm": "CRC32", "data": "123456789"}),
        )
        .await;
        assert_eq!(crc.is_error, Some(false));
        assert_eq!(crc.structured_content.unwrap()["result"], "CBF43926");

        let asm = call(
            &client,
            "asm_assemble",
            json!({"code": "mov eax, 1", "arch": "x64"}),
        )
        .await;
        assert_eq!(asm.is_error, Some(false));
        assert_eq!(asm.structured_content.unwrap()["output"], "B801000000");

        let disasm = call(
            &client,
            "asm_disassemble",
            json!({"input": "B801000000", "arch": "x64"}),
        )
        .await;
        assert_eq!(disasm.is_error, Some(false));
        assert!(
            disasm.structured_content.unwrap()["assembly"]
                .as_str()
                .is_some_and(|text| text.contains("mov eax"))
        );

        let constants = call(&client, "constants_convert", json!({"input": "5"})).await;
        assert_eq!(constants.is_error, Some(false));
        let constants = constants.structured_content.unwrap();
        assert_eq!(constants["dos_error"], 5);
        assert_eq!(constants["ntstatus"], "0x00000005");
        assert_eq!(constants["hresult"], "0x80070005");

        let mask = call(
            &client,
            "access_mask",
            json!({"kind": "process", "mask": "0x1FFFFF"}),
        )
        .await;
        assert_eq!(mask.is_error, Some(false));
        assert!(
            mask.structured_content.unwrap()["rows"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );

        let ntstatus = call(
            &client,
            "ntstatus_lookup",
            json!({"query": "access", "limit": 5}),
        )
        .await;
        assert_eq!(ntstatus.is_error, Some(false));

        let catalog = call(&client, "system_check_catalog", json!({})).await;
        assert_eq!(catalog.is_error, Some(false));
        assert!(
            catalog.structured_content.unwrap()["groups"]
                .as_array()
                .is_some_and(|groups| !groups.is_empty())
        );

        drop(client);
        service.stop();
    }

    #[tokio::test]
    async fn raw_http_without_token_returns_401() {
        use std::io::{Read, Write};
        let service = crate::services::mcp::McpService::new();
        service
            .start(crate::services::mcp::McpStartConfig {
                addr: "127.0.0.1".into(),
                port: 0,
                token: "raw-secret".into(),
                allow_remote: false,
                allow_dangerous_writes: false,
                disabled_tools: Vec::new(),
            })
            .expect("start MCP service");
        let (addr, port) = wait_running_service(&service).await;
        let mut stream = std::net::TcpStream::connect((addr.as_str(), port)).expect("connect");
        let body = "{}";
        write!(
            stream,
            "POST /mcp HTTP/1.1\r\nHost: {addr}:{port}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("write request");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read response");
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("www-authenticate: bearer"),
            "{response}"
        );
        service.stop();
    }

    #[test]
    fn wildcard_bind_requires_explicit_remote_opt_in() {
        let service = crate::services::mcp::McpService::new();
        let error = service
            .start(crate::services::mcp::McpStartConfig {
                addr: "0.0.0.0".into(),
                port: 0,
                token: "wild-secret".into(),
                allow_remote: false,
                allow_dangerous_writes: false,
                disabled_tools: Vec::new(),
            })
            .expect_err("wildcard bind must require allow_remote");
        assert!(error.contains("mcp_allow_remote = true"), "{error}");
        assert_eq!(service.status(), crate::services::mcp::McpServiceStatus::Stopped);
    }

    #[tokio::test]
    async fn wildcard_bind_reports_concrete_endpoint_and_accepts_it_as_host() {
        use std::io::{Read, Write};
        let service = crate::services::mcp::McpService::new();
        service
            .start(crate::services::mcp::McpStartConfig {
                addr: "0.0.0.0".into(),
                port: 0,
                token: "wild-secret".into(),
                allow_remote: true,
                allow_dangerous_writes: false,
                disabled_tools: Vec::new(),
            })
            .expect("start wildcard MCP service");
        let (addr, port) = wait_running_service(&service).await;
        assert_ne!(addr, "0.0.0.0");
        assert_ne!(addr, "::");
        assert!(!addr.is_empty());
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let body = "{}";
        write!(
            stream,
            "POST /mcp HTTP/1.1\r\nHost: {addr}:{port}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("write request");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read response");
        assert!(
            response.starts_with("HTTP/1.1 401"),
            "Host header should pass validation and reach auth: {response}"
        );
        service.stop();
    }

    #[tokio::test]
    async fn feedback_fixes_file_read_and_process_list() {
        let (client, service) = client().await;

        let path = std::env::temp_dir().join(format!(
            "opensysview-mcp-file-read-{}.bin",
            std::process::id()
        ));
        let payload = vec![b'A'; 130 * 1024];
        std::fs::write(&path, &payload).unwrap();
        let read = call(
            &client,
            "file_read",
            json!({"path": path.to_string_lossy()}),
        )
        .await;
        assert_eq!(read.is_error, Some(false));
        let read = read.structured_content.unwrap();
        assert_eq!(read["size"], 130 * 1024);
        assert_eq!(read["truncated"], false);
        assert_eq!(read["eof"], true);
        assert_eq!(read["file_size"], 130 * 1024);
        let _ = std::fs::remove_file(&path);

        let pid = std::process::id().to_string();
        let list = call(&client, "process_list", json!({"filter": pid, "limit": 5})).await;
        assert_eq!(list.is_error, Some(false));
        let list = list.structured_content.unwrap();
        let own = list["processes"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["pid"] == pid.as_str()))
            .cloned();
        let own = own.unwrap_or_else(|| panic!("current process not found: {list}"));
        assert!(own.get("command_line").is_none());

        let list_with_cmd = call(
            &client,
            "process_list",
            json!({"filter": pid, "limit": 5, "include_command_line": true}),
        )
        .await;
        let list_with_cmd = list_with_cmd.structured_content.unwrap();
        let own_with_cmd = list_with_cmd["processes"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["pid"] == pid.as_str()))
            .cloned();
        assert!(
            own_with_cmd
                .and_then(|item| item.get("command_line").cloned())
                .is_some()
        );

        let traffic = call(
            &client,
            "traffic_history",
            json!({"mode": "process", "period_days": 1}),
        )
        .await;
        assert_eq!(traffic.is_error, Some(false));
        let traffic = traffic.structured_content.unwrap();
        assert_eq!(traffic["mode"], "process");
        assert_eq!(traffic["period_days"], 1);
        assert!(traffic["rows"].is_array());

        let collected = call(&client, "traffic_collect", json!({})).await;
        assert_eq!(collected.is_error, Some(false), "{collected:?}");
        let collected = collected.structured_content.unwrap();
        assert_eq!(collected["source"], "cache");
        assert!(collected["connection_count"].is_number());
        assert!(collected["processes"].is_array());
        assert!(collected["endpoints"].is_array());
        assert!(collected["total_upload"].is_number());
        assert!(collected["total_download"].is_number());
        assert!(collected["upload_rate"].is_number());
        assert!(collected["download_rate"].is_number());

        let tools = client.list_all_tools().await.expect("list tools");
        let flash = tools
            .iter()
            .find(|tool| tool.name.as_ref() == "window_flash")
            .expect("window_flash tool");
        let properties = &flash.input_schema["properties"];
        assert!(
            properties["mode"]["description"]
                .as_str()
                .is_some_and(|text| text.contains("border") && text.contains("default")),
            "{properties}"
        );
        assert!(
            properties["count"]["description"]
                .as_str()
                .is_some_and(|text| text.contains("default 3")),
            "{properties}"
        );

        drop(client);
        service.stop();
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn wildcard_bind_advertises_concrete_interface_address() {
        let interfaces = vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("fd00::10".parse().unwrap()),
        ];
        assert_eq!(
            advertised_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), &interfaces),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))
        );
        assert_eq!(
            advertised_addr(IpAddr::V6(Ipv6Addr::UNSPECIFIED), &interfaces),
            IpAddr::V6("fd00::10".parse().unwrap())
        );
        assert_eq!(
            host_authority(IpAddr::V6("fd00::10".parse().unwrap())),
            "[fd00::10]"
        );
        assert_eq!(
            advertised_addr(IpAddr::V6(Ipv6Addr::UNSPECIFIED), &[]),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            advertised_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), &interfaces),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn wildcard_remote_bind_allows_local_interfaces_and_hostname() {
        let interfaces = vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            IpAddr::V6("fd00::10".parse().unwrap()),
        ];
        let hosts = build_allowed_hosts(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            true,
            "0.0.0.0",
            &interfaces,
            Some("MyPC"),
        );
        for expected in [
            "localhost",
            "127.0.0.1",
            "::1",
            "192.168.1.20",
            "fd00::10",
            "MyPC",
        ] {
            assert!(
                hosts.iter().any(|host| host == expected),
                "missing {expected}: {hosts:?}"
            );
        }
        assert!(!hosts.iter().any(|host| host == "0.0.0.0"));
    }

    #[test]
    fn loopback_bind_keeps_loopback_only_host_allowlist() {
        let hosts = build_allowed_hosts(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            "127.0.0.1",
            &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))],
            Some("MyPC"),
        );
        assert_eq!(hosts, vec!["localhost", "127.0.0.1", "::1"]);
    }
}
