//! 网络、路由、防火墙、WFP、SPI 与端口扫描类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::network as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetConnectionsParams {
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageParams {
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TcpCloseParams {
    pub local: String,
    pub remote: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteParams {
    pub destination: String,
    pub mask: String,
    pub gateway: String,
    pub interface_index: u32,
    pub metric: u32,
    #[serde(default)]
    pub persistent: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleSaveParams {
    #[serde(default)]
    pub original_name: Option<String>,
    pub name: String,
    pub direction: String,
    pub action: String,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub local_ports: Option<String>,
    #[serde(default)]
    pub remote_ports: Option<String>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub profiles: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameParams {
    pub name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WfpFilterDeleteParams {
    pub filter_id: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WfpAccessParams {
    pub path: String,
    pub block: bool,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallToggleParams {
    pub enabled: bool,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpiActionParams {
    pub action: String,
    #[serde(default)]
    pub is_64: Option<bool>,
    #[serde(default)]
    pub id: Option<u32>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PortScanParams {
    pub targets: String,
    pub ports: String,
    #[serde(default)]
    pub threads: Option<u32>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub resolve_hostname: Option<bool>,
    #[serde(default)]
    pub probe_alive: Option<bool>,
    #[serde(default)]
    pub group_by_ip: Option<bool>,
}

#[tool_router(router = router_network, vis = "pub")]
impl McpServer {
    #[tool(description = "List TCP/UDP endpoints with owning PID and process path")]
    async fn net_connections(
        &self,
        Parameters(params): Parameters<NetConnectionsParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("net_connections", audit, ct, move |_| {
                    api::net_connections(params.search.as_deref(), params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List local network adapter addresses and /24 subnets")]
    async fn net_interfaces(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("net_interfaces", serde_json::json!({}), ct, |_| {
                    api::net_interfaces()
                })
                .await,
        ))
    }

    #[tool(description = "Close a TCP connection by local and remote endpoint")]
    async fn tcp_close(
        &self,
        Parameters(params): Parameters<TcpCloseParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("tcp_close", audit, ct, move |_| {
                    api::tcp_close(&params.local, &params.remote)
                })
                .await,
        ))
    }

    #[tool(description = "List IPv4 route interfaces")]
    async fn route_interfaces(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("route_interfaces", serde_json::json!({}), ct, |_| {
                    api::route_interfaces()
                })
                .await,
        ))
    }

    #[tool(description = "List IPv4 routing table entries")]
    async fn route_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("route_list", audit, ct, move |_| {
                    api::route_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Add an IPv4 route")]
    async fn route_add(
        &self,
        Parameters(params): Parameters<RouteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("route_add", audit, ct, move |_| {
                    api::route_add(
                        &params.destination,
                        &params.mask,
                        &params.gateway,
                        params.interface_index,
                        params.metric,
                        params.persistent.unwrap_or(false),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Delete an IPv4 route")]
    async fn route_delete(
        &self,
        Parameters(params): Parameters<RouteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("route_delete", audit, ct, move |_| {
                    api::route_delete(
                        &params.destination,
                        &params.mask,
                        &params.gateway,
                        params.interface_index,
                        params.metric,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "List Windows Firewall rules and firewall state")]
    async fn firewall_rules_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("firewall_rules_list", audit, ct, move |_| {
                    api::firewall_rules_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Enable or disable Windows Firewall for all profiles")]
    async fn firewall_toggle(
        &self,
        Parameters(params): Parameters<FirewallToggleParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("firewall_toggle", audit, ct, move |_| {
                    api::firewall_toggle(params.enabled)
                })
                .await,
        ))
    }

    #[tool(description = "Create or update a Windows Firewall rule")]
    async fn firewall_rule_save(
        &self,
        Parameters(params): Parameters<FirewallRuleSaveParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("firewall_rule_save", audit, ct, move |_| {
                    api::firewall_rule_save(
                        params.original_name.as_deref(),
                        &params.name,
                        &params.direction,
                        &params.action,
                        params.protocol.as_deref().unwrap_or(""),
                        params.local_ports.as_deref().unwrap_or(""),
                        params.remote_ports.as_deref().unwrap_or(""),
                        params.program.as_deref().unwrap_or(""),
                        params.profiles.as_deref().unwrap_or(""),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Delete a Windows Firewall rule by name")]
    async fn firewall_rule_delete(
        &self,
        Parameters(params): Parameters<NameParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("firewall_rule_delete", audit, ct, move |_| {
                    api::firewall_rule_delete(&params.name)
                })
                .await,
        ))
    }

    #[tool(description = "List WFP filters")]
    async fn wfp_filters_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("wfp_filters_list", audit, ct, move |_| {
                    api::wfp_filters_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Delete a WFP filter by id")]
    async fn wfp_filter_delete(
        &self,
        Parameters(params): Parameters<WfpFilterDeleteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("wfp_filter_delete", audit, ct, move |_| {
                    api::wfp_filter_delete(&params.filter_id)
                })
                .await,
        ))
    }

    #[tool(description = "Restore all WFP network blocks")]
    async fn wfp_clear_blocks(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("wfp_clear_blocks", serde_json::json!({}), ct, |_| {
                    api::wfp_clear_blocks()
                })
                .await,
        ))
    }

    #[tool(description = "Block or restore network access for an executable path via WFP")]
    async fn wfp_network_access(
        &self,
        Parameters(params): Parameters<WfpAccessParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("wfp_network_access", audit, ct, move |_| {
                    api::wfp_network_access(&params.path, params.block)
                })
                .await,
        ))
    }

    #[tool(description = "List Winsock SPI entries")]
    async fn spi_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("spi_list", audit, ct, move |_| {
                    api::spi_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Manipulate Winsock SPI entries: remove/backup_all/restore_all")]
    async fn spi_action(
        &self,
        Parameters(params): Parameters<SpiActionParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        Ok(tool_result(
            self.inner
                .run_tool("spi_action", audit, ct, move |_| {
                    if !inner.dangerous_writes_allowed() {
                        return Err(crate::application::mcp::error::ToolError::access_denied(
                            "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                        ));
                    }
                    api::spi_action(&params.action, params.is_64, params.id)
                })
                .await,
        ))
    }

    #[tool(description = "Scan TCP ports on targets as an async job")]
    async fn port_scan(&self, Parameters(params): Parameters<PortScanParams>) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("port_scan", audit, move |cancel| {
            api::port_scan(
                &params.targets,
                &params.ports,
                params.threads,
                params.timeout_ms,
                params.resolve_hostname.unwrap_or(true),
                params.probe_alive.unwrap_or(true),
                params.group_by_ip.unwrap_or(true),
                &cancel,
            )
        }))
    }
}
