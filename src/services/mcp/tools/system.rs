//! 系统信息与诊断类 MCP 工具。

use rmcp::{ErrorData, handler::server::wrapper::Parameters, schemars, tool, tool_router};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::system as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemLogsParams {
    pub kind: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventLogQueryParams {
    pub channel: String,
    #[serde(default)]
    pub query: Option<String>,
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
pub struct PrefetchReadParams {
    pub path: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemCheckSelectionParams {
    pub category: String,
    pub items: Vec<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemCheckCollectParams {
    #[serde(default)]
    pub groups: Option<Vec<SystemCheckSelectionParams>>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemCheckExportParams {
    #[serde(default)]
    pub groups: Option<Vec<SystemCheckSelectionParams>>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

fn selection(
    groups: Option<Vec<SystemCheckSelectionParams>>,
) -> Option<Vec<(String, Vec<String>)>> {
    groups.map(|groups| {
        groups
            .into_iter()
            .map(|group| (group.category, group.items))
            .collect()
    })
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficHistoryParams {
    #[serde(default)]
    #[schemars(description = "Aggregate by \"process\" (default) or \"endpoint\".")]
    pub mode: Option<String>,
    #[serde(default)]
    #[schemars(description = "Number of days ending today (default 7, max 90).")]
    pub period_days: Option<u32>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[tool_router(router = router_system, vis = "pub")]
impl McpServer {
    #[tool(description = "Get OpenSysView, system, memory, kernel and MCP service status")]
    async fn system_status(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let mcp = self.inner.status_json(self.visible_tool_count());
        Ok(tool_result(
            self.inner
                .run_tool("system_status", serde_json::json!({}), ct, move |_| {
                    api::system_status(mcp)
                })
                .await,
        ))
    }

    #[tool(description = "Get WMI hardware overview text")]
    async fn hardware_info(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("hardware_info", serde_json::json!({}), ct, |_| {
                    api::hardware_info()
                })
                .await,
        ))
    }

    #[tool(description = "List disk drives")]
    async fn disk_info(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("disk_info", serde_json::json!({}), ct, |_| api::disk_info())
                .await,
        ))
    }

    #[tool(description = "List logical volumes")]
    async fn volume_info(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("volume_info", serde_json::json!({}), ct, |_| {
                    api::volume_info()
                })
                .await,
        ))
    }

    #[tool(description = "List disk partitions")]
    async fn partition_info(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("partition_info", serde_json::json!({}), ct, |_| {
                    api::partition_info()
                })
                .await,
        ))
    }

    #[tool(description = "Read system event logs: bsod, system, security, or program")]
    async fn system_logs(
        &self,
        Parameters(params): Parameters<SystemLogsParams>,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("system_logs", audit, ct, move |_| {
                    api::system_logs(&params.kind, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Query a Windows event log channel with an XPath query")]
    async fn event_log_query(
        &self,
        Parameters(params): Parameters<EventLogQueryParams>,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("event_log_query", audit, ct, move |_| {
                    let query = params.query.unwrap_or_default();
                    api::event_log_query(&params.channel, &query, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List Windows Prefetch entries")]
    async fn prefetch_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("prefetch_list", audit, ct, move |_| {
                    api::prefetch_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Parse a Windows Prefetch file")]
    async fn prefetch_read(
        &self,
        Parameters(params): Parameters<PrefetchReadParams>,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("prefetch_read", audit, ct, move |_| {
                    api::prefetch_read(&params.path)
                })
                .await,
        ))
    }

    #[tool(description = "Check GitHub latest release for updates")]
    async fn update_check(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("update_check", serde_json::json!({}), ct, |_| {
                    api::update_check()
                })
                .await,
        ))
    }

    #[tool(description = "List system check groups and items with default selection")]
    async fn system_check_catalog(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("system_check_catalog", serde_json::json!({}), ct, |_| {
                    api::system_check_catalog()
                })
                .await,
        ))
    }

    #[tool(description = "Collect selected system check groups/items as an async job")]
    async fn system_check_collect(
        &self,
        Parameters(params): Parameters<SystemCheckCollectParams>,
    ) -> rmcp::model::CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let selected = selection(params.groups);
        tool_result(
            self.inner
                .submit_job("system_check_collect", audit, move |cancel| {
                    api::system_check_collect(selected.as_deref(), &cancel)
                }),
        )
    }

    #[tool(description = "Collect system checks and write a text/json/html report as an async job")]
    async fn system_check_export(
        &self,
        Parameters(params): Parameters<SystemCheckExportParams>,
    ) -> rmcp::model::CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let selected = selection(params.groups);
        tool_result(
            self.inner
                .submit_job("system_check_export", audit, move |cancel| {
                    api::system_check_export(
                        selected.as_deref(),
                        params.format.as_deref(),
                        params.path.as_deref(),
                        &cancel,
                    )
                }),
        )
    }

    #[tool(description = "List history of system check reports on the desktop")]
    async fn scan_report_history(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("scan_report_history", audit, ct, move |_| {
                    api::scan_report_history(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(
        description = "Read traffic history from traffic_stats.json, aggregated by process or endpoint"
    )]
    async fn traffic_history(
        &self,
        Parameters(params): Parameters<TrafficHistoryParams>,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("traffic_history", audit, ct, move |_| {
                    api::traffic_history(
                        params.mode.as_deref(),
                        params.period_days,
                        params.offset,
                        params.limit,
                    )
                })
                .await,
        ))
    }

    #[tool(
        description = "Read traffic statistics (total upload/download by process and endpoint, plus cached rates) from the process sampler cache without extra sampling"
    )]
    async fn traffic_collect(
        &self,
        ct: CancellationToken,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("traffic_collect", serde_json::json!({}), ct, |_| {
                    api::traffic_collect()
                })
                .await,
        ))
    }
}
