//! 服务、任务、启动项、劫持项与 Defender/更新暂停类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::security as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchPageParams {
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
pub struct ServiceActionParams {
    pub action: String,
    pub name: String,
    #[serde(default)]
    pub start_type: Option<u32>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskActionParams {
    pub action: String,
    pub path: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdParams {
    pub id: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathParams {
    pub path: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DefenderActionParams {
    pub action: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePauseParams {
    pub enabled: bool,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
}

#[tool_router(router = router_security, vis = "pub")]
impl McpServer {
    #[tool(description = "List Windows services")]
    async fn services_list(
        &self,
        Parameters(params): Parameters<SearchPageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("services_list", audit, ct, move |_| {
                    api::services_list(params.search.as_deref(), params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Control a Windows service: start/stop/restart/set_start_type/delete")]
    async fn service_action(
        &self,
        Parameters(params): Parameters<ServiceActionParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("service_action", audit, ct, move |_| {
                    api::service_action(&params.action, &params.name, params.start_type)
                })
                .await,
        ))
    }

    #[tool(description = "List scheduled tasks")]
    async fn tasks_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("tasks_list", audit, ct, move |_| {
                    api::tasks_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Control a scheduled task: run/stop/restart/set_enabled/delete")]
    async fn task_action(
        &self,
        Parameters(params): Parameters<TaskActionParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("task_action", audit, ct, move |_| {
                    api::task_action(&params.action, &params.path, params.enabled)
                })
                .await,
        ))
    }

    #[tool(description = "List startup items as a tree")]
    async fn startup_tree(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("startup_tree", serde_json::json!({}), ct, |_| {
                    api::startup_tree()
                })
                .await,
        ))
    }

    #[tool(description = "Delete a startup item by id")]
    async fn startup_delete(
        &self,
        Parameters(params): Parameters<IdParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("startup_delete", audit, ct, move |_| {
                    api::startup_delete(&params.id)
                })
                .await,
        ))
    }

    #[tool(description = "Locate the registry or file target of a startup item")]
    async fn startup_locate(
        &self,
        Parameters(params): Parameters<IdParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("startup_locate", audit, ct, move |_| {
                    api::startup_locate(&params.id)
                })
                .await,
        ))
    }

    #[tool(description = "List hijack items (IFEO/AppPath etc.) as a tree")]
    async fn hijack_tree(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("hijack_tree", serde_json::json!({}), ct, |_| {
                    api::hijack_tree()
                })
                .await,
        ))
    }

    #[tool(description = "Delete a hijack item by id")]
    async fn hijack_delete(
        &self,
        Parameters(params): Parameters<IdParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("hijack_delete", audit, ct, move |_| {
                    api::hijack_delete(&params.id)
                })
                .await,
        ))
    }

    #[tool(description = "List antivirus products registered with SecurityCenter2")]
    async fn antivirus_products(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("antivirus_products", audit, ct, move |_| {
                    api::antivirus_products(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List Defender exclusions")]
    async fn defender_exclusions(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("defender_exclusions", audit, ct, move |_| {
                    api::defender_exclusions(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Add a Defender exclusion path")]
    async fn defender_exclusion_add(
        &self,
        Parameters(params): Parameters<PathParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("defender_exclusion_add", audit, ct, move |_| {
                    api::defender_exclusion_add(&params.path)
                })
                .await,
        ))
    }

    #[tool(description = "Remove a Defender exclusion path")]
    async fn defender_exclusion_remove(
        &self,
        Parameters(params): Parameters<PathParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("defender_exclusion_remove", audit, ct, move |_| {
                    api::defender_exclusion_remove(&params.path)
                })
                .await,
        ))
    }

    #[tool(
        description = "Control Microsoft Defender: realtime/temp_disable/temp_enable/permanent_disable/restore"
    )]
    async fn defender_action(
        &self,
        Parameters(params): Parameters<DefenderActionParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("defender_action", audit, move |_| {
            api::defender_action(&params.action, params.enabled)
        }))
    }

    #[tool(description = "Query Defender policy backup state")]
    async fn defender_status(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("defender_status", serde_json::json!({}), ct, |_| {
                    api::defender_status()
                })
                .await,
        ))
    }

    #[tool(description = "List Windows Update pause status rows")]
    async fn update_pause_rows(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("update_pause_rows", audit, ct, move |_| {
                    api::update_pause_rows(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Enable or disable Windows Update pause")]
    async fn update_pause_set(
        &self,
        Parameters(params): Parameters<UpdatePauseParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("update_pause_set", audit, ct, move |_| {
                    api::update_pause_set(
                        params.enabled,
                        params.start.as_deref().unwrap_or(""),
                        params.end.as_deref().unwrap_or(""),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Query Hyper-V/virtualization status")]
    async fn hyperv_status(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("hyperv_status", serde_json::json!({}), ct, |_| {
                    api::hyperv_status()
                })
                .await,
        ))
    }
}
