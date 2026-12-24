//! 内存类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::memory as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryReadParams {
    pub pid: u32,
    pub address: String,
    pub size: u64,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryWriteParams {
    pub pid: u32,
    pub address: String,
    #[serde(default)]
    pub data_base64: Option<String>,
    #[serde(default)]
    pub data_hex: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryProtectParams {
    pub pid: u32,
    pub address: String,
    pub size: u64,
    pub new_protect: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemorySearchParams {
    pub query: String,
    #[serde(default)]
    pub search_type: Option<u32>,
    #[serde(default)]
    pub wildcard: Option<bool>,
    #[serde(default)]
    pub match_case: Option<bool>,
    #[serde(default)]
    pub threads: Option<u32>,
    #[serde(default)]
    pub max_results: Option<u32>,
    #[serde(default)]
    pub range_start: Option<String>,
    #[serde(default)]
    pub range_end: Option<String>,
    #[serde(default)]
    pub pids: Option<Vec<u32>>,
    #[serde(default)]
    pub all_processes: Option<bool>,
    #[serde(default)]
    pub kernel_start: Option<String>,
    #[serde(default)]
    pub kernel_end: Option<String>,
}

#[tool_router(router = router_memory, vis = "pub")]
impl McpServer {
    #[tool(description = "Get system memory statistics")]
    async fn memory_stats(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("memory_stats", serde_json::json!({}), ct, |_| {
                    api::memory_stats()
                })
                .await,
        ))
    }

    #[tool(description = "Get the virtual address space layout tree")]
    async fn memory_layout(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("memory_layout", serde_json::json!({}), ct, |_| {
                    api::memory_layout()
                })
                .await,
        ))
    }

    #[tool(description = "Read process memory (max 1 MiB); returns base64 and hex")]
    async fn memory_read(
        &self,
        Parameters(params): Parameters<MemoryReadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("memory_read", audit, ct, move |_| {
                    api::memory_read(params.pid, &params.address, params.size)
                })
                .await,
        ))
    }

    #[tool(description = "Write process memory as an async job; provide data_base64 or data_hex")]
    async fn memory_write(
        &self,
        Parameters(params): Parameters<MemoryWriteParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("memory_write", audit, move |_| {
            api::memory_write(
                params.pid,
                &params.address,
                params.data_base64.as_deref(),
                params.data_hex.as_deref(),
            )
        }))
    }

    #[tool(description = "Change memory protection of a process region")]
    async fn memory_protect(
        &self,
        Parameters(params): Parameters<MemoryProtectParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("memory_protect", audit, ct, move |_| {
                    api::memory_protect(
                        params.pid,
                        &params.address,
                        params.size,
                        &params.new_protect,
                    )
                })
                .await,
        ))
    }

    #[tool(
        description = "Search memory as an async job; search_type 0=UTF-8, 1=hex bytes, 2=UTF-16LE"
    )]
    async fn memory_search(
        &self,
        Parameters(params): Parameters<MemorySearchParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("memory_search", audit, move |cancel| {
                    api::memory_search(
                        &params.query,
                        params.search_type.unwrap_or(0) as usize,
                        params.wildcard.unwrap_or(false),
                        params.match_case.unwrap_or(false),
                        params.threads.unwrap_or(16) as usize,
                        params.max_results.unwrap_or(10_000) as usize,
                        params.range_start.as_deref(),
                        params.range_end.as_deref(),
                        params.pids.as_deref(),
                        params.all_processes.unwrap_or(false),
                        params.kernel_start.as_deref(),
                        params.kernel_end.as_deref(),
                        &cancel,
                    )
                }),
        )
    }
}
