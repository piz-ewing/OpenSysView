//! 进程句柄操作类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::handles as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandleParams {
    pub pid: u32,
    pub handle: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandleAccessParams {
    pub pid: u32,
    pub handle: String,
    pub access: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandleReadParams {
    pub pid: u32,
    pub handle: String,
    #[serde(default)]
    pub max_bytes: Option<u64>,
    #[serde(default)]
    pub encoding: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandleReleaseParams {
    #[serde(default)]
    pub handle: Option<String>,
}

#[tool_router(router = router_handles, vis = "pub")]
impl McpServer {
    #[tool(
        description = "Release a handle previously duplicated by handle_duplicate, or all kept duplicated handles when handle is omitted"
    )]
    async fn handle_release(
        &self,
        Parameters(params): Parameters<HandleReleaseParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("handle_release", audit, ct, move |_| {
                    api::handle_release(params.handle.as_deref())
                })
                .await,
        ))
    }

    #[tool(description = "Close a handle in another process")]
    async fn handle_close(
        &self,
        Parameters(params): Parameters<HandleParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("handle_close", audit, ct, move |_| {
                    api::handle_close(params.pid, &params.handle)
                })
                .await,
        ))
    }

    #[tool(
        description = "Duplicate a remote handle into OpenSysView and keep it alive; returns the duplicated value"
    )]
    async fn handle_duplicate(
        &self,
        Parameters(params): Parameters<HandleParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("handle_duplicate", audit, ct, move |_| {
                    api::handle_duplicate(params.pid, &params.handle)
                })
                .await,
        ))
    }

    #[tool(description = "Change access mask of a handle in another process")]
    async fn handle_set_access(
        &self,
        Parameters(params): Parameters<HandleAccessParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("handle_set_access", audit, ct, move |_| {
                    api::handle_set_access(params.pid, &params.handle, &params.access)
                })
                .await,
        ))
    }

    #[tool(description = "Read the file behind a file handle in another process")]
    async fn handle_read_file(
        &self,
        Parameters(params): Parameters<HandleReadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("handle_read_file", audit, ct, move |_| {
                    api::handle_read_file(
                        params.pid,
                        &params.handle,
                        params.max_bytes,
                        params.encoding.as_deref(),
                    )
                })
                .await,
        ))
    }
}
