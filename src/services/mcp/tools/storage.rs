//! 注册表、清理器与工具仓库类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::storage as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryPageParams {
    pub path: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryReadParams {
    pub key_path: String,
    pub name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryCreateParams {
    pub parent: String,
    pub name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistrySetParams {
    pub key_path: String,
    pub name: String,
    pub kind: String,
    pub data: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryRenameKeyParams {
    pub parent: String,
    pub old_name: String,
    pub new_name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryRenameValueParams {
    pub key_path: String,
    pub old_name: String,
    pub new_name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyPathParams {
    pub key_path: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyValueParams {
    pub key_path: String,
    pub name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CleanerParams {
    #[serde(default)]
    pub include_custom: Option<bool>,
    #[serde(default)]
    pub include_builtin: Option<bool>,
    #[serde(default)]
    pub custom_paths: Option<String>,
    #[serde(default)]
    pub custom_exts: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CleanerCleanParams {
    #[serde(default)]
    pub include_custom: Option<bool>,
    #[serde(default)]
    pub include_builtin: Option<bool>,
    #[serde(default)]
    pub custom_paths: Option<String>,
    #[serde(default)]
    pub custom_exts: Option<String>,
    #[serde(default)]
    pub indices: Option<Vec<usize>>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolRepoListParams {
    pub repo_dir: String,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolRepoUpdateParams {
    pub repo_dir: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolDownloadParams {
    pub repo_url: String,
    pub repo_dir: String,
    pub uri: String,
}

#[tool_router(router = router_storage, vis = "pub")]
impl McpServer {
    #[tool(description = "List registry subkeys")]
    async fn registry_list_subkeys(
        &self,
        Parameters(params): Parameters<RegistryPageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_list_subkeys", audit, ct, move |_| {
                    api::registry_list_subkeys(&params.path, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List registry values under a key")]
    async fn registry_list_values(
        &self,
        Parameters(params): Parameters<RegistryPageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_list_values", audit, ct, move |_| {
                    api::registry_list_values(&params.path, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Read a registry value with type and editable text")]
    async fn registry_read_value(
        &self,
        Parameters(params): Parameters<RegistryReadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_read_value", audit, ct, move |_| {
                    api::registry_read_value(&params.key_path, &params.name)
                })
                .await,
        ))
    }

    #[tool(description = "Create a registry key")]
    async fn registry_create_key(
        &self,
        Parameters(params): Parameters<RegistryCreateParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_create_key", audit, ct, move |_| {
                    api::registry_create_key(&params.parent, &params.name)
                })
                .await,
        ))
    }

    #[tool(
        description = "Set a registry value; kind accepts REG_SZ/REG_DWORD/REG_QWORD/REG_BINARY/REG_MULTI_SZ/REG_EXPAND_SZ or numeric"
    )]
    async fn registry_set_value(
        &self,
        Parameters(params): Parameters<RegistrySetParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_set_value", audit, ct, move |_| {
                    api::registry_set_value(
                        &params.key_path,
                        &params.name,
                        &params.kind,
                        &params.data,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Rename a registry key")]
    async fn registry_rename_key(
        &self,
        Parameters(params): Parameters<RegistryRenameKeyParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_rename_key", audit, ct, move |_| {
                    api::registry_rename_key(&params.parent, &params.old_name, &params.new_name)
                })
                .await,
        ))
    }

    #[tool(description = "Rename a registry value")]
    async fn registry_rename_value(
        &self,
        Parameters(params): Parameters<RegistryRenameValueParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_rename_value", audit, ct, move |_| {
                    api::registry_rename_value(&params.key_path, &params.old_name, &params.new_name)
                })
                .await,
        ))
    }

    #[tool(description = "Delete a registry key tree")]
    async fn registry_delete_key(
        &self,
        Parameters(params): Parameters<KeyPathParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_delete_key", audit, ct, move |_| {
                    api::registry_delete_key(&params.key_path)
                })
                .await,
        ))
    }

    #[tool(description = "Delete a registry value")]
    async fn registry_delete_value(
        &self,
        Parameters(params): Parameters<KeyValueParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("registry_delete_value", audit, ct, move |_| {
                    api::registry_delete_value(&params.key_path, &params.name)
                })
                .await,
        ))
    }

    #[tool(description = "Scan junk files as an async job")]
    async fn cleaner_scan(&self, Parameters(params): Parameters<CleanerParams>) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let include_custom = params.include_custom.unwrap_or(false);
        let include_builtin = params.include_builtin.unwrap_or(true);
        let custom_paths = params.custom_paths.unwrap_or_default();
        let custom_exts = params.custom_exts.unwrap_or_default();
        tool_result(self.inner.submit_job("cleaner_scan", audit, move |cancel| {
            api::cleaner_scan(
                include_custom,
                include_builtin,
                &custom_paths,
                &custom_exts,
                &cancel,
            )
        }))
    }

    #[tool(
        description = "Clean junk files as an async job; indices refer to cleaner_scan clusters"
    )]
    async fn cleaner_clean(
        &self,
        Parameters(params): Parameters<CleanerCleanParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let include_custom = params.include_custom.unwrap_or(false);
        let include_builtin = params.include_builtin.unwrap_or(true);
        let custom_paths = params.custom_paths.unwrap_or_default();
        let custom_exts = params.custom_exts.unwrap_or_default();
        tool_result(
            self.inner
                .submit_job("cleaner_clean", audit, move |cancel| {
                    api::cleaner_clean(
                        include_custom,
                        include_builtin,
                        &custom_paths,
                        &custom_exts,
                        params.indices.as_deref(),
                        &cancel,
                    )
                }),
        )
    }

    #[tool(description = "List tools in the local or embedded tool repository")]
    async fn tool_repo_list(
        &self,
        Parameters(params): Parameters<ToolRepoListParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("tool_repo_list", audit, ct, move |_| {
                    api::tool_repo_list(
                        &params.repo_dir,
                        params.search.as_deref(),
                        params.offset,
                        params.limit,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Update the local tool repository manifest as an async job")]
    async fn tool_repo_update(
        &self,
        Parameters(params): Parameters<ToolRepoUpdateParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("tool_repo_update", audit, move |cancel| {
                    api::tool_repo_update(&params.repo_dir, &cancel)
                }),
        )
    }

    #[tool(description = "Download and extract a tool package as an async job")]
    async fn tool_download(
        &self,
        Parameters(params): Parameters<ToolDownloadParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("tool_download", audit, move |cancel| {
                    api::tool_download(&params.repo_url, &params.repo_dir, &params.uri, &cancel)
                }),
        )
    }
}
