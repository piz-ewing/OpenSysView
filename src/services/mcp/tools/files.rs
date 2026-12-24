//! 文件、PE/扫描、签名、占用与命名节类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::files as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathPageParams {
    pub path: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathParams {
    pub path: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileReadParams {
    pub path: String,
    #[serde(default)]
    pub offset: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub encoding: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileWriteParams {
    pub path: String,
    #[serde(default)]
    pub data_base64: Option<String>,
    #[serde(default)]
    pub data_hex: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub overwrite: Option<bool>,
    #[serde(default)]
    pub create: Option<bool>,
    #[serde(default)]
    pub append: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileCreateParams {
    pub path: String,
    #[serde(default)]
    pub content: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileDeleteParams {
    pub path: String,
    #[serde(default)]
    pub permanent: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileMkdirParams {
    pub parent: String,
    pub name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileRenameParams {
    pub path: String,
    pub new_name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileCopyParams {
    pub source: String,
    pub destination_dir: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileAccessParams {
    pub path: String,
    pub deny: bool,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileAttributesParams {
    pub path: String,
    pub enable: bool,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PendingRemoveParams {
    pub index: usize,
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
pub struct FileScanParams {
    pub target: String,
    #[serde(default)]
    pub tables: Option<Vec<String>>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileScanStringsParams {
    pub target: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifySignaturesParams {
    pub paths: Vec<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceDeleteParams {
    pub path: String,
    pub kind: String,
    pub name: String,
    pub language: u16,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModifyIconParams {
    pub path: String,
    pub ico_path: String,
    pub group: String,
    pub language: u16,
    #[serde(default)]
    pub icons: Vec<(u16, u16)>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SectionReadParams {
    pub path: String,
    pub offset: String,
    pub size: u64,
    #[serde(default)]
    pub encoding: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SectionWriteParams {
    pub path: String,
    pub offset: String,
    #[serde(default)]
    pub data_base64: Option<String>,
    #[serde(default)]
    pub data_hex: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SectionDumpParams {
    pub path: String,
    pub size: u64,
    pub destination: String,
}

#[tool_router(router = router_files, vis = "pub")]
impl McpServer {
    #[tool(description = "List a directory")]
    async fn file_list(
        &self,
        Parameters(params): Parameters<PathPageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_list", audit, ct, move |_| {
                    api::file_list(&params.path, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Get file or directory metadata")]
    async fn file_stat(
        &self,
        Parameters(params): Parameters<PathParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_stat", audit, ct, move |_| {
                    api::file_stat(&params.path)
                })
                .await,
        ))
    }

    #[tool(
        description = "Read file bytes up to 512 KiB by default; reports truncated/next_offset and returns base64 by default (encoding: base64|hex|both)"
    )]
    async fn file_read(
        &self,
        Parameters(params): Parameters<FileReadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_read", audit, ct, move |_| {
                    api::file_read(
                        &params.path,
                        params.offset.as_deref(),
                        params.size,
                        params.encoding.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Write or append file data from base64, hex, or UTF-8 text")]
    async fn file_write(&self, Parameters(params): Parameters<FileWriteParams>) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("file_write", audit, move |_| {
            api::file_write(
                &params.path,
                params.data_base64.as_deref(),
                params.data_hex.as_deref(),
                params.text.as_deref(),
                params.overwrite.unwrap_or(false),
                params.create.unwrap_or(true),
                params.append.unwrap_or(false),
            )
        }))
    }

    #[tool(description = "Create a new file with optional text content")]
    async fn file_create(
        &self,
        Parameters(params): Parameters<FileCreateParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_create", audit, ct, move |_| {
                    api::file_create(&params.path, params.content.as_deref())
                })
                .await,
        ))
    }

    #[tool(description = "Delete a file or directory (permanent=false uses recycle bin)")]
    async fn file_delete(
        &self,
        Parameters(params): Parameters<FileDeleteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_delete", audit, ct, move |_| {
                    api::file_delete(&params.path, params.permanent.unwrap_or(false))
                })
                .await,
        ))
    }

    #[tool(description = "Create a directory under a parent path")]
    async fn file_mkdir(
        &self,
        Parameters(params): Parameters<FileMkdirParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_mkdir", audit, ct, move |_| {
                    api::file_mkdir(&params.parent, &params.name)
                })
                .await,
        ))
    }

    #[tool(
        description = "Remove an empty or non-empty directory (permanent=false uses recycle bin)"
    )]
    async fn file_rmdir(
        &self,
        Parameters(params): Parameters<FileDeleteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_rmdir", audit, ct, move |_| {
                    api::file_rmdir(&params.path, params.permanent.unwrap_or(false))
                })
                .await,
        ))
    }

    #[tool(description = "Rename a file or directory in place")]
    async fn file_rename(
        &self,
        Parameters(params): Parameters<FileRenameParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_rename", audit, ct, move |_| {
                    api::file_rename(&params.path, &params.new_name)
                })
                .await,
        ))
    }

    #[tool(description = "Copy a file or directory to another directory")]
    async fn file_copy(
        &self,
        Parameters(params): Parameters<FileCopyParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_copy", audit, ct, move |_| {
                    api::file_copy(&params.source, &params.destination_dir)
                })
                .await,
        ))
    }

    #[tool(description = "Add or remove a deny-access ACE for Everyone on a file or directory")]
    async fn file_set_access(
        &self,
        Parameters(params): Parameters<FileAccessParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_set_access", audit, ct, move |_| {
                    api::file_set_access(&params.path, params.deny)
                })
                .await,
        ))
    }

    #[tool(description = "Set or clear read-only, hidden and system attributes on a path")]
    async fn file_set_attributes(
        &self,
        Parameters(params): Parameters<FileAttributesParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_set_attributes", audit, ct, move |_| {
                    api::file_set_attributes(&params.path, params.enable)
                })
                .await,
        ))
    }

    #[tool(description = "List pending file operations after reboot")]
    async fn pending_operation_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("pending_operation_list", audit, ct, move |_| {
                    api::pending_operations(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Remove a pending file operation by index")]
    async fn pending_operation_remove(
        &self,
        Parameters(params): Parameters<PendingRemoveParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("pending_operation_remove", audit, ct, move |_| {
                    api::pending_operation_remove(params.index)
                })
                .await,
        ))
    }

    #[tool(description = "Clear all pending file operations")]
    async fn pending_operation_clear(
        &self,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("pending_operation_clear", serde_json::json!({}), ct, |_| {
                    api::pending_operation_clear()
                })
                .await,
        ))
    }

    #[tool(description = "Find processes and handles occupying a file as an async job")]
    async fn file_handles(&self, Parameters(params): Parameters<PathParams>) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("file_handles", audit, move |_| {
            api::file_handles(&params.path)
        }))
    }

    #[tool(description = "Close handles held by other processes on a file as an async job")]
    async fn file_unlock(&self, Parameters(params): Parameters<PathParams>) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("file_unlock", audit, move |_| {
            api::file_unlock(&params.path)
        }))
    }

    #[tool(
        description = "Scan a file or mem://pid:base:size memory image as an async job; returns format, general info and table catalog"
    )]
    async fn file_scan(&self, Parameters(params): Parameters<FileScanParams>) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("file_scan", audit, move |cancel| {
            api::file_scan(
                &params.target,
                params.tables.as_deref(),
                params.offset,
                params.limit,
                &cancel,
            )
        }))
    }

    #[tool(description = "Extract strings from a file or mem:// target as an async job")]
    async fn file_scan_strings(
        &self,
        Parameters(params): Parameters<FileScanStringsParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("file_scan_strings", audit, move |cancel| {
                    api::file_scan_strings(&params.target, params.offset, params.limit, &cancel)
                }),
        )
    }

    #[tool(description = "Verify Authenticode signatures of one or more files")]
    async fn file_signature_verify(
        &self,
        Parameters(params): Parameters<VerifySignaturesParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("file_signature_verify", audit, ct, move |_| {
                    api::file_signature_verify(&params.paths)
                })
                .await,
        ))
    }

    #[tool(description = "Delete a PE resource entry")]
    async fn pe_resource_delete(
        &self,
        Parameters(params): Parameters<ResourceDeleteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("pe_resource_delete", audit, ct, move |_| {
                    api::resource_delete(&params.path, &params.kind, &params.name, params.language)
                })
                .await,
        ))
    }

    #[tool(description = "Replace an executable icon group with an .ico file as an async job")]
    async fn pe_modify_icon(
        &self,
        Parameters(params): Parameters<ModifyIconParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("pe_modify_icon", audit, move |_| {
            api::modify_pe_icon(
                &params.path,
                &params.ico_path,
                &params.group,
                params.language,
                &params.icons,
            )
        }))
    }

    #[tool(description = "Read bytes from a named section object (max 1 MiB)")]
    async fn section_read(
        &self,
        Parameters(params): Parameters<SectionReadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("section_read", audit, ct, move |_| {
                    api::section_read(
                        &params.path,
                        &params.offset,
                        params.size,
                        params.encoding.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Write bytes to a named section object")]
    async fn section_write(
        &self,
        Parameters(params): Parameters<SectionWriteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("section_write", audit, ct, move |_| {
                    api::section_write(
                        &params.path,
                        &params.offset,
                        params.data_base64.as_deref(),
                        params.data_hex.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Dump a named section object to a file as an async job")]
    async fn section_dump(
        &self,
        Parameters(params): Parameters<SectionDumpParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("section_dump", audit, move |_| {
            api::section_dump(&params.path, params.size, &params.destination)
        }))
    }

    #[tool(description = "List kernel object types")]
    async fn object_types(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("object_types", audit, ct, move |_| {
                    api::object_types(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List section objects")]
    async fn memory_sections(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("memory_sections", audit, ct, move |_| {
                    api::memory_sections(params.offset, params.limit)
                })
                .await,
        ))
    }
}
