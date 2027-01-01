//! 进程、线程与模块类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::process as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessListParams {
    #[serde(default)]
    #[schemars(
        description = "Case-insensitive substring filter matching process name, PID, or path."
    )]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    #[schemars(
        description = "Include full command lines in results and match filter against them too (default false)."
    )]
    pub include_command_line: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessTreeParams {
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    #[schemars(description = "Include full command lines in process objects (default false).")]
    pub include_command_line: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessVerifySignaturesParams {
    #[serde(default)]
    #[schemars(
        description = "Process IDs to verify; omit or pass an empty list to verify all processes."
    )]
    pub pids: Vec<u32>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessDetailsParams {
    pub pid: u32,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PidPageParams {
    pub pid: u32,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PidParams {
    pub pid: u32,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TidParams {
    pub tid: u32,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessPrivilegeParams {
    pub pid: u32,
    pub name: String,
    pub action: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessEnvSetParams {
    pub pid: u32,
    #[serde(default)]
    pub original_name: Option<String>,
    #[serde(default)]
    pub new_name: Option<String>,
    #[serde(default)]
    pub new_value: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessIntegrityParams {
    pub pid: u32,
    pub rid: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleUnloadParams {
    pub pid: u32,
    pub base: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InjectDllParams {
    pub pid: u32,
    pub dll: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessDumpParams {
    pub pid: u32,
    pub path: String,
    #[serde(default)]
    pub full: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleDumpParams {
    pub pid: u32,
    pub base: String,
    pub path: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ThreadStackParams {
    pub pid: u32,
    pub tid: u32,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModSearchParams {
    pub kind: u32,
    pub keyword: String,
    #[serde(default)]
    pub workers: Option<u32>,
}

#[tool_router(router = router_process, vis = "pub")]
impl McpServer {
    #[tool(
        description = "List running processes; filter matches name/PID/path (not command line unless include_command_line=true)"
    )]
    async fn process_list(
        &self,
        Parameters(params): Parameters<ProcessListParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_list", audit, ct, move |_| {
                    api::process_list(
                        params.filter.as_deref(),
                        params.offset,
                        params.limit,
                        params.include_command_line.unwrap_or(false),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Get running processes as a parent/child tree")]
    async fn process_tree(
        &self,
        Parameters(params): Parameters<ProcessTreeParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_tree", audit, ct, move |_| {
                    api::process_tree(params.limit, params.include_command_line.unwrap_or(false))
                })
                .await,
        ))
    }

    #[tool(
        description = "Verify Authenticode signatures for processes by PID, or for all processes when pids is empty"
    )]
    async fn process_verify_signatures(
        &self,
        Parameters(params): Parameters<ProcessVerifySignaturesParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_verify_signatures", audit, ct, move |_| {
                    api::process_signature_verify(&params.pids)
                })
                .await,
        ))
    }

    #[tool(
        description = "Query process details by scope: BASIC/MODULES/THREADS/SECURITY/ENV/WINDOWS/KCB/PEB/PROTECTION/NETWORK or ALL"
    )]
    async fn process_details(
        &self,
        Parameters(params): Parameters<ProcessDetailsParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_details", audit, ct, move |_| {
                    api::process_details(
                        params.pid,
                        params.scopes.as_deref(),
                        params.offset,
                        params.limit,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "List handles of a process as an async job")]
    async fn process_handles(
        &self,
        Parameters(params): Parameters<PidPageParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("process_handles", audit, move |_| {
            api::process_handles(params.pid, params.offset, params.limit)
        }))
    }

    #[tool(description = "List virtual memory regions of a process")]
    async fn process_memory_regions(
        &self,
        Parameters(params): Parameters<PidPageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_memory_regions", audit, ct, move |_| {
                    api::process_memory_regions(params.pid, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List virtual address descriptors (VADs) of a process")]
    async fn process_vad(
        &self,
        Parameters(params): Parameters<PidPageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_vad", audit, ct, move |_| {
                    api::process_vad(params.pid, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Get kernel callback (KCB) entries for a process as an async job")]
    async fn process_kcb_symbols(
        &self,
        Parameters(params): Parameters<PidParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("process_kcb_symbols", audit, move |_| {
                    api::process_kcb_symbols(params.pid)
                }),
        )
    }

    #[tool(description = "Get thread stack for a process thread as an async job")]
    async fn process_thread_stack_symbols(
        &self,
        Parameters(params): Parameters<ThreadStackParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("process_thread_stack_symbols", audit, move |_| {
                    api::process_thread_stack_symbols(params.pid, params.tid)
                }),
        )
    }

    #[tool(description = "Terminate a process")]
    async fn process_terminate(
        &self,
        Parameters(params): Parameters<PidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_terminate", audit, ct, move |_| {
                    api::process_terminate(params.pid)
                })
                .await,
        ))
    }

    #[tool(description = "Restart a process")]
    async fn process_restart(
        &self,
        Parameters(params): Parameters<PidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_restart", audit, ct, move |_| {
                    api::process_restart(params.pid)
                })
                .await,
        ))
    }

    #[tool(description = "Suspend all threads of a process")]
    async fn process_suspend(
        &self,
        Parameters(params): Parameters<PidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_suspend", audit, ct, move |_| {
                    api::process_suspend(params.pid)
                })
                .await,
        ))
    }

    #[tool(description = "Resume all threads of a process")]
    async fn process_resume(
        &self,
        Parameters(params): Parameters<PidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_resume", audit, ct, move |_| {
                    api::process_resume(params.pid)
                })
                .await,
        ))
    }

    #[tool(description = "Suspend a thread")]
    async fn thread_suspend(
        &self,
        Parameters(params): Parameters<TidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("thread_suspend", audit, ct, move |_| {
                    api::thread_suspend(params.tid)
                })
                .await,
        ))
    }

    #[tool(description = "Resume a thread")]
    async fn thread_resume(
        &self,
        Parameters(params): Parameters<TidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("thread_resume", audit, ct, move |_| {
                    api::thread_resume(params.tid)
                })
                .await,
        ))
    }

    #[tool(description = "Terminate a thread")]
    async fn thread_terminate(
        &self,
        Parameters(params): Parameters<TidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("thread_terminate", audit, ct, move |_| {
                    api::thread_terminate(params.tid)
                })
                .await,
        ))
    }

    #[tool(description = "Enable, disable, or remove a privilege on a process token")]
    async fn process_privilege_set(
        &self,
        Parameters(params): Parameters<ProcessPrivilegeParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_privilege_set", audit, ct, move |_| {
                    api::process_privilege_set(params.pid, &params.name, &params.action)
                })
                .await,
        ))
    }

    #[tool(description = "Edit or delete an environment variable in a running process")]
    async fn process_env_set(
        &self,
        Parameters(params): Parameters<ProcessEnvSetParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_env_set", audit, ct, move |_| {
                    api::process_env_set(
                        params.pid,
                        params.original_name.as_deref(),
                        params.new_name.as_deref(),
                        params.new_value.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(
        description = "Set process integrity level: untrusted/low/medium/medium_plus/high/system/protected or numeric RID"
    )]
    async fn process_set_integrity(
        &self,
        Parameters(params): Parameters<ProcessIntegrityParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("process_set_integrity", audit, ct, move |_| {
                    api::process_set_integrity(params.pid, &params.rid)
                })
                .await,
        ))
    }

    #[tool(description = "Unload a module from a process as an async job")]
    async fn process_module_unload(
        &self,
        Parameters(params): Parameters<ModuleUnloadParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("process_module_unload", audit, move |_| {
                    api::process_module_unload(params.pid, &params.base)
                }),
        )
    }

    #[tool(description = "Inject a DLL into a process as an async job")]
    async fn process_inject_dll(
        &self,
        Parameters(params): Parameters<InjectDllParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("process_inject_dll", audit, move |_| {
                    api::process_inject_dll(params.pid, &params.dll)
                }),
        )
    }

    #[tool(description = "Create a minidump of a process as an async job")]
    async fn process_dump(
        &self,
        Parameters(params): Parameters<ProcessDumpParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(self.inner.submit_job("process_dump", audit, move |_| {
            api::process_dump(params.pid, params.full.unwrap_or(false), &params.path)
        }))
    }

    #[tool(description = "Dump a loaded module PE image to disk as an async job")]
    async fn process_module_dump_pe(
        &self,
        Parameters(params): Parameters<ModuleDumpParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        tool_result(
            self.inner
                .submit_job("process_module_dump_pe", audit, move |_| {
                    api::process_module_dump_pe(params.pid, &params.base, &params.path)
                }),
        )
    }

    #[tool(
        description = "Search modules and handles across processes as an async job (kind 0=both,1=modules,2=handles)"
    )]
    async fn mod_search(&self, Parameters(params): Parameters<ModSearchParams>) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let workers = params.workers.unwrap_or(16).clamp(1, 64) as usize;
        tool_result(self.inner.submit_job("mod_search", audit, move |cancel| {
            api::mod_search(params.kind as usize, &params.keyword, workers, &cancel)
        }))
    }
}
