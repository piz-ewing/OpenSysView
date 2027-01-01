//! 内核、驱动、内核表、ETW 与 hosts 类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::kernel as api;
use crate::services::mcp::server::{McpServer, tool_result};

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
pub struct UnloadedDriversParams {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnloadedClearParams {
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelTableParams {
    pub table: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemHandlesParams {
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelActionParams {
    pub action: String,
    pub target: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DriverParams {
    pub driver: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DriverDispatchActionParams {
    pub driver: String,
    pub function_code: String,
    pub enabled: bool,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ThreadEthreadParams {
    pub pid: u32,
    pub tid: u32,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelMemoryReadParams {
    #[serde(default)]
    pub pid: Option<u32>,
    pub address: String,
    pub size: u64,
    #[serde(default)]
    pub physical: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelMemoryWriteParams {
    #[serde(default)]
    pub pid: Option<u32>,
    pub address: String,
    #[serde(default)]
    pub data_base64: Option<String>,
    #[serde(default)]
    pub data_hex: Option<String>,
    #[serde(default)]
    pub physical: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NdisParams {
    pub block_type: String,
    pub block_address: String,
    #[serde(default)]
    pub next_block: Option<String>,
    #[serde(default)]
    pub related_block_object: Option<String>,
    #[serde(default)]
    pub driver_path: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub interface_index: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IoctlParams {
    pub device: String,
    pub code: String,
    #[serde(default)]
    pub input_base64: Option<String>,
    #[serde(default)]
    pub input_hex: Option<String>,
    #[serde(default)]
    pub output_len: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DriverActionParams {
    pub action: String,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub inf_path: Option<String>,
    #[serde(default)]
    pub hardware_id: Option<String>,
    #[serde(default)]
    pub exe: Option<String>,
    #[serde(default)]
    pub args: Option<String>,
    #[serde(default)]
    pub driver_path: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotifyActionParams {
    pub action: String,
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub callback_type: Option<String>,
    #[serde(default)]
    pub cookie: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub object_name: Option<String>,
    #[serde(default)]
    pub filter_type: Option<String>,
    #[serde(default)]
    pub driver_path: Option<String>,
    #[serde(default)]
    pub driver_object: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub filter_object: Option<String>,
    #[serde(default)]
    pub timer_type: Option<String>,
    #[serde(default)]
    pub timer_object: Option<String>,
    #[serde(default)]
    pub dpc_object: Option<String>,
    #[serde(default)]
    pub hotkey: Option<String>,
    #[serde(default)]
    pub object_address: Option<String>,
    #[serde(default)]
    pub hotkey_id: Option<String>,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub callout_id: Option<String>,
    #[serde(default)]
    pub callout_object: Option<String>,
    #[serde(default)]
    pub block_type: Option<String>,
    #[serde(default)]
    pub block_address: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveGuiHookParams {
    pub kind: String,
    pub handle: String,
    #[serde(default)]
    pub hook_type: Option<String>,
    #[serde(default)]
    pub event_min: Option<String>,
    #[serde(default)]
    pub event_max: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub pid: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EtwRuleParams {
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub condition: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub logic: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EtwStartParams {
    pub categories: Vec<String>,
    #[serde(default)]
    pub rules: Vec<EtwRuleParams>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EtwEventsParams {
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForceDeleteParams {
    pub path: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelRuleSetParams {
    pub rules: Vec<crate::windows::kernel::rules::RuleSpec>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelMonitorStartParams {
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelMonitorPullParams {
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostsReadParams {
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostsWriteParams {
    #[serde(default)]
    pub path: Option<String>,
    pub content: String,
    #[serde(default)]
    pub backup_name: Option<String>,
}

#[tool_router(router = router_kernel, vis = "pub")]
impl McpServer {
    #[tool(description = "Get kernel/driver status")]
    async fn kernel_status(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("kernel_status", serde_json::json!({}), ct, |_| {
                    api::kernel_status()
                })
                .await,
        ))
    }

    #[tool(description = "List loaded kernel drivers as structured objects")]
    async fn driver_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("driver_list", audit, ct, move |_| {
                    api::driver_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List loaded drivers as raw rows")]
    async fn driver_rows(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("driver_rows", audit, ct, move |_| {
                    api::driver_rows(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "List unloaded driver cache entries (requires kernel driver)")]
    async fn unloaded_drivers_list(
        &self,
        Parameters(params): Parameters<UnloadedDriversParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("unloaded_drivers_list", audit, ct, move |_| {
                    api::unloaded_drivers_list(
                        params.source.as_deref(),
                        params.offset,
                        params.limit,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Clear an unloaded driver cache table (requires kernel driver)")]
    async fn unloaded_drivers_clear_cache(
        &self,
        Parameters(params): Parameters<UnloadedClearParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        Ok(tool_result(
            self.inner
                .run_tool("unloaded_drivers_clear_cache", audit, ct, move |_| {
                    if !inner.dangerous_writes_allowed() {
                        return Err(crate::application::mcp::error::ToolError::access_denied(
                            "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                        ));
                    }
                    api::unloaded_drivers_clear_cache(params.source.as_deref())
                })
                .await,
        ))
    }

    #[tool(
        description = "Read a kernel table (SSDT, callbacks, filters, WFP, etc.; requires kernel driver)"
    )]
    async fn kernel_table(
        &self,
        Parameters(params): Parameters<KernelTableParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_table", audit, ct, move |_| {
                    api::kernel_table(&params.table, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(
        description = "List system-wide handles with server-side paging (optional pid filter; requires kernel driver)"
    )]
    async fn kernel_system_handles(
        &self,
        Parameters(params): Parameters<SystemHandlesParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_system_handles", audit, ct, move |_| {
                    api::kernel_system_handles(params.pid, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Run a kernel action against a target (requires kernel driver)")]
    async fn kernel_action(
        &self,
        Parameters(params): Parameters<KernelActionParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        Ok(tool_result(
            self.inner
                .run_tool("kernel_action", audit, ct, move |_| {
                    if !inner.dangerous_writes_allowed() {
                        return Err(crate::application::mcp::error::ToolError::access_denied(
                            "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                        ));
                    }
                    api::kernel_action(&params.action, &params.target)
                })
                .await,
        ))
    }

    #[tool(description = "List devices of a driver (requires kernel driver)")]
    async fn kernel_driver_devices(
        &self,
        Parameters(params): Parameters<DriverParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_driver_devices", audit, ct, move |_| {
                    api::kernel_driver_devices(&params.driver)
                })
                .await,
        ))
    }

    #[tool(description = "List IO dispatch functions of a driver (requires kernel driver)")]
    async fn kernel_driver_dispatch(
        &self,
        Parameters(params): Parameters<DriverParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_driver_dispatch", audit, ct, move |_| {
                    api::kernel_driver_dispatch(&params.driver, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(
        description = "Enable or disable a driver IO dispatch function (requires kernel driver)"
    )]
    async fn kernel_driver_dispatch_action(
        &self,
        Parameters(params): Parameters<DriverDispatchActionParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        Ok(tool_result(
            self.inner
                .run_tool("kernel_driver_dispatch_action", audit, ct, move |_| {
                    if !inner.dangerous_writes_allowed() {
                        return Err(crate::application::mcp::error::ToolError::access_denied(
                            "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                        ));
                    }
                    api::kernel_driver_dispatch_action(
                        &params.driver,
                        &params.function_code,
                        params.enabled,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Get ETHREAD information for a thread (requires kernel driver)")]
    async fn kernel_thread_ethread(
        &self,
        Parameters(params): Parameters<ThreadEthreadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_thread_ethread", audit, ct, move |_| {
                    api::kernel_thread_ethread(params.pid, params.tid)
                })
                .await,
        ))
    }

    #[tool(
        description = "Read kernel, physical, or attached process memory (requires kernel driver)"
    )]
    async fn kernel_memory_read(
        &self,
        Parameters(params): Parameters<KernelMemoryReadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_memory_read", audit, ct, move |_| {
                    api::kernel_memory_read(
                        params.pid.unwrap_or(0),
                        &params.address,
                        params.size,
                        params.physical.unwrap_or(false),
                    )
                })
                .await,
        ))
    }

    #[tool(
        description = "Write kernel, physical, or attached process memory (requires kernel driver)"
    )]
    async fn kernel_memory_write(
        &self,
        Parameters(params): Parameters<KernelMemoryWriteParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        tool_result(
            self.inner
                .submit_job("kernel_memory_write", audit, move |_| {
                    if !inner.dangerous_writes_allowed() {
                        return Err(crate::application::mcp::error::ToolError::access_denied(
                            "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                        ));
                    }
                    api::kernel_memory_write(
                        params.pid.unwrap_or(0),
                        &params.address,
                        params.data_base64.as_deref(),
                        params.data_hex.as_deref(),
                        params.physical.unwrap_or(false),
                    )
                }),
        )
    }

    #[tool(description = "Read NDIS block properties (requires kernel driver)")]
    async fn kernel_ndis_properties(
        &self,
        Parameters(params): Parameters<NdisParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_ndis_properties", audit, ct, move |_| {
                    let fields =
                        crate::application::kernel::commands::NdisPropertiesFields {
                            block_type: params.block_type.clone(),
                            block_address: params.block_address.clone(),
                            next_block: params.next_block.clone().unwrap_or_default(),
                            related_block_object: params
                                .related_block_object
                                .clone()
                                .unwrap_or_default(),
                            driver_path: params.driver_path.clone().unwrap_or_default(),
                            status: params.status.clone().unwrap_or_default(),
                            interface_index: params
                                .interface_index
                                .clone()
                                .unwrap_or_default(),
                            name: params.name.clone().unwrap_or_default(),
                        };
                    api::kernel_ndis_properties(&fields)
                })
                .await,
        ))
    }

    #[tool(description = "Send an IOCTL to a device")]
    async fn ioctl(
        &self,
        Parameters(params): Parameters<IoctlParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("ioctl", audit, ct, move |_| {
                    api::ioctl(
                        &params.device,
                        &params.code,
                        params.input_base64.as_deref(),
                        params.input_hex.as_deref(),
                        params.output_len.unwrap_or(4096),
                    )
                })
                .await,
        ))
    }

    #[tool(
        description = "Control a driver: write_registry/delete_registry/load/unload/find_service_for_path/unload_by_path/delete_by_path/install_wdm/install_external"
    )]
    async fn driver_action(
        &self,
        Parameters(params): Parameters<DriverActionParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let action = params.action.clone();
        let mut fields = Map::new();
        let mut put = |key: &str, value: &Option<String>| {
            if let Some(value) = value {
                fields.insert(key.to_owned(), Value::String(value.clone()));
            }
        };
        put("service", &params.service);
        put("file_path", &params.file_path);
        put("path", &params.path);
        put("inf_path", &params.inf_path);
        put("hardware_id", &params.hardware_id);
        put("exe", &params.exe);
        put("args", &params.args);
        put("driver_path", &params.driver_path);
        tool_result(self.inner.submit_job("driver_action", audit, move |_| {
            api::driver_action(&action, &fields)
        }))
    }

    #[tool(
        description = "Modify or remove kernel callbacks/filters/minifilters/timers/hotkeys/WFP callouts (requires kernel driver)"
    )]
    async fn notify_action(
        &self,
        Parameters(params): Parameters<NotifyActionParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        tool_result(self.inner.submit_job("notify_action", audit, move |_| {
            if !inner.dangerous_writes_allowed() {
                return Err(crate::application::mcp::error::ToolError::access_denied(
                    "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                ));
            }
            let fields = crate::application::kernel::commands::NotifyActionFields {
                entry: params.entry.clone().unwrap_or_default(),
                callback_type: params.callback_type.clone().unwrap_or_default(),
                cookie: params.cookie.clone(),
                address: params.address.clone().unwrap_or_default(),
                object_name: params.object_name.clone().unwrap_or_default(),
                filter_type: params.filter_type.clone().unwrap_or_default(),
                driver_path: params.driver_path.clone().unwrap_or_default(),
                driver_object: params.driver_object.clone().unwrap_or_default(),
                name: params.name.clone().unwrap_or_default(),
                filter_object: params.filter_object.clone().unwrap_or_default(),
                timer_type: params.timer_type.clone().unwrap_or_default(),
                timer_object: params.timer_object.clone().unwrap_or_default(),
                dpc_object: params.dpc_object.clone().unwrap_or_default(),
                hotkey: params.hotkey.clone().unwrap_or_default(),
                object_address: params.object_address.clone().unwrap_or_default(),
                hotkey_id: params.hotkey_id.clone().unwrap_or_default(),
                handle: params.handle.clone().unwrap_or_default(),
                callout_id: params.callout_id.clone().unwrap_or_default(),
                callout_object: params.callout_object.clone().unwrap_or_default(),
                block_type: params.block_type.clone().unwrap_or_default(),
                block_address: params.block_address.clone().unwrap_or_default(),
            };
            api::notify_action(&params.action, &fields)
        }))
    }

    #[tool(
        description = "Remove a GUI hook (kind: message/event/window_timer; requires kernel driver)"
    )]
    async fn remove_gui_hook(
        &self,
        Parameters(params): Parameters<RemoveGuiHookParams>,
    ) -> CallToolResult {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        tool_result(self.inner.submit_job("remove_gui_hook", audit, move |_| {
            if !inner.dangerous_writes_allowed() {
                return Err(crate::application::mcp::error::ToolError::access_denied(
                    "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                ));
            }
            let fields = crate::application::kernel::commands::GuiHookFields {
                handle: params.handle.clone(),
                hook_type: params.hook_type.clone().unwrap_or_default(),
                event_min: params.event_min.clone().unwrap_or_default(),
                event_max: params.event_max.clone().unwrap_or_default(),
                address: params.address.clone().unwrap_or_default(),
                module: params.module.clone().unwrap_or_default(),
                pid: params.pid.clone().unwrap_or_default(),
                thread_id: params.thread_id.clone().unwrap_or_default(),
            };
            api::remove_gui_hook(&params.kind, &fields)
        }))
    }

    #[tool(
        description = "Start ETW kernel monitor (categories: process/file/registry/network; admin required)"
    )]
    async fn etw_start(
        &self,
        Parameters(params): Parameters<EtwStartParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let mut categories = [false; 4];
        for category in &params.categories {
            match category.trim().to_ascii_lowercase().as_str() {
                "process" => categories[0] = true,
                "file" => categories[1] = true,
                "registry" => categories[2] = true,
                "network" => categories[3] = true,
                other => {
                    return Err(ErrorData::invalid_params(
                        format!("unknown ETW category: {other}"),
                        None,
                    ));
                }
            }
        }
        let rules: Vec<Map<String, Value>> = params
            .rules
            .iter()
            .map(|rule| {
                let mut object = Map::new();
                object.insert("field".into(), Value::String(rule.field.clone()));
                object.insert("condition".into(), Value::String(rule.condition.clone()));
                object.insert("value".into(), Value::String(rule.value.clone()));
                object.insert("action".into(), Value::String(rule.action.clone()));
                object.insert("logic".into(), Value::String(rule.logic.clone()));
                object
            })
            .collect();
        Ok(tool_result(
            self.inner
                .run_tool("etw_start", audit, ct, move |_| {
                    api::etw_start(categories, &rules)
                })
                .await,
        ))
    }

    #[tool(description = "Stop the active ETW kernel monitor")]
    async fn etw_stop(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("etw_stop", serde_json::json!({}), ct, |_| api::etw_stop())
                .await,
        ))
    }

    #[tool(description = "Drain buffered events from the active ETW kernel monitor")]
    async fn etw_events(
        &self,
        Parameters(params): Parameters<EtwEventsParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("etw_events", audit, ct, move |_| {
                    api::etw_events(params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Force delete a file or directory path (requires MCP dangerous-writes enabled)")]
    async fn kernel_force_delete_file(
        &self,
        Parameters(params): Parameters<ForceDeleteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let inner = self.inner.clone();
        Ok(tool_result(
            self.inner
                .run_tool("kernel_force_delete_file", audit, ct, move |_| {
                    if !inner.dangerous_writes_allowed() {
                        return Err(crate::application::mcp::error::ToolError::access_denied(
                            "dangerous writes are disabled; enable Settings -> MCP -> Allow dangerous write operations",
                        ));
                    }
                    api::kernel_force_delete_file(&params.path)
                })
                .await,
        ))
    }

    #[tool(description = "Get R0 rule engine and kernel event monitor status")]
    async fn kernel_rule_status(
        &self,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("kernel_rule_status", serde_json::json!({}), ct, |_| {
                    api::kernel_rule_status()
                })
                .await,
        ))
    }

    #[tool(description = "Atomically replace the R0 rule snapshot (requires kernel driver)")]
    async fn kernel_rule_set(
        &self,
        Parameters(params): Parameters<KernelRuleSetParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_rule_set", audit, ct, move |_| {
                    api::kernel_rule_set(&params.rules)
                })
                .await,
        ))
    }

    #[tool(description = "Start the R0 kernel event monitor (domains: file/process/image/registry/handle)")]
    async fn kernel_monitor_start(
        &self,
        Parameters(params): Parameters<KernelMonitorStartParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let mut flags = 0u32;
        if params.domains.is_empty() {
            flags = opensysview_proto::monitor_flags::ALL;
        } else {
            for domain in &params.domains {
                match domain.trim().to_ascii_lowercase().as_str() {
                    "file" => flags |= opensysview_proto::monitor_flags::FILE,
                    "process" => flags |= opensysview_proto::monitor_flags::PROCESS,
                    "image" => flags |= opensysview_proto::monitor_flags::IMAGE,
                    "registry" => flags |= opensysview_proto::monitor_flags::REGISTRY,
                    "handle" => flags |= opensysview_proto::monitor_flags::HANDLE,
                    "network" => flags |= opensysview_proto::monitor_flags::NETWORK,
                    other => {
                        return Err(ErrorData::invalid_params(
                            format!("unknown monitor domain: {other}"),
                            None,
                        ));
                    }
                }
            }
        }
        Ok(tool_result(
            self.inner
                .run_tool("kernel_monitor_start", audit, ct, move |_| {
                    api::kernel_monitor_start(flags)
                })
                .await,
        ))
    }

    #[tool(description = "Stop the R0 kernel event monitor")]
    async fn kernel_monitor_stop(
        &self,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("kernel_monitor_stop", serde_json::json!({}), ct, |_| {
                    api::kernel_monitor_stop()
                })
                .await,
        ))
    }

    #[tool(description = "Pull buffered events from the R0 kernel event monitor")]
    async fn kernel_monitor_pull(
        &self,
        Parameters(params): Parameters<KernelMonitorPullParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("kernel_monitor_pull", audit, ct, move |_| {
                    api::kernel_monitor_pull(params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Read the hosts file")]
    async fn hosts_read(
        &self,
        Parameters(params): Parameters<HostsReadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("hosts_read", audit, ct, move |_| {
                    api::hosts_read(params.path.as_deref())
                })
                .await,
        ))
    }

    #[tool(description = "Write the hosts file")]
    async fn hosts_write(
        &self,
        Parameters(params): Parameters<HostsWriteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("hosts_write", audit, ct, move |_| {
                    api::hosts_write(
                        params.path.as_deref(),
                        &params.content,
                        params.backup_name.as_deref(),
                    )
                })
                .await,
        ))
    }
}
