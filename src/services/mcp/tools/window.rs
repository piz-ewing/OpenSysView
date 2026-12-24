//! 窗口、桌面、Atom 与 Shell 类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::window as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowListParams {
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HwndParams {
    pub hwnd: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowOpParams {
    pub hwnd: String,
    pub action: String,
    #[serde(default)]
    pub visible: Option<bool>,
    #[serde(default)]
    pub topmost: Option<bool>,
    #[serde(default)]
    pub saved_x: Option<i32>,
    #[serde(default)]
    pub saved_y: Option<i32>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub style: Option<String>,
    #[serde(default)]
    pub exstyle: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowFlashParams {
    pub hwnd: String,
    #[serde(default)]
    #[schemars(
        description = "Flash mode: \"border\" (default; pulsing outline around the window) or \"taskbar\" (FlashWindowEx taskbar button)."
    )]
    pub mode: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "Number of flash cycles, 1-20 (default 3). Applied to both border and taskbar modes."
    )]
    pub count: Option<u32>,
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
pub struct AtomAddParams {
    pub name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AtomDeleteParams {
    pub atom: u16,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClipboardParams {
    pub text: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvGetParams {
    pub name: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvSetParams {
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenTargetParams {
    pub target: String,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PidParams {
    pub pid: u32,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToggleParams {
    pub enabled: bool,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchToolParams {
    pub name: String,
    pub repo_dir: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotepadParams {
    pub pid: u32,
    pub content: String,
}

#[tool_router(router = router_window, vis = "pub")]
impl McpServer {
    #[tool(description = "List top-level and child windows")]
    async fn window_list(
        &self,
        Parameters(params): Parameters<WindowListParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("window_list", audit, ct, move |_| {
                    api::window_list(
                        params.pid,
                        params.search.as_deref(),
                        params.offset,
                        params.limit,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Get detailed information for a window handle")]
    async fn window_info(
        &self,
        Parameters(params): Parameters<HwndParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("window_info", audit, ct, move |_| {
                    api::window_info(&params.hwnd)
                })
                .await,
        ))
    }

    #[tool(description = "Get the PID owning a window handle")]
    async fn window_process_id(
        &self,
        Parameters(params): Parameters<HwndParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("window_process_id", audit, ct, move |_| {
                    api::window_process_id(&params.hwnd)
                })
                .await,
        ))
    }

    #[tool(
        description = "Operate a window: show/close/activate/freeze/minimize/maximize/restore/set_topmost/move_offscreen/move_onscreen/apply"
    )]
    async fn window_op(
        &self,
        Parameters(params): Parameters<WindowOpParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("window_op", audit, ct, move |_| {
                    api::window_op(
                        &params.hwnd,
                        &params.action,
                        params.visible,
                        params.topmost,
                        params.saved_x,
                        params.saved_y,
                        params.title.as_deref(),
                        params.style.as_deref(),
                        params.exstyle.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(
        description = "Flash a window border or taskbar button; mode=\"border\" (default) or \"taskbar\", count=1-20 (default 3)"
    )]
    async fn window_flash(
        &self,
        Parameters(params): Parameters<WindowFlashParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        let mode = params.mode.clone().unwrap_or_else(|| "border".into());
        Ok(tool_result(
            self.inner
                .run_tool("window_flash", audit, ct, move |_| {
                    api::window_flash(&params.hwnd, &mode, params.count)
                })
                .await,
        ))
    }

    #[tool(description = "List global atoms")]
    async fn atom_list(
        &self,
        Parameters(params): Parameters<PageParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("atom_list", audit, ct, move |_| {
                    api::atom_list(params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Add a global atom")]
    async fn atom_add(
        &self,
        Parameters(params): Parameters<AtomAddParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("atom_add", audit, ct, move |_| api::atom_add(&params.name))
                .await,
        ))
    }

    #[tool(description = "Delete a global atom")]
    async fn atom_delete(
        &self,
        Parameters(params): Parameters<AtomDeleteParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("atom_delete", audit, ct, move |_| {
                    api::atom_delete(params.atom)
                })
                .await,
        ))
    }

    #[tool(description = "Set clipboard text")]
    async fn clipboard_set_text(
        &self,
        Parameters(params): Parameters<ClipboardParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("clipboard_set_text", audit, ct, move |_| {
                    api::clipboard_set_text(&params.text)
                })
                .await,
        ))
    }

    #[tool(description = "Read an environment variable of the current process")]
    async fn env_get(
        &self,
        Parameters(params): Parameters<EnvGetParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("env_get", audit, ct, move |_| api::env_get(&params.name))
                .await,
        ))
    }

    #[tool(description = "Set or delete an environment variable")]
    async fn env_set(
        &self,
        Parameters(params): Parameters<EnvSetParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("env_set", audit, ct, move |_| {
                    api::env_set(&params.name, params.value.as_deref())
                })
                .await,
        ))
    }

    #[tool(description = "Flush the Windows DNS resolver cache")]
    async fn flush_dns(&self, ct: CancellationToken) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(
            self.inner
                .run_tool("flush_dns", serde_json::json!({}), ct, |_| api::flush_dns())
                .await,
        ))
    }

    #[tool(
        description = "Open a URL/folder/file in Explorer, Properties, System console, Registry Editor, cmd prompt, or text editor"
    )]
    async fn open_target(
        &self,
        Parameters(params): Parameters<OpenTargetParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("open_target", audit, ct, move |_| {
                    api::open_target(&params.target, params.value.as_deref())
                })
                .await,
        ))
    }

    #[tool(description = "Launch a new OpenSysView instance as the user of the given process")]
    async fn run_as_user(
        &self,
        Parameters(params): Parameters<PidParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("run_as_user", audit, ct, move |_| {
                    api::run_as_user(params.pid)
                })
                .await,
        ))
    }

    #[tool(description = "Enable or disable OpenSysView autostart")]
    async fn set_autostart(
        &self,
        Parameters(params): Parameters<ToggleParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("set_autostart", audit, ct, move |_| {
                    api::set_autostart(params.enabled)
                })
                .await,
        ))
    }

    #[tool(description = "Enable or disable Explorer context menu integration")]
    async fn set_context_menu(
        &self,
        Parameters(params): Parameters<ToggleParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("set_context_menu", audit, ct, move |_| {
                    api::set_context_menu(params.enabled)
                })
                .await,
        ))
    }

    #[tool(description = "Launch a tool from the local tool repository")]
    async fn launch_tool(
        &self,
        Parameters(params): Parameters<LaunchToolParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("launch_tool", audit, ct, move |_| {
                    api::launch_tool(Some(&params.name), &params.repo_dir)
                })
                .await,
        ))
    }

    #[tool(description = "Write text to a temp file and open it in the text editor")]
    async fn open_text_in_notepad(
        &self,
        Parameters(params): Parameters<NotepadParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("open_text_in_notepad", audit, ct, move |_| {
                    api::open_text_in_notepad(params.pid, &params.content)
                })
                .await,
        ))
    }
}
