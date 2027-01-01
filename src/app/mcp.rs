//! App 的 MCP 服务控制方法。

use crate::application::error::AppError;
use crate::services::config::{ensure_mcp_token, generate_mcp_token};
use crate::services::mcp::{McpServiceStatus, McpStartConfig};

impl super::App {
    pub(crate) fn start_mcp_service(&mut self, override_port: Option<u16>) -> Result<(), AppError> {
        let generated = ensure_mcp_token(&mut self.settings).map_err(AppError::backend_other)?;
        if generated {
            self.save_config();
        }
        let port = match override_port {
            Some(port) => port,
            None => self
                .settings
                .mcp_port
                .trim()
                .parse::<u16>()
                .map_err(|_| AppError::backend_other("invalid MCP port in settings"))?,
        };
        if port == 0 {
            return Err(AppError::backend_other(
                "MCP port must be between 1 and 65535",
            ));
        }
        let config = McpStartConfig {
            addr: self.settings.mcp_addr.trim().to_owned(),
            port,
            token: self.settings.mcp_token.clone(),
            allow_remote: self.settings.mcp_allow_remote,
            allow_dangerous_writes: self.settings.mcp_allow_dangerous_writes,
            disabled_tools: self.settings.mcp_disabled_tools.clone(),
        };
        self.mcp_service
            .start(config)
            .map_err(AppError::backend_other)
    }

    pub(crate) fn stop_mcp_service(&mut self) {
        self.mcp_service.stop();
    }

    pub(crate) fn set_mcp_dangerous_writes(&mut self, enabled: bool) -> Result<(), AppError> {
        // Application-layer MCP policy only; the kernel exposes mechanisms.
        self.settings.mcp_allow_dangerous_writes = enabled;
        self.mcp_service.set_allow_dangerous_writes(enabled);
        self.save_config();
        Ok(())
    }

    pub(crate) fn regenerate_mcp_token(&mut self) -> Result<String, AppError> {
        let token = generate_mcp_token().map_err(AppError::backend_other)?;
        self.settings.mcp_token = token.clone();
        self.mcp_service.set_token(&token);
        self.save_config();
        Ok(token)
    }

    pub(crate) fn mcp_status(&self) -> McpServiceStatus {
        self.mcp_service.status()
    }

    pub(crate) fn maybe_auto_start_mcp(&mut self) {
        if self.mcp_auto_attempted {
            return;
        }
        self.mcp_auto_attempted = true;
        if self.settings.mcp_auto {
            match self.start_mcp_service(None) {
                Ok(()) => log::info!(
                    "MCP service auto started on http://{}:{}/mcp",
                    self.settings.mcp_addr.trim(),
                    self.settings.mcp_port.trim()
                ),
                Err(error) => log::warn!("MCP auto start failed: {error}"),
            }
        }
    }
}
