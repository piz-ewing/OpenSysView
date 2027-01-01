//! 网络/路由/防火墙操作请求编排。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub struct CloseTcpConnectionRequest {
    pub local: String,
    pub remote: String,
    pub origin: Option<UiOrigin>,
}

impl CloseTcpConnectionRequest {
    pub fn new(local: impl Into<String>, remote: impl Into<String>) -> Self {
        Self {
            local: local.into(),
            remote: remote.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for CloseTcpConnectionRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.local.trim().is_empty() {
            return Err(ValidationError::MissingField {
                field: "local_endpoint",
            });
        }
        if self.remote.trim().is_empty() {
            return Err(ValidationError::MissingField {
                field: "remote_endpoint",
            });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::network::network::close_tcp_connection(
            self.local.trim(),
            self.remote.trim(),
        )?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct RouteDeleteRequest {
    pub destination: String,
    pub mask: String,
    pub gateway: String,
    pub interface_index: u32,
    pub metric: u32,
    pub origin: Option<UiOrigin>,
}

impl RouteDeleteRequest {
    pub fn new(
        destination: impl Into<String>,
        mask: impl Into<String>,
        gateway: impl Into<String>,
        interface_index: u32,
        metric: u32,
    ) -> Self {
        Self {
            destination: destination.into(),
            mask: mask.into(),
            gateway: gateway.into(),
            interface_index,
            metric,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for RouteDeleteRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.destination.trim().is_empty() {
            return Err(ValidationError::MissingField {
                field: "destination",
            });
        }
        if self.interface_index == 0 {
            return Err(ValidationError::OutOfRange {
                field: "interface_index",
            });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::network::network::delete_route(
            self.destination.trim(),
            self.mask.trim(),
            self.gateway.trim(),
            self.interface_index,
            self.metric,
        )?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct RouteAddRequest {
    pub destination: String,
    pub mask: String,
    pub gateway: String,
    pub interface_index: u32,
    pub metric: u32,
    pub persistent: bool,
    pub origin: Option<UiOrigin>,
}

impl RouteAddRequest {
    pub fn new(
        destination: impl Into<String>,
        mask: impl Into<String>,
        gateway: impl Into<String>,
        interface_index: u32,
        metric: u32,
        persistent: bool,
    ) -> Self {
        Self {
            destination: destination.into(),
            mask: mask.into(),
            gateway: gateway.into(),
            interface_index,
            metric,
            persistent,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for RouteAddRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.destination.trim().is_empty() {
            return Err(ValidationError::MissingField {
                field: "destination",
            });
        }
        if self.interface_index == 0 {
            return Err(ValidationError::OutOfRange {
                field: "interface_index",
            });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::network::network::add_route(
            self.destination.trim(),
            self.mask.trim(),
            self.gateway.trim(),
            self.interface_index,
            self.metric,
            self.persistent,
        )?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct FirewallRuleDeleteRequest {
    pub name: String,
    pub origin: Option<UiOrigin>,
}

impl FirewallRuleDeleteRequest {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for FirewallRuleDeleteRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.name.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "rule_name" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::network::network::delete_firewall_rule(self.name.trim())?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FirewallToggleRequest {
    pub enabled: bool,
    pub origin: Option<UiOrigin>,
}

impl FirewallToggleRequest {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for FirewallToggleRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::network::network::set_firewall_enabled(self.enabled)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct FirewallRuleSaveRequest {
    pub original_name: Option<String>,
    pub name: String,
    pub direction: String,
    pub action: String,
    pub protocol: String,
    pub local_ports: String,
    pub remote_ports: String,
    pub program: String,
    pub profiles: String,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for FirewallRuleSaveRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.name.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "rule_name" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::network::network::save_firewall_rule(
            crate::windows::network::network::FirewallRuleInput {
                original_name: self.original_name.as_deref(),
                name: &self.name,
                direction: &self.direction,
                action: &self.action,
                protocol: &self.protocol,
                local_ports: &self.local_ports,
                remote_ports: &self.remote_ports,
                program: &self.program,
                profiles: &self.profiles,
            },
        )?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct Tcp4ConnectionCloseRequest {
    pub connection: crate::domain::process_details::Tcp4Connection,
    pub origin: Option<UiOrigin>,
}

impl Tcp4ConnectionCloseRequest {
    pub fn new(connection: crate::domain::process_details::Tcp4Connection) -> Self {
        Self {
            connection,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for Tcp4ConnectionCloseRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::process::process_details::close_tcp_connection(&self.connection)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub enum WfpNetworkAccessAction {
    Block,
    Restore,
}

#[derive(Clone, Debug)]
pub struct WfpNetworkAccessRequest {
    pub path: String,
    pub action: WfpNetworkAccessAction,
    pub origin: Option<UiOrigin>,
}

impl WfpNetworkAccessRequest {
    pub fn new(path: impl Into<String>, action: WfpNetworkAccessAction) -> Self {
        Self {
            path: path.into(),
            action,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for WfpNetworkAccessRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = usize;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<usize>, AppError> {
        let count = match self.action {
            WfpNetworkAccessAction::Block => {
                crate::windows::network::wfp::block_network_access(self.path.trim())?
            }
            WfpNetworkAccessAction::Restore => {
                crate::windows::network::wfp::restore_network_access(self.path.trim())?
            }
        };
        Ok(OperationCompletion::Completed(count))
    }
}

#[derive(Clone, Debug)]
pub struct FirewallProgramBlockRequest {
    pub path: String,
    pub restore: bool,
    pub origin: Option<UiOrigin>,
}

impl FirewallProgramBlockRequest {
    pub fn new(path: impl Into<String>, restore: bool) -> Self {
        Self {
            path: path.into(),
            restore,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

fn firewall_block_rule_base(path: &str) -> String {
    let file_name = std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("process");
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in path.trim().to_ascii_lowercase().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!(
        "{}{} {:08X}",
        crate::windows::network::network::FIREWALL_BLOCK_RULE_PREFIX,
        file_name,
        (hash & 0xFFFF_FFFF) as u32
    )
}

impl OperationRequest for FirewallProgramBlockRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = usize;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<usize>, AppError> {
        let program = self.path.trim();
        if self.restore {
            let count =
                crate::windows::network::network::delete_firewall_rules_for_program(program)?;
            return Ok(OperationCompletion::Completed(count));
        }
        let base = firewall_block_rule_base(program);
        let mut created = 0usize;
        for (suffix, direction) in [("Inbound", "入站"), ("Outbound", "出站")] {
            let rule_name = format!("{base} {suffix}");
            crate::windows::network::network::save_firewall_rule(
                crate::windows::network::network::FirewallRuleInput {
                    original_name: Some(rule_name.as_str()),
                    name: rule_name.as_str(),
                    direction,
                    action: "阻止",
                    protocol: "ANY",
                    local_ports: "",
                    remote_ports: "",
                    program,
                    profiles: "7",
                },
            )?;
            created += 1;
        }
        Ok(OperationCompletion::Completed(created))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SpiActionRequest {
    pub action: crate::windows::network::spi::SpiAction,
    pub origin: Option<UiOrigin>,
}

impl SpiActionRequest {
    pub fn new(action: crate::windows::network::spi::SpiAction) -> Self {
        Self {
            action,
            origin: None,
        }
    }
}

impl OperationRequest for SpiActionRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_spi_action_job(self.action);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WfpFilterDeleteRequest {
    pub filter_id: u64,
    pub origin: Option<UiOrigin>,
}

impl WfpFilterDeleteRequest {
    pub fn new(filter_id: u64) -> Self {
        Self {
            filter_id,
            origin: None,
        }
    }
}

impl OperationRequest for WfpFilterDeleteRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_wfp_filter_delete_job(self.filter_id);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WfpClearBlocksRequest {
    pub origin: Option<UiOrigin>,
}

impl WfpClearBlocksRequest {
    pub fn new() -> Self {
        Self { origin: None }
    }
}

impl OperationRequest for WfpClearBlocksRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_wfp_clear_blocks_job();
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct NetDispatchRequest {
    pub table: crate::windows::kernel::driver_control::KernelTable,
    pub target: crate::application::kernel::commands::NetworkDispatchTarget,
    pub enabled: bool,
    pub origin: Option<UiOrigin>,
}

impl NetDispatchRequest {
    pub fn new(
        table: crate::windows::kernel::driver_control::KernelTable,
        target: crate::application::kernel::commands::NetworkDispatchTarget,
        enabled: bool,
    ) -> Self {
        Self {
            table,
            target,
            enabled,
            origin: None,
        }
    }
}

impl OperationRequest for NetDispatchRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.target.driver.trim().is_empty() || self.target.function_code.trim().is_empty() {
            return Err(ValidationError::InvalidField {
                field: "dispatch_target",
                reason: "driver and function code are required".into(),
            });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_net_dispatch_action_job(self.table, self.target, self.enabled);
        Ok(OperationCompletion::Submitted)
    }
}

pub struct PortScanRequest {
    pub options: crate::windows::network::network::PortScanOptions,
    pub progress: std::sync::Arc<crate::windows::network::network::PortScanProgress>,
    pub wake: Option<crate::services::background::Wake>,
    pub origin: Option<UiOrigin>,
}

impl PortScanRequest {
    pub fn new(
        options: crate::windows::network::network::PortScanOptions,
        progress: std::sync::Arc<crate::windows::network::network::PortScanProgress>,
        wake: Option<crate::services::background::Wake>,
    ) -> Self {
        Self {
            options,
            progress,
            wake,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for PortScanRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<
        Result<Vec<crate::windows::network::network::PortScanResult>, AppError>,
    >;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.options.targets.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "targets" });
        }
        if self.options.ports.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "ports" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let options = self.options;
        let progress = self.progress;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || crate::windows::network::network::scan_ports_detailed(&options, &progress),
            self.wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RouteInterfacesRequest {
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for RouteInterfacesRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = Vec<crate::windows::network::network::RouteInterface>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let interfaces = crate::windows::network::network::route_interfaces()?;
        Ok(OperationCompletion::Completed(interfaces))
    }
}
