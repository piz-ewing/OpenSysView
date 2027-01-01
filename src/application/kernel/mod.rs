//! 内核/驱动操作请求编排。

pub(crate) mod actions;
pub(crate) mod background;
pub(crate) mod commands;
mod driver;
mod driver_info;
mod etw;
pub(crate) mod probe;
mod refresh;
mod target;

pub use driver::*;
pub use driver_info::*;
pub use etw::*;
pub use refresh::*;
pub(crate) use target::parse_kernel_action_target;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::operation::OperationRequest;

    #[test]
    fn kernel_action_validates_typed_target() {
        let request = KernelActionRequest::new(
            crate::windows::kernel::driver_control::KernelAction::ViewTypeMethods,
            crate::windows::kernel::driver_control::KernelActionTarget::ObjectType(
                "   ".into(),
            ),
        );
        assert!(request.validate().is_err());
        let request = KernelActionRequest::new(
            crate::windows::kernel::driver_control::KernelAction::ViewTypeMethods,
            crate::windows::kernel::driver_control::KernelActionTarget::ObjectType(
                "Process".into(),
            ),
        );
        assert!(request.validate().is_ok());
    }

    #[test]
    fn driver_action_validates_required_fields() {
        assert!(
            DriverActionRequest::new(DriverAction::Unload {
                service: " ".into()
            })
            .validate()
            .is_err()
        );
        assert!(
            DriverActionRequest::new(DriverAction::Unload {
                service: "OpenSysView".into()
            })
            .validate()
            .is_ok()
        );
        assert!(
            DriverActionRequest::new(DriverAction::InstallWdm {
                inf_path: String::new(),
                hardware_id: r"PCI\VEN_1&DEV_2".into()
            })
            .validate()
            .is_err()
        );
    }
}
