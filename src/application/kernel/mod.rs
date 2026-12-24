//! 内核/驱动操作请求编排。

pub(crate) mod actions;
mod driver;
mod driver_info;
mod etw;
mod hosts;

pub use driver::*;
pub use driver_info::*;
pub use etw::*;
pub use hosts::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::operation::OperationRequest;

    #[test]
    fn kernel_action_requires_target() {
        let request = KernelActionRequest::new(
            crate::windows::kernel::driver_control::KernelAction::ViewTypeMethods,
            "   ",
        );
        assert!(request.validate().is_err());
        let request = KernelActionRequest::new(
            crate::windows::kernel::driver_control::KernelAction::ViewTypeMethods,
            "Process",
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
        assert!(
            DriverActionRequest::new(DriverAction::InstallExternal {
                exe: "installer.exe".into(),
                args: String::new(),
                driver_path: String::new()
            })
            .validate()
            .is_err()
        );
    }
}
