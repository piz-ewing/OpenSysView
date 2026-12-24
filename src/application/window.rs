//! 窗口操作请求编排。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub enum WindowAction {
    Show(bool),
    Close,
    Activate,
    Freeze,
    Minimize,
    Maximize,
    Restore,
    SetTopmost(bool),
    MoveOffscreen,
    MoveOnscreen(Option<(i32, i32)>),
    Apply {
        title: Option<String>,
        style: Option<u32>,
        exstyle: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowActionOutput {
    Unit,
    Offscreen((i32, i32)),
}

#[derive(Clone, Debug)]
pub struct WindowActionRequest {
    pub hwnd: u64,
    pub action: WindowAction,
    pub origin: Option<UiOrigin>,
}

impl WindowActionRequest {
    pub fn new(hwnd: u64, action: WindowAction) -> Self {
        Self {
            hwnd,
            action,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for WindowActionRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = WindowActionOutput;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.hwnd == 0 {
            return Err(ValidationError::InvalidField {
                field: "hwnd",
                reason: "窗口句柄不能为 0".into(),
            });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        use crate::windows::system::window as api;
        let output = match self.action {
            WindowAction::Show(visible) => {
                api::show_window(self.hwnd, visible)?;
                WindowActionOutput::Unit
            }
            WindowAction::Close => {
                api::close_window(self.hwnd)?;
                WindowActionOutput::Unit
            }
            WindowAction::Activate => {
                api::activate_window(self.hwnd)?;
                WindowActionOutput::Unit
            }
            WindowAction::Freeze => {
                api::freeze_window(self.hwnd)?;
                WindowActionOutput::Unit
            }
            WindowAction::Minimize => {
                api::minimize_window(self.hwnd)?;
                WindowActionOutput::Unit
            }
            WindowAction::Maximize => {
                api::maximize_window(self.hwnd)?;
                WindowActionOutput::Unit
            }
            WindowAction::Restore => {
                api::restore_window(self.hwnd)?;
                WindowActionOutput::Unit
            }
            WindowAction::SetTopmost(topmost) => {
                api::set_topmost(self.hwnd, topmost)?;
                WindowActionOutput::Unit
            }
            WindowAction::MoveOffscreen => {
                let position = api::move_window_offscreen(self.hwnd)?;
                WindowActionOutput::Offscreen(position)
            }
            WindowAction::MoveOnscreen(saved) => {
                api::move_window_onscreen(self.hwnd, saved)?;
                WindowActionOutput::Unit
            }
            WindowAction::Apply {
                title,
                style,
                exstyle,
            } => {
                let style_changed = style.is_some();
                let exstyle_changed = exstyle.is_some();
                if let Some(title) = title {
                    api::set_window_text(self.hwnd, &title)?;
                }
                if let Some(style) = style {
                    api::set_window_style(self.hwnd, style)?;
                }
                if let Some(exstyle) = exstyle {
                    api::set_window_exstyle(self.hwnd, exstyle)?;
                }
                if style_changed && !exstyle_changed {
                    api::refresh_window_frame(self.hwnd)?;
                }
                WindowActionOutput::Unit
            }
        };
        Ok(OperationCompletion::Completed(output))
    }
}

#[derive(Clone, Debug)]
pub enum AtomAction {
    Add(String),
    Delete(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomActionOutput {
    Added(u16),
    Deleted,
}

#[derive(Clone, Debug)]
pub struct AtomActionRequest {
    pub action: AtomAction,
    pub origin: Option<UiOrigin>,
}

impl AtomActionRequest {
    pub fn new(action: AtomAction) -> Self {
        Self {
            action,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for AtomActionRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = AtomActionOutput;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if let AtomAction::Add(name) = &self.action
            && name.trim().is_empty()
        {
            return Err(ValidationError::MissingField { field: "atom_name" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        use crate::windows::system::gui as api;
        let output = match self.action {
            AtomAction::Add(name) => AtomActionOutput::Added(api::add_atom(name.trim())?),
            AtomAction::Delete(atom) => {
                api::delete_atom(atom)?;
                AtomActionOutput::Deleted
            }
        };
        Ok(OperationCompletion::Completed(output))
    }
}
