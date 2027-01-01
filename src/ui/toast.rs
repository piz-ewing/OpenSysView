//! 提示消息及级别。

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ToastLevel {
    #[default]
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub struct ToastMessage {
    pub text: String,
    pub level: ToastLevel,
}

impl ToastMessage {
    pub fn info(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            level: ToastLevel::Info,
        }
    }

    pub fn warn(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            level: ToastLevel::Warn,
        }
    }

    pub fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            level: ToastLevel::Error,
        }
    }

    pub fn from_error(error: &crate::application::error::AppError) -> Self {
        use crate::application::presenter::ToastLevel as PresentedLevel;
        let presented = crate::application::presenter::toast(error);
        let level = match presented.level {
            PresentedLevel::Info => ToastLevel::Info,
            PresentedLevel::Warn => ToastLevel::Warn,
            PresentedLevel::Error => ToastLevel::Error,
        };
        Self {
            text: presented.text,
            level,
        }
    }
}
