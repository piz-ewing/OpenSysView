pub mod controls;
pub mod dialogs;
pub mod drop_fields;
pub mod icons;
pub mod pages;
pub mod shell;
pub mod theme;
pub mod toast;
pub mod windows;

pub use shell::menus::parse_shortcut;
pub use shell::tabs::{classic_tabs, nav_sidebar, page_tabs, page_tabs_muted};
