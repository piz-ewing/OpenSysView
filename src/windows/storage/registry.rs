//! 常规设置对应的 Windows 注册表操作：开机启动与资源管理器右键菜单。

use crate::application::error::BackendError;
use std::env;
use std::ptr;

use windows_sys::Win32::System::Registry::{KEY_SET_VALUE, KEY_WRITE};

use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

fn remove_tree_if_exists(
    root: &'static windows_registry::Key,
    path: &str,
) -> Result<(), BackendError> {
    crate::windows::storage::registry_ext::remove_tree_if_exists(root, path)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))
}

const AUTOSTART_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE: &str = "OpenSysView";
const CONTEXT_MENU_ROOT: &str = r"*\shell\OpenSysView";
const CONTEXT_MENU_DIR_ROOT: &str = r"Directory\shell\OpenSysView";
const CONTEXT_MENU_SUBKEY: &str = "OpenSysView";
const CONTEXT_MENU_DIR_SUBKEY: &str = "OpenSysViewDir";

fn write_context_menu_item(
    subkey: &str,
    name: &str,
    label: &str,
    command: &str,
) -> Result<(), BackendError> {
    let key_path = format!(r"{subkey}\shell\{name}");
    let key = windows_registry::CLASSES_ROOT
        .options()
        .access(KEY_WRITE)
        .create()
        .open(&key_path)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    key.set_u32("CommandFlags", 0x20)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    key.set_string("", label)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    drop(key);

    let command_key = windows_registry::CLASSES_ROOT
        .options()
        .access(KEY_WRITE)
        .create()
        .open(format!("{key_path}\\command"))
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    command_key
        .set_string("", command)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))
}

fn write_context_menu_root(
    root_key: &str,
    subcommands_key: &str,
    exe: &str,
) -> Result<(), BackendError> {
    let key = windows_registry::CLASSES_ROOT
        .options()
        .access(KEY_WRITE)
        .create()
        .open(root_key)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    key.set_u32("CommandFlags", 0x20)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    key.set_string("ExtendedSubCommandsKey", subcommands_key)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    key.set_string("Icon", exe)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
    key.set_string("MUIVerb", "OpenSysView")
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))
}

fn notify_shell_associations() {
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED as i32,
            SHCNF_IDLIST,
            ptr::null(),
            ptr::null(),
        );
    }
}

fn current_exe_string() -> Result<String, BackendError> {
    env::current_exe()
        .map(|path| path.to_string_lossy().into_owned())
        .map_err(|error| BackendError::other(error.to_string()))
}

/// 写入或移除当前用户的资源管理器右键菜单。
pub fn set_context_menu(enabled: bool) -> Result<(), BackendError> {
    if crate::windows::system::stealth::hidden_mode() {
        return Err(BackendError::other(
            "cannot change context menu while running in hidden mode",
        ));
    }
    if !enabled {
        remove_tree_if_exists(windows_registry::CLASSES_ROOT, CONTEXT_MENU_ROOT)?;
        remove_tree_if_exists(windows_registry::CLASSES_ROOT, CONTEXT_MENU_DIR_ROOT)?;
        remove_tree_if_exists(windows_registry::CLASSES_ROOT, CONTEXT_MENU_SUBKEY)?;
        remove_tree_if_exists(windows_registry::CLASSES_ROOT, CONTEXT_MENU_DIR_SUBKEY)?;
        notify_shell_associations();
        return Ok(());
    }

    let exe = current_exe_string()?;
    write_context_menu_root(CONTEXT_MENU_ROOT, CONTEXT_MENU_SUBKEY, &exe)?;
    write_context_menu_root(CONTEXT_MENU_DIR_ROOT, CONTEXT_MENU_DIR_SUBKEY, &exe)?;

    let scan_label = cpui::t!("scan_file").to_string();
    let scan_command = format!("\"{exe}\" scan \"%1\"");
    write_context_menu_item(CONTEXT_MENU_SUBKEY, "scan", &scan_label, &scan_command)?;

    let unlock_label = cpui::t!("context_unlock_file").to_string();
    let unlock_command = format!("\"{exe}\" unlock \"%1\"");
    write_context_menu_item(
        CONTEXT_MENU_SUBKEY,
        "unlock",
        &unlock_label,
        &unlock_command,
    )?;
    write_context_menu_item(CONTEXT_MENU_DIR_SUBKEY, "scan", &scan_label, &scan_command)?;
    write_context_menu_item(
        CONTEXT_MENU_DIR_SUBKEY,
        "unlock",
        &unlock_label,
        &unlock_command,
    )?;
    notify_shell_associations();
    Ok(())
}

/// 写入或移除当前用户的 Windows 开机启动项。
pub fn set_autostart(enabled: bool) -> Result<(), BackendError> {
    if crate::windows::system::stealth::hidden_mode() {
        return Err(BackendError::other(
            "cannot change autostart while running in hidden mode",
        ));
    }
    if enabled {
        let exe = current_exe_string()?;
        let command = format!("\"{exe}\"");
        let key = windows_registry::CURRENT_USER
            .options()
            .access(KEY_WRITE)
            .create()
            .open(AUTOSTART_KEY)
            .map_err(|error| BackendError::from_hresult("registry", error.code().0))?;
        return key
            .set_string(AUTOSTART_VALUE, &command)
            .map_err(|error| BackendError::from_hresult("registry", error.code().0));
    }

    match crate::windows::storage::registry_ext::open_key_optional(
        windows_registry::CURRENT_USER,
        AUTOSTART_KEY,
        KEY_SET_VALUE,
        crate::windows::storage::registry_ext::VIEW_DEFAULT,
    ) {
        Ok(Some(key)) => {
            crate::windows::storage::registry_ext::remove_value_if_exists(&key, AUTOSTART_VALUE)
                .map_err(|error| BackendError::from_hresult("registry", error.code().0))
        }
        Ok(None) => Ok(()),
        Err(error) => Err(BackendError::other(error.to_string())),
    }
}

/// 启动时同步常规设置对应的系统状态。
fn log_sync_failure(message: &str, error: BackendError) {
    let error = crate::application::error::AppError::from(error);
    if error.is_access_denied() {
        log::debug!("{message} skipped (insufficient privileges): {error}");
    } else {
        log::warn!("{message}: {error}");
    }
}

pub fn sync_general_settings(autostart: bool, context_menu: bool) {
    if let Err(error) = set_autostart(autostart) {
        log_sync_failure("Failed to sync autostart setting", error);
    }
    if let Err(error) = set_context_menu(context_menu) {
        log_sync_failure("Failed to sync context menu setting", error);
    }
}
