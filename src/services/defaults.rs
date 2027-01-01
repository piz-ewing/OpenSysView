//! 集中式默认值来源：配色/字体、目录路径与可升级的默认勾选方案。

use serde::Deserialize;
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Deserialize)]
pub struct CollectItem {
    pub name: String,
    pub checked: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CollectGroup {
    pub name: String,
    pub items: Vec<CollectItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppearanceDefaults {
    pub theme_style: usize,
    pub appearance_scale: usize,
    pub appearance_font: usize,
    pub font_color: String,
    pub theme_accent_light: String,
    pub theme_accent_dark: String,
    pub theme_hover_light: String,
    pub theme_hover_dark: String,
    pub theme_hover_opacity_light: String,
    pub theme_hover_opacity_dark: String,
    pub theme_selection_opacity_light: String,
    pub theme_selection_opacity_dark: String,
    pub opacity: String,
    pub system_color_preset: String,
    pub system_colors_light: [String; 15],
    pub system_colors_dark: [String; 15],
}

#[derive(Debug, Clone, Deserialize)]
pub struct SymbolDefaults {
    pub microsoft_server: String,
    pub cn_mirror_server: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PathDefaults {
    pub appdata_dir: String,
    pub log_dir: String,
    pub symbol_cache_dir: String,
    pub repo_dir: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SettingsDefaults {
    pub tab: usize,
    pub ctx_menu: bool,
    pub close_to_tray: bool,
    pub start_tray: bool,
    pub autostart: bool,
    pub run_admin: bool,
    pub single_instance: bool,
    pub default_kernel_mode: bool,
    pub driver_load_mode: usize,
    pub standard_driver_use_custom_path: bool,
    pub standard_driver_file: String,
    pub standard_driver_service: String,
    pub command_load_script: String,
    pub command_unload_script: String,
    pub command_load_safety_acknowledged: bool,
    pub console_float: bool,
    pub debug_pass_blank_context: bool,
    pub table_typing_focus_filter: bool,
    pub console_log_level: usize,
    pub file_log_level: usize,
    pub symbol_repo: usize,
    pub debugger: usize,
    pub debugger_path: String,
    pub clean_paths: String,
    pub clean_exts: String,
    pub repo_url: String,
    pub count_runs: bool,
    pub sort_runs: bool,
    pub mcp_auto: bool,
    pub mcp_addr: String,
    pub mcp_port: String,
    pub mcp_allow_remote: bool,
    pub mcp_allow_dangerous_writes: bool,
    #[serde(default)]
    pub mcp_disabled_tools: Vec<String>,
    pub mcp_token: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppDefaults {
    pub language: String,
    pub theme_mode: u8,
    pub refresh_cycle: usize,
    pub show_exited_processes: bool,
    pub hide_system_processes: bool,
    pub handles_hide_unnamed: bool,
    pub brute_force_pid: bool,
    pub main_window_width: f32,
    pub main_window_height: f32,
    #[serde(default)]
    pub main_window_x: Option<f32>,
    #[serde(default)]
    pub main_window_y: Option<f32>,
    #[serde(default)]
    pub last_window_x: Option<f32>,
    #[serde(default)]
    pub last_window_y: Option<f32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UiDefaults {
    pub process_regex: bool,
    pub process_tree: bool,
    pub process_filter_type: usize,
    pub thread_hide_system_module: bool,
    pub module_hide_system_module: bool,
    pub memory_hide_uncommitted: bool,
    pub memory_hide_non_exec: bool,
    pub memory_hide_non_module: bool,
    pub memory_hide_free: bool,
    pub thread_highlight_non_module: bool,
    pub thread_non_module_only: bool,
    pub last_property_tab: usize,
    pub network_auto_refresh: bool,
    pub scan_strings_regex: bool,
    pub k_hosts_regex: bool,
    pub k_search_wild: bool,
    pub k_search_case: bool,
    pub k_net_stats: bool,
    pub k_etw_cats: [bool; 4],
    pub k_cb_std: [bool; 7],
    pub k_cb_extra: [bool; 7],
    pub mc_pad: bool,
    pub mc_signed: bool,
    pub mc_opt: bool,
    pub const_nt_regex: bool,
    pub const_msg_regex: bool,
    pub clean_custom: bool,
    pub clean_builtin: bool,
    pub tool_regex: bool,
    pub tool_filter_type: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Defaults {
    pub version: u32,
    pub appearance: AppearanceDefaults,
    pub symbols: SymbolDefaults,
    pub paths: PathDefaults,
    pub settings: SettingsDefaults,
    pub app: AppDefaults,
    pub ui: UiDefaults,
    pub collect_tree: Arc<Vec<CollectGroup>>,
}

/// 读取编译期嵌入的集中默认值文件。
pub fn load() -> &'static Defaults {
    static DEFAULTS: OnceLock<Defaults> = OnceLock::new();
    DEFAULTS.get_or_init(|| {
        toml::from_str(include_str!("../../assets/data/defaults.toml"))
            .expect("embedded asset assets/data/defaults.toml must be valid")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centralized_defaults_are_complete() {
        let d = load();
        assert!(d.version > 0);
        assert!(!d.collect_tree.is_empty());
        assert!(!d.paths.appdata_dir.is_empty());
        assert!(!d.paths.log_dir.is_empty());
        assert!(!d.paths.symbol_cache_dir.is_empty());
        assert!(!d.paths.repo_dir.is_empty());
        assert!(d.symbols.microsoft_server.starts_with("https://"));
        assert!(!d.symbols.cn_mirror_server.is_empty());
        assert!(d.symbols.cn_mirror_server.starts_with("http://"));
        assert_eq!(d.version, 8);
        assert_eq!(d.appearance.system_color_preset, "default");
        assert!(d.appearance.theme_accent_light.is_empty());
        assert!(d.appearance.theme_hover_dark.is_empty());
        assert!(d.appearance.theme_hover_opacity_light.is_empty());
        assert!(d.appearance.theme_hover_opacity_dark.is_empty());
        assert!(d.appearance.theme_selection_opacity_light.is_empty());
        assert!(d.appearance.theme_selection_opacity_dark.is_empty());
        assert_eq!(d.appearance.system_colors_light.len(), 15);
        assert_eq!(d.appearance.system_colors_dark.len(), 15);
        assert_eq!(d.settings.console_log_level, 2);
        assert_eq!(d.app.theme_mode, 0);
        assert!(d.ui.process_tree);
        assert_eq!(d.ui.k_etw_cats, [true; 4]);
        assert!(!d.collect_tree[0].items.is_empty());
    }

    #[test]
    fn command_load_script_contains_service_load_and_result_exit() {
        let d = load();
        let script = &d.settings.command_load_script;
        let create = script
            .find("sc create {name}")
            .expect("load script creates the service");
        let start = script
            .find("sc start {name}")
            .expect("load script starts the service");
        let ret = script
            .find("set \"RET=%errorlevel%\"")
            .expect("load script records sc start result");
        let exit = script
            .find("exit /b %RET%")
            .expect("load script exits with sc start result");
        assert!(create < start && start < ret && ret < exit);
        assert!(!d.settings.command_load_safety_acknowledged);
    }

    #[test]
    fn command_unload_script_quotes_service_and_waits_for_stopped_before_delete() {
        let d = load();
        let script = &d.settings.command_unload_script;
        let stop = script
            .find("sc stop \"{name}\"")
            .expect("unload script stops service");
        let wait = script.find("STOPPED").expect("unload script waits for STOPPED");
        let delete = script
            .find("sc delete \"{name}\"")
            .expect("unload script deletes service");
        assert!(stop < wait && wait < delete);
        assert!(!script.contains("sc stop {name}\nsc delete {name}"));
        assert!(!script.contains("timeout "));
        assert!(script.contains("ping -n 2 127.0.0.1"));
        assert!(script.contains(":delete_service"));
    }

}
