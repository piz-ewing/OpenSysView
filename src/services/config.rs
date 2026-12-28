use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const HISTORY_LIMIT: usize = 10;

static CONFIG_SAVE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SettingsState {
    pub tab: usize,
    // 常规
    pub ctx_menu: bool,
    pub close_to_tray: bool,
    pub start_tray: bool,
    pub autostart: bool,
    pub run_admin: bool,
    pub single_instance: bool,
    // 常规
    pub default_kernel_mode: bool,
    pub console_float: bool,
    /// 调试模式：空白处右键继续向下传递，并绕过动作参数预检查，便于测试驱动接口接线。
    pub debug_pass_blank_context: bool,
    /// 带过滤的列表获得焦点时，直接输入内容会把字符送入过滤框并聚焦过滤框。
    pub table_typing_focus_filter: bool,
    /// 控制台日志级别索引：0 = Error, 1 = Warn, 2 = Info, 3 = Debug, 4 = Trace。
    pub console_log_level: usize,
    /// 文件日志级别索引：0 = Error, 1 = Warn, 2 = Info, 3 = Debug, 4 = Trace。
    pub file_log_level: usize,
    // 路径设置
    pub symbol_cache_dir: String,
    pub symbol_repo: usize,
    pub debugger: usize,
    pub debugger_path: String,
    // 清理
    pub clean_paths: String,
    pub clean_exts: String,
    // 工具库
    pub repo_url: String,
    pub repo_dir: String,
    pub count_runs: bool,
    pub sort_runs: bool,
    // MCP
    pub mcp_auto: bool,
    pub mcp_addr: String,
    pub mcp_port: String,
    pub mcp_allow_remote: bool,
    #[serde(default)]
    pub mcp_disabled_tools: Vec<String>,
    pub mcp_token: String,
    // 外观
    /// 0 = 冷月, 1 = 工装, 2 = 经典, 3 = 极客, 4 = 圣诞, 5 = 中国红
    pub theme_style: usize,
    pub appearance_scale: usize,
    pub appearance_font: usize,
    /// 空字符串表示跟随当前主题的默认字体颜色。
    pub font_color: String,
    pub opacity: String,
    pub system_colors_light: Vec<String>,
    pub system_colors_dark: Vec<String>,
    // 快捷键
}

impl Default for SettingsState {
    fn default() -> Self {
        let defaults = crate::services::defaults::load();
        let appearance = &defaults.appearance;
        let paths = &defaults.paths;
        let settings = &defaults.settings;
        Self {
            tab: settings.tab,
            ctx_menu: settings.ctx_menu,
            close_to_tray: settings.close_to_tray,
            start_tray: settings.start_tray,
            autostart: settings.autostart,
            run_admin: settings.run_admin,
            single_instance: settings.single_instance,
            default_kernel_mode: settings.default_kernel_mode,
            console_float: settings.console_float,
            debug_pass_blank_context: settings.debug_pass_blank_context,
            table_typing_focus_filter: settings.table_typing_focus_filter,
            console_log_level: settings.console_log_level,
            file_log_level: settings.file_log_level,
            symbol_cache_dir: paths.symbol_cache_dir.clone(),
            symbol_repo: settings.symbol_repo,
            debugger: settings.debugger,
            debugger_path: settings.debugger_path.clone(),
            clean_paths: settings.clean_paths.clone(),
            clean_exts: settings.clean_exts.clone(),
            repo_url: settings.repo_url.clone(),
            repo_dir: paths.repo_dir.clone(),
            count_runs: settings.count_runs,
            sort_runs: settings.sort_runs,
            mcp_auto: settings.mcp_auto,
            mcp_addr: settings.mcp_addr.clone(),
            mcp_port: settings.mcp_port.clone(),
            mcp_allow_remote: settings.mcp_allow_remote,
            mcp_disabled_tools: settings.mcp_disabled_tools.clone(),
            mcp_token: settings.mcp_token.clone(),
            theme_style: appearance.theme_style,
            appearance_scale: appearance.appearance_scale,
            appearance_font: appearance.appearance_font,
            font_color: appearance.font_color.clone(),
            opacity: appearance.opacity.clone(),
            system_colors_light: appearance.system_colors_light.to_vec(),
            system_colors_dark: appearance.system_colors_dark.to_vec(),
        }
    }
}

/// 确保 MCP token 已生成；返回是否新生成。
pub fn ensure_mcp_token(settings: &mut SettingsState) -> Result<bool, String> {
    if !settings.mcp_token.trim().is_empty() {
        return Ok(false);
    }
    settings.mcp_token = generate_mcp_token()?;
    Ok(true)
}

/// 生成 256-bit 随机 MCP token（64 位小写十六进制）。
/// 随机源失败时返回错误，禁止使用时间/PID 等可预测回退值。
pub fn generate_mcp_token() -> Result<String, String> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut bytes = [0u8; 32];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(format!(
            "MCP token generation failed: BCryptGenRandom NTSTATUS 0x{status:08X}"
        ));
    }
    Ok(hex::encode(bytes))
}

impl SettingsState {
    /// 恢复外观相关的默认配置，不影响其他设置页。
    pub fn reset_appearance(&mut self) {
        let appearance = &crate::services::defaults::load().appearance;
        self.theme_style = appearance.theme_style;
        self.appearance_scale = appearance.appearance_scale;
        self.appearance_font = appearance.appearance_font;
        self.font_color = appearance.font_color.clone();
        self.opacity = appearance.opacity.clone();
        self.system_colors_light = appearance.system_colors_light.to_vec();
        self.system_colors_dark = appearance.system_colors_dark.to_vec();
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SortPreference {
    pub column: usize,
    pub descending: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    // 进程列表
    // 字段名保留 *_regex 以兼容已有配置文件；当前匹配语义为 simplematch 通配符。
    pub process_regex: bool,
    pub process_tree: bool,
    pub process_filter_type: usize,
    pub process_widths: Vec<f32>,
    pub process_sort: Option<SortPreference>,
    pub thread_hide_system_module: bool,
    pub module_hide_system_module: bool,
    pub memory_hide_uncommitted: bool,
    pub memory_hide_non_exec: bool,
    pub memory_hide_non_module: bool,
    pub last_property_tab: usize,
    pub network_auto_refresh: bool,
    pub table_hide_system_modules: HashMap<String, bool>,
    // 通用列表
    pub table_widths: HashMap<String, Vec<f32>>,
    pub table_regex: HashMap<String, bool>,
    pub table_sorts: HashMap<String, SortPreference>,
    // 各页面筛选/勾选状态
    pub scan_strings_regex: bool,
    pub k_hosts_regex: bool,
    pub k_search_wild: bool,
    pub k_search_case: bool,
    pub k_net_stats: bool,
    pub k_etw_cats: [bool; 4],
    pub k_cb_std: [bool; 7],
    pub k_cb_extra: [bool; 7],
    pub k_etw_rules: Vec<crate::app::MonitorRule>,
    pub k_etw_event_extras: Vec<String>,
    pub k_cb_rules: Vec<crate::app::MonitorRule>,
    pub k_int_rules: Vec<crate::app::MonitorRule>,
    pub mc_pad: bool,
    pub mc_signed: bool,
    pub mc_opt: bool,
    pub const_nt_regex: bool,
    pub const_msg_regex: bool,
    pub const_nt_sort: Option<SortPreference>,
    pub const_msg_sort: Option<SortPreference>,
    pub clean_custom: bool,
    pub clean_builtin: bool,
    pub clean_sort: Option<SortPreference>,
    pub tool_regex: bool,
    pub tool_filter_type: usize,
    pub collect_checked: Vec<Vec<bool>>,
}

impl UiConfig {
    fn migrate_process_columns(&mut self) {
        match self.process_widths.len() {
            18 => self.migrate_legacy_process_columns(),
            20 => self.migrate_intermediate_process_columns(),
            _ => {}
        }
    }

    fn migrate_legacy_process_columns(&mut self) {
        let old = std::mem::take(&mut self.process_widths);
        let mut widths = Vec::with_capacity(crate::domain::process::PROC_COLUMN_COUNT);
        widths.extend_from_slice(&old[..12]);
        widths.push(52.0);
        widths.extend_from_slice(&old[12..16]);
        widths.extend([88.0, 160.0]);
        widths.extend_from_slice(&old[16..]);
        self.process_widths = widths;
        if let Some(sort) = self.process_sort.as_mut() {
            sort.column = match sort.column {
                0..=11 => sort.column,
                12..=15 => sort.column + 1,
                _ => sort.column + 3,
            };
        }
    }

    fn migrate_intermediate_process_columns(&mut self) {
        let old = std::mem::take(&mut self.process_widths);
        let mut widths = Vec::with_capacity(crate::domain::process::PROC_COLUMN_COUNT);
        widths.push(old[0]);
        widths.extend_from_slice(&old[2..15]);
        widths.extend_from_slice(&old[15..18]);
        widths.extend([old[1], 160.0]);
        widths.extend_from_slice(&old[18..]);
        self.process_widths = widths;
        if let Some(sort) = self.process_sort.as_mut() {
            sort.column = match sort.column {
                0 => 0,
                1 => 17,
                2..=17 => sort.column - 1,
                _ => sort.column + 1,
            };
        }
    }
}

impl Default for UiConfig {
    fn default() -> Self {
        let defaults = crate::services::defaults::load();
        let ui = &defaults.ui;
        let collect_checked = defaults
            .collect_tree
            .iter()
            .map(|group| group.items.iter().map(|item| item.checked).collect())
            .collect();
        Self {
            process_regex: ui.process_regex,
            process_tree: ui.process_tree,
            process_filter_type: ui.process_filter_type,
            process_widths: Vec::new(),
            process_sort: None,
            thread_hide_system_module: ui.thread_hide_system_module,
            module_hide_system_module: ui.module_hide_system_module,
            memory_hide_uncommitted: ui.memory_hide_uncommitted,
            memory_hide_non_exec: ui.memory_hide_non_exec,
            memory_hide_non_module: ui.memory_hide_non_module,
            last_property_tab: ui.last_property_tab,
            network_auto_refresh: ui.network_auto_refresh,
            table_hide_system_modules: HashMap::new(),
            table_widths: HashMap::new(),
            table_regex: HashMap::new(),
            table_sorts: HashMap::new(),
            scan_strings_regex: ui.scan_strings_regex,
            k_hosts_regex: ui.k_hosts_regex,
            k_search_wild: ui.k_search_wild,
            k_search_case: ui.k_search_case,
            k_net_stats: ui.k_net_stats,
            k_etw_cats: ui.k_etw_cats,
            k_cb_std: ui.k_cb_std,
            k_cb_extra: ui.k_cb_extra,
            k_etw_rules: Vec::new(),
            k_etw_event_extras: Vec::new(),
            k_cb_rules: Vec::new(),
            k_int_rules: Vec::new(),
            mc_pad: ui.mc_pad,
            mc_signed: ui.mc_signed,
            mc_opt: ui.mc_opt,
            const_nt_regex: ui.const_nt_regex,
            const_msg_regex: ui.const_msg_regex,
            const_nt_sort: None,
            const_msg_sort: None,
            clean_custom: ui.clean_custom,
            clean_builtin: ui.clean_builtin,
            clean_sort: None,
            tool_regex: ui.tool_regex,
            tool_filter_type: ui.tool_filter_type,
            collect_checked,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryConfig {
    pub process_filter: Vec<String>,
    pub feature_map: Vec<String>,
    pub filters: HashMap<String, Vec<String>>,
}

fn normalize_language(raw: &str) -> String {
    if raw.trim().to_ascii_lowercase().starts_with("en") {
        "en".into()
    } else {
        "zh".into()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowSizePreference {
    pub width: f32,
    pub height: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// 上次加载时应用的 `assets/data/defaults.toml` 版本；
    /// 加载时 defaults 与用户覆盖项合并，保存时只写入相对默认值的差异项。
    #[serde(default)]
    pub defaults_version: u32,
    /// "zh" 或 "en"
    pub language: String,
    /// 0 = 跟随系统, 1 = 浅色, 2 = 深色
    pub theme_mode: u8,
    /// 0 = 1秒, 1 = 2秒, 2 = 5秒, 3 = 暂停
    pub refresh_cycle: usize,
    pub show_exited_processes: bool,
    pub hide_system_processes: bool,
    pub handles_hide_unnamed: bool,
    pub brute_force_pid: bool,
    pub main_window_width: f32,
    pub main_window_height: f32,
    pub main_window_x: Option<f32>,
    pub main_window_y: Option<f32>,
    /// 可调整大小子窗口的最近尺寸，键为窗口类型标识。
    pub window_sizes: HashMap<String, WindowSizePreference>,
    // 旧版仅保存进程属性窗口尺寸的字段，仅用于迁移到 window_sizes。
    #[serde(default, skip_serializing)]
    properties_window_width: f32,
    #[serde(default, skip_serializing)]
    properties_window_height: f32,
    pub last_window_x: Option<f32>,
    pub last_window_y: Option<f32>,
    pub history: HistoryConfig,
    pub settings: SettingsState,
    pub ui: UiConfig,
    #[serde(default)]
    pub run_counts: HashMap<String, u32>,
}

impl Default for AppConfig {
    fn default() -> Self {
        let defaults = crate::services::defaults::load();
        let app = &defaults.app;
        Self {
            defaults_version: defaults.version,
            language: app.language.clone(),
            theme_mode: app.theme_mode,
            refresh_cycle: app.refresh_cycle,
            show_exited_processes: app.show_exited_processes,
            hide_system_processes: app.hide_system_processes,
            handles_hide_unnamed: app.handles_hide_unnamed,
            brute_force_pid: app.brute_force_pid,
            main_window_width: app.main_window_width,
            main_window_height: app.main_window_height,
            main_window_x: app.main_window_x,
            main_window_y: app.main_window_y,
            window_sizes: HashMap::new(),
            properties_window_width: 0.0,
            properties_window_height: 0.0,
            last_window_x: app.last_window_x,
            last_window_y: app.last_window_y,
            history: HistoryConfig::default(),
            settings: SettingsState::default(),
            ui: UiConfig::default(),
            run_counts: HashMap::new(),
        }
    }
}

impl AppConfig {
    pub fn language(&self) -> u8 {
        if normalize_language(&self.language) == "en" {
            1
        } else {
            0
        }
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let contents = match fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                log::warn!("Configuration not found; using defaults");
                return Ok(Self::default());
            }
            Err(error) => return Err(error),
        };
        let saved: toml::Value = match toml::from_str(&contents) {
            Ok(value) => value,
            Err(error) => {
                log::warn!("Invalid configuration; using defaults: {error}");
                return Ok(Self::default());
            }
        };
        let defaults = Self::default();
        let defaults_version = defaults.defaults_version;
        let saved_version = saved
            .get("defaults_version")
            .and_then(toml::Value::as_integer)
            .unwrap_or(0) as u32;
        if saved_version != defaults_version {
            log::info!(
                "Defaults version changed ({} -> {}); merging defaults with saved overrides",
                saved_version,
                defaults_version
            );
        }
        let mut merged = config_to_toml_value(&defaults)?;
        merge_toml_values(&mut merged, saved);
        if let Some(table) = merged.as_table_mut() {
            table.insert(
                "defaults_version".into(),
                toml::Value::Integer(defaults_version as i64),
            );
        }
        let mut config: Self = match merged.try_into() {
            Ok(config) => config,
            Err(error) => {
                log::warn!("Configuration merge failed; using defaults: {error}");
                return Ok(defaults);
            }
        };
        config.normalize();
        Ok(config)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        self.save_if(path, || true)
    }

    /// 序列化并原子写配置；`should_write` 在持锁后调用，用于取消时跳过过期快照。
    pub fn save_if(&self, path: &Path, should_write: impl FnOnce() -> bool) -> io::Result<()> {
        let _guard = CONFIG_SAVE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !should_write() {
            return Ok(());
        }
        static DEFAULT_TOML: std::sync::OnceLock<Result<toml::Value, String>> =
            std::sync::OnceLock::new();
        let default_value = DEFAULT_TOML
            .get_or_init(|| {
                config_to_toml_value(&Self::default()).map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))?;
        let mut diff = config_to_toml_value(self)?;
        strip_default_values(&mut diff, &default_value, true);
        if let Some(table) = diff.as_table_mut() {
            table.insert(
                "defaults_version".into(),
                toml::Value::Integer(self.defaults_version as i64),
            );
        }
        let contents =
            toml::to_string_pretty(&diff).map_err(|error| io::Error::other(error.to_string()))?;
        crate::services::atomic_file::atomic_write(path, contents.as_bytes())
    }

    pub fn remember(entries: &mut Vec<String>, value: &str) {
        let value = value.trim();
        if value.is_empty() {
            return;
        }
        entries.retain(|entry| entry != value);
        entries.insert(0, value.to_owned());
        entries.truncate(HISTORY_LIMIT);
    }

    fn normalize(&mut self) {
        self.language = normalize_language(&self.language);
        self.settings.console_log_level = self.settings.console_log_level.min(4);
        self.settings.file_log_level = self.settings.file_log_level.min(4);
        if self.properties_window_width >= 100.0
            && self.properties_window_height >= 100.0
            && !self.window_sizes.contains_key("properties")
        {
            self.window_sizes.insert(
                "properties".into(),
                WindowSizePreference {
                    width: self.properties_window_width,
                    height: self.properties_window_height,
                },
            );
        }
        self.window_sizes.retain(|_, size| {
            size.width.is_finite()
                && size.height.is_finite()
                && size.width >= 100.0
                && size.height >= 100.0
        });
        let defaults = crate::services::defaults::load();
        normalize_system_colors(
            &mut self.settings.system_colors_light,
            &defaults.appearance.system_colors_light,
        );
        normalize_system_colors(
            &mut self.settings.system_colors_dark,
            &defaults.appearance.system_colors_dark,
        );
        self.ui.migrate_process_columns();
        // Migrate the old default disabled/suspended color to the gray shown in the
        // appearance palette; custom colors are preserved.
        if self.settings.system_colors_light[6].eq_ignore_ascii_case("#B2B282") {
            self.settings.system_colors_light[6] =
                defaults.appearance.system_colors_light[6].clone();
        }
        if self.settings.repo_url == "https://github.com/BlackINT3/OpenArk" {
            self.settings.repo_url = defaults.settings.repo_url.clone();
        }
        if self.settings.repo_dir.trim().is_empty() {
            self.settings.repo_dir = crate::services::defaults::load().paths.repo_dir.clone();
        }
        self.history.process_filter.truncate(HISTORY_LIMIT);
        self.history.feature_map.truncate(HISTORY_LIMIT);
        for history in self.history.filters.values_mut() {
            history.truncate(HISTORY_LIMIT);
        }
    }
}

fn normalize_system_colors(colors: &mut Vec<String>, defaults: &[String; 15]) {
    colors.truncate(defaults.len());
    for index in colors.len()..defaults.len() {
        colors.push(defaults[index].clone());
    }
}

fn config_to_toml_value(config: &AppConfig) -> io::Result<toml::Value> {
    let text =
        toml::to_string_pretty(config).map_err(|error| io::Error::other(error.to_string()))?;
    toml::from_str(&text).map_err(|error| io::Error::other(error.to_string()))
}

fn merge_toml_values(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (key, value) in overlay_table {
                if key == "defaults_version" {
                    continue;
                }
                if let Some(slot) = base_table.get_mut(&key) {
                    merge_toml_values(slot, value);
                } else {
                    base_table.insert(key, value);
                }
            }
        }
        (slot, value) => *slot = value,
    }
}

fn strip_default_values(value: &mut toml::Value, defaults: &toml::Value, root: bool) {
    let (toml::Value::Table(table), toml::Value::Table(default_table)) = (value, defaults) else {
        return;
    };
    let keys: Vec<String> = table.keys().cloned().collect();
    for key in keys {
        if root && key == "defaults_version" {
            continue;
        }
        let Some(default_value) = default_table.get(&key) else {
            continue;
        };
        let Some(child) = table.get_mut(&key) else {
            continue;
        };
        strip_default_values(child, default_value, false);
        let empty_table = child.as_table().is_some_and(|inner| inner.is_empty());
        if *child == *default_value || empty_table {
            table.remove(&key);
        }
    }
}

pub fn config_path() -> PathBuf {
    match env::var_os("APPDATA") {
        Some(appdata) => PathBuf::from(appdata)
            .join("OpenSysView")
            .join("config.toml"),
        None => PathBuf::from("config.toml"),
    }
}

#[cfg(test)]
mod tests {
    use super::{AppConfig, HISTORY_LIMIT, UiConfig, WindowSizePreference};
    use std::env;
    use std::fs;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn language_aliases_and_unsupported_codes_preserve_other_config_fields() {
        for (raw, expected) in [("zh", 0), ("ZH-cn", 0), ("EN-us", 1), ("unsupported", 0)] {
            let source =
                format!("language = {raw:?}\n[history]\nprocess_filter = [\"saved filter\"]\n");
            let restored: AppConfig = toml::from_str(&source).unwrap();
            assert_eq!(restored.language(), expected);
            assert_eq!(restored.history.process_filter, ["saved filter"]);
        }
    }

    #[test]
    fn defaults_version_mismatch_merges_without_losing_user_config() {
        let directory = env::temp_dir().join(format!(
            "opensysview-defaults-version-test-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        fs::write(
            &path,
            "defaults_version = 0\ntheme_mode = 2\n[settings]\nmcp_port = \"19999\"\n",
        )
        .unwrap();
        let restored = AppConfig::load(&path).unwrap();
        assert_eq!(
            restored.defaults_version,
            crate::services::defaults::load().version
        );
        assert_eq!(restored.theme_mode, 2);
        assert_eq!(restored.settings.mcp_port, "19999");
        // 未在用户配置中覆盖的字段继续取 defaults.toml 默认值。
        assert_eq!(
            restored.settings.mcp_addr,
            crate::services::defaults::load().settings.mcp_addr
        );
        assert_eq!(
            restored.ui.collect_checked,
            crate::services::defaults::load()
                .collect_tree
                .iter()
                .map(|g| g.items.iter().map(|i| i.checked).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn legacy_ten_color_palettes_are_extended_with_signature_defaults() {
        let directory = env::temp_dir().join(format!(
            "opensysview-palette-migration-test-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        fs::write(
            &path,
            "defaults_version = 1\n[settings]\nsystem_colors_light = [\"#111111\", \"#222222\", \"#333333\", \"#444444\", \"#555555\", \"#666666\", \"#777777\", \"#888888\", \"#999999\", \"#AAAAAA\"]\nsystem_colors_dark = [\"#010101\", \"#020202\", \"#030303\", \"#040404\", \"#050505\", \"#060606\", \"#070707\", \"#080808\", \"#090909\", \"#0A0A0A\"]\n",
        )
        .unwrap();
        let restored = AppConfig::load(&path).unwrap();
        let defaults = crate::services::defaults::load();
        assert_eq!(restored.settings.system_colors_light.len(), 15);
        assert_eq!(restored.settings.system_colors_dark.len(), 15);
        assert_eq!(restored.settings.system_colors_light[0], "#111111");
        assert_eq!(restored.settings.system_colors_dark[9], "#0A0A0A");
        assert_eq!(
            restored.settings.system_colors_light[10],
            defaults.appearance.system_colors_light[10]
        );
        assert_eq!(
            restored.settings.system_colors_dark[14],
            defaults.appearance.system_colors_dark[14]
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn saving_only_writes_overrides_against_defaults() {
        let directory = env::temp_dir().join(format!(
            "opensysview-defaults-diff-test-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let mut config = AppConfig::default();
        config.theme_mode = 2;
        config.save(&path).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("theme_mode = 2"));
        assert!(!content.contains("process_tree"));
        assert!(!content.contains("system_colors_light"));
        let restored = AppConfig::load(&path).unwrap();
        assert_eq!(restored.theme_mode, 2);
        assert!(restored.ui.process_tree);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn config_roundtrip_overwrites_previous_file_and_limits_loaded_history() {
        let directory = env::temp_dir().join(format!(
            "opensysview-config-test-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = directory.join("config.toml");
        assert_eq!(AppConfig::load(&path).unwrap().language(), 0);
        let mut config = AppConfig::default();
        config.save(&path).unwrap();
        config.language = "en".into();
        config.theme_mode = 2;
        config.refresh_cycle = 2;
        config.history.feature_map = (0..12).map(|i| format!("feature-{i}")).collect();
        config.history.filters.insert(
            "process.main".into(),
            (0..12).map(|i| format!("process-{i}")).collect(),
        );
        config
            .history
            .filters
            .insert("toolbox.search".into(), vec!["tool-only".into()]);
        config.save(&path).unwrap();

        let restored = AppConfig::load(&path).unwrap();
        assert_eq!(restored.language(), 1);
        assert_eq!(restored.theme_mode, 2);
        assert_eq!(restored.refresh_cycle, 2);
        assert_eq!(restored.history.feature_map.len(), HISTORY_LIMIT);
        assert_eq!(restored.history.feature_map[0], "feature-0");
        assert_eq!(
            restored.history.filters["process.main"].len(),
            HISTORY_LIMIT
        );
        assert_eq!(restored.history.filters["toolbox.search"], ["tool-only"]);

        fs::write(&path, "invalid = [").unwrap();
        assert_eq!(AppConfig::load(&path).unwrap().language(), 0);
        assert_eq!(fs::read_to_string(&path).unwrap(), "invalid = [");
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn ui_layout_and_toggle_state_roundtrip() {
        let directory = env::temp_dir().join(format!(
            "opensysview-ui-config-test-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = directory.join("config.toml");
        let mut config = AppConfig::default();
        assert!(config.ui.process_regex);
        assert!(config.ui.process_tree);
        config.ui.process_widths = vec![250.0, 62.0, -1.0];
        config.ui.process_sort = Some(super::SortPreference {
            column: 1,
            descending: true,
        });
        config
            .ui
            .table_widths
            .insert("table-sysinfo".into(), vec![180.0, 500.0]);
        config.ui.table_widths.insert("prop-7".into(), vec![120.0]);
        config.ui.table_regex.insert("table-sysinfo".into(), false);
        config.ui.table_sorts.insert(
            "table-sysinfo".into(),
            super::SortPreference {
                column: 1,
                descending: false,
            },
        );
        config.ui.scan_strings_regex = false;
        config.ui.collect_checked = vec![vec![true, false]];
        config.save(&path).unwrap();

        let restored = AppConfig::load(&path).unwrap();
        assert_eq!(restored.ui.process_widths, vec![250.0, 62.0, -1.0]);
        assert_eq!(restored.ui.process_sort.unwrap().column, 1);
        assert!(restored.ui.process_sort.unwrap().descending);
        assert_eq!(
            restored.ui.table_widths["table-sysinfo"],
            vec![180.0, 500.0]
        );
        assert_eq!(restored.ui.table_widths["prop-7"], vec![120.0]);
        assert!(!restored.ui.table_regex["table-sysinfo"]);
        assert!(!restored.ui.table_sorts["table-sysinfo"].descending);
        assert!(!restored.ui.scan_strings_regex);
        assert_eq!(restored.ui.collect_checked, vec![vec![true, false]]);

        let legacy: AppConfig = toml::from_str("show_process_tree = false\n").unwrap();
        assert!(legacy.ui.process_tree);
        assert!(legacy.ui.process_regex);

        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn legacy_process_layout_gains_bitness_signature_and_signer_columns() {
        let mut config = AppConfig::default();
        config.ui.process_widths = (0..18).map(|index| index as f32).collect();
        config.ui.process_sort = Some(super::SortPreference {
            column: 12,
            descending: true,
        });
        config.normalize();
        let widths = &config.ui.process_widths;
        assert_eq!(widths.len(), 21);
        assert_eq!(widths[0], 0.0);
        assert_eq!(
            &widths[1..12],
            &(1..=11).map(|i| i as f32).collect::<Vec<_>>()
        );
        assert_eq!(widths[12], 52.0);
        assert_eq!(
            &widths[13..17],
            &(12..16).map(|i| i as f32).collect::<Vec<_>>()
        );
        assert_eq!(widths[17], 88.0);
        assert_eq!(widths[18], 160.0);
        assert_eq!(&widths[19..], &[16.0, 17.0]);
        let sort = config.ui.process_sort.unwrap();
        assert_eq!(sort.column, 13);
        assert!(sort.descending);
    }

    #[test]
    fn intermediate_process_layout_moves_signature_and_adds_signer_before_company() {
        let mut config = AppConfig::default();
        config.ui.process_widths = (0..20).map(|index| index as f32).collect();
        config.ui.process_sort = Some(super::SortPreference {
            column: 14,
            descending: true,
        });
        config.normalize();
        let widths = &config.ui.process_widths;
        assert_eq!(widths.len(), 21);
        assert_eq!(
            &widths[..14],
            &[
                0.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0
            ]
        );
        assert_eq!(&widths[14..17], &[15.0, 16.0, 17.0]);
        assert_eq!(widths[17], 1.0);
        assert_eq!(widths[18], 160.0);
        assert_eq!(&widths[19..], &[18.0, 19.0]);
        let sort = config.ui.process_sort.unwrap();
        assert_eq!(sort.column, 13);
        assert!(sort.descending);
    }

    #[test]
    fn window_sizes_roundtrip_and_migrate_legacy_properties_size() {
        let mut legacy: AppConfig =
            toml::from_str("properties_window_width = 960.0\nproperties_window_height = 540.0\n")
                .unwrap();
        legacy.normalize();
        let migrated = legacy.window_sizes.get("properties").unwrap();
        assert_eq!((migrated.width, migrated.height), (960.0, 540.0));

        let directory = env::temp_dir().join(format!(
            "opensysview-window-size-test-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = directory.join("config.toml");
        let mut config = AppConfig::default();
        config.window_sizes.insert(
            "settings".into(),
            WindowSizePreference {
                width: 1100.0,
                height: 760.0,
            },
        );
        config.window_sizes.insert(
            "mod_search".into(),
            WindowSizePreference {
                width: 1000.0,
                height: 640.0,
            },
        );
        config.save(&path).unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("properties_window_width"));
        let restored = AppConfig::load(&path).unwrap();
        let settings = restored.window_sizes.get("settings").unwrap();
        assert_eq!((settings.width, settings.height), (1100.0, 760.0));
        let search = restored.window_sizes.get("mod_search").unwrap();
        assert_eq!((search.width, search.height), (1000.0, 640.0));

        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn recent_history_is_unique_and_limited_to_ten_entries() {
        let mut history = Vec::new();
        for index in 0..12 {
            AppConfig::remember(&mut history, &format!("command-{index}"));
        }
        AppConfig::remember(&mut history, " command-10 ");
        assert_eq!(history.len(), HISTORY_LIMIT);
        assert_eq!(history[0], "command-10");
        assert_eq!(history[1], "command-11");
        assert!(!history.contains(&"command-0".to_owned()));
    }
    #[test]
    fn monitor_rules_roundtrip_through_config() {
        let mut ui = UiConfig::default();
        let rule = crate::app::MonitorRule {
            field: "事件".into(),
            condition: "包含".into(),
            value: "ProcessStart".into(),
            action: "包含".into(),
            logic: "逻辑与".into(),
        };
        ui.k_etw_rules.push(rule.clone());
        ui.k_cb_rules.push(rule.clone());
        ui.k_int_rules.push(rule.clone());
        let text = toml::to_string(&ui).expect("serialize ui config");
        let restored: UiConfig = toml::from_str(&text).expect("parse ui config");
        assert_eq!(restored.k_etw_rules, vec![rule.clone()]);
        assert_eq!(restored.k_cb_rules, vec![rule.clone()]);
        assert_eq!(restored.k_int_rules, vec![rule]);
    }
}
