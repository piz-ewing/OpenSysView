#![windows_subsystem = "windows"]

mod app;
mod application;
mod commands;
mod data;
mod domain;
mod http_client;
mod messages;
mod services;
mod ui;
mod windows;

use cpui::{Error, FontSpec, Locale, Options, run};

use crate::app::window_title;
use crate::services::config::{AppConfig, config_path};
use crate::ui::theme::{ThemeColorOverrides, scale_factor, startup_theme_with_overrides};

const UI_FONTS: [&str; 4] = [
    "Microsoft YaHei UI",
    "Segoe UI",
    "Microsoft YaHei",
    "SimSun",
];
const MONO_FONTS: [&str; 4] = ["Cascadia Mono", "Consolas", "Microsoft YaHei UI", "SimSun"];

fn selected_font(index: usize) -> &'static str {
    match index {
        1 => "Segoe UI",
        2 => "SimSun",
        _ => "Microsoft YaHei UI",
    }
}

fn font_chain(primary: &str, fonts: &[&'static str]) -> Vec<&'static str> {
    let mut chain: Vec<&'static str> = Vec::with_capacity(fonts.len());
    if let Some(found) = fonts.iter().copied().find(|name| *name == primary) {
        chain.push(found);
    }
    for name in fonts {
        if !chain.contains(name) {
            chain.push(name);
        }
    }
    chain
}

fn show_unlock_result(path: &str) {
    use crate::windows::system::desktop::{show_error_message_box, show_message_box};
    let title = cpui::t!("file_unlock").to_string();
    match crate::windows::process::process_handles::unlock_file(path) {
        Ok((closed, _)) if closed > 0 => {
            show_message_box(
                &title,
                &format!("{}: {path} ({closed})", cpui::t!("unlock_finished")),
            );
        }
        Ok((_, failed)) if failed > 0 => {
            show_error_message_box(
                &title,
                &format!("{}: {path}", cpui::t!("unlock_permission_denied")),
            );
        }
        Ok(_) => {
            show_message_box(
                &title,
                &format!("{}: {path}", cpui::t!("unlock_no_handles")),
            );
        }
        Err(error) => {
            log::error!("File unlock failed: {error}");
            show_error_message_box(
                &title,
                &format!("{}: {path}\n{error}", cpui::t!("unlock_failed")),
            );
        }
    }
}

fn main() -> Result<(), Error> {
    services::logs::init();
    let hidden_mode = crate::windows::system::stealth::initialize();
    let config = AppConfig::load(&config_path()).unwrap_or_default();
    services::logs::set_levels(
        services::logs::level_from_setting(config.settings.console_log_level),
        services::logs::level_from_setting(config.settings.file_log_level),
    );
    let lang = config.language();
    messages::install(lang);
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    let cli_action = app::App::parse_cli_action(&cli_args);
    let replacement = cli_args
        .iter()
        .any(|arg| arg == crate::windows::system::desktop::RESTART_MARKER);
    let hidden_instance = cli_args
        .iter()
        .any(|arg| arg == crate::windows::system::stealth::HIDDEN_INSTANCE_MARKER);
    let elevated = crate::windows::system::desktop::elevated().unwrap_or(false);
    let needs_elevation = matches!(cli_action, Some(app::CliAction::Unlock(_)));
    if needs_elevation && !elevated && !replacement {
        match crate::windows::system::desktop::Restart::start(true) {
            Ok(_) => return Ok(()),
            Err(error) => {
                if error.raw_os_error() == Some(1223) {
                    log::info!("Elevation canceled for context menu action");
                } else {
                    log::error!("Failed to elevate context menu action: {error}");
                }
                return Ok(());
            }
        }
    }
    if let Some(app::CliAction::Unlock(path)) = cli_action.as_ref() {
        show_unlock_result(path);
        return Ok(());
    }
    if !replacement
        && !hidden_instance
        && config.settings.single_instance
        && crate::windows::system::instance::is_running()
    {
        return Ok(());
    }
    if config.settings.run_admin && !elevated && !replacement && !hidden_instance {
        match crate::windows::system::desktop::Restart::start(true) {
            Ok(_) => return Ok(()),
            Err(error) => log::warn!("Auto elevation failed: {error}"),
        }
    }
    let instance_guard = if config.settings.single_instance {
        if replacement || hidden_instance {
            crate::windows::system::instance::join_existing(
                crate::windows::system::instance::MUTEX_NAME,
            )
        } else {
            match crate::windows::system::instance::acquire(
                crate::windows::system::instance::MUTEX_NAME,
            ) {
                crate::windows::system::instance::Acquire::Acquired(guard) => Some(guard),
                crate::windows::system::instance::Acquire::AlreadyRunning => {
                    return Ok(());
                }
            }
        }
    } else {
        None
    };
    if !hidden_mode {
        crate::windows::storage::registry::sync_general_settings(
            config.settings.autostart,
            config.settings.ctx_menu,
        );
    }
    let locale = if lang == 1 {
        Locale::en()
    } else {
        Locale::zh_cn()
    };
    let scale = scale_factor(config.settings.appearance_scale);
    let primary = selected_font(config.settings.appearance_font);
    let theme = startup_theme_with_overrides(
        config.theme_mode,
        config.settings.theme_style as u8,
        &ThemeColorOverrides::from_settings(&config.settings),
    );
    let (default_width, default_height) =
        if config.main_window_width > 0.0 && config.main_window_height > 0.0 {
            crate::windows::system::window::clamp_to_work_area(
                config.main_window_width,
                config.main_window_height,
            )
        } else {
            crate::windows::system::window::fit_to_work_area(1440.0, 900.0)
        };
    let min_width = 1100.0_f32.min(default_width * 0.8).max(640.0);
    let min_height = 650.0_f32.min(default_height * 0.8).max(420.0);
    let mut options = Options::new(window_title())
        .size(default_width, default_height)
        .min_size(min_width, min_height)
        .decorations(false)
        .zoom(scale)
        .locale(locale)
        .theme(theme)
        .keymap(ui::shell::shortcuts::keymap());
    if let (Some(x), Some(y)) = (config.main_window_x, config.main_window_y) {
        options = options.position(x, y);
    }
    for name in font_chain(primary, &UI_FONTS) {
        options = options.font(FontSpec::Name(name.to_owned()));
    }
    for name in font_chain(MONO_FONTS[0], &MONO_FONTS) {
        options = options.mono_font(FontSpec::Name(name.to_owned()));
    }
    if let Some(icon) = ui::icons::load_app_icon_for_preset(config.settings.theme_style as u8) {
        options = options.icon(icon);
    }
    let mut app = app::App::default();
    app.invisible = hidden_mode;
    app.instance_guard = instance_guard;
    let has_cli_action = cli_action.is_some();
    if let Some(action) = cli_action {
        app.run_cli_action(action);
    }
    app.restore_navigation_from_args(&cli_args);
    app.restore_kernel_mode_entry_from_args(&cli_args);
    app.pending_start_hidden = config.settings.start_tray && !has_cli_action;
    run(options, app)
}
