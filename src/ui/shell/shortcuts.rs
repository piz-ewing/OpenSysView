//! 应用级全局快捷键（CPUI Keymap）。
//!
//! 全局快捷键与主菜单栏共用 `assets/data/menus.json` 作为唯一数据源：
//! 启动时递归读取菜单项的 `action + shortcut` 生成 Keymap，菜单显示和键盘触发
//! 不再分别维护两份键位表。

use cpui::{Keymap, Shortcut, Ui};
use serde_json::Value;

use crate::app::App;
use crate::commands::Command;

const MENUS_JSON: &str = include_str!("../../../assets/data/menus.json");

cpui::actions! {
    /// 全局动作：与菜单项显示和键盘触发共用。
    pub enum GlobalAction {
        Run = "run",
        Open = "open",
        Save = "save",
        ToggleConsole = "toggle-console",
        FeatureMap = "feature-map",
    }
}

impl GlobalAction {
    fn from_action(action: &str) -> Option<Self> {
        Some(match action {
            "run" => Self::Run,
            "open" => Self::Open,
            "save" => Self::Save,
            "toggleConsole" => Self::ToggleConsole,
            "featureMap" => Self::FeatureMap,
            _ => return None,
        })
    }
}

fn collect_global_shortcuts(value: &Value, out: &mut Vec<(Shortcut, GlobalAction)>) {
    match value {
        Value::Array(items) => {
            for item in items {
                collect_global_shortcuts(item, out);
            }
        }
        Value::Object(object) => {
            let action = object
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some(text) = object.get("shortcut").and_then(Value::as_str) {
                // Alt+F4 是 Windows 系统关闭窗口的行为，不重复绑定到应用 Keymap。
                if action != "exit" {
                    match GlobalAction::from_action(action) {
                        Some(global) => match crate::ui::parse_shortcut(text) {
                            Some(shortcut) => out.push((shortcut, global)),
                            None => log::warn!(
                                "Unsupported global shortcut `{text}` for action `{action}`"
                            ),
                        },
                        None => {
                            log::warn!("Unmapped global shortcut action `{action}` for `{text}`")
                        }
                    }
                }
            }
            for key in ["items", "sub"] {
                if let Some(child) = object.get(key) {
                    collect_global_shortcuts(child, out);
                }
            }
        }
        _ => {}
    }
}

fn keymap_from_menus(json: &str) -> Keymap {
    let Ok(value) = serde_json::from_str::<Value>(json) else {
        log::error!("menus.json is not valid JSON; global keymap is empty");
        return Keymap::new();
    };
    let mut bindings = Vec::new();
    collect_global_shortcuts(&value, &mut bindings);
    let mut keymap = Keymap::new();
    let mut bound = std::collections::HashSet::new();
    for (shortcut, action) in bindings {
        if !bound.insert(shortcut) {
            log::warn!(
                "Duplicate global shortcut `{shortcut}` for action `{}`",
                cpui::Action::name(action)
            );
            continue;
        }
        let Some(text) = shortcut.to_text() else {
            log::warn!(
                "Unsupported global shortcut `{shortcut}` for action `{}`",
                cpui::Action::name(action)
            );
            continue;
        };
        keymap = keymap.bind(&text, action);
    }
    keymap
}

/// 注入 `Options::keymap` 的默认全局键位。
pub fn keymap() -> Keymap {
    keymap_from_menus(MENUS_JSON)
}

impl App {
    pub(crate) fn handle_global_shortcuts(&mut self, ui: &mut Ui<'_>) {
        let action = if ui.action(GlobalAction::Run) {
            Some(Command::Run)
        } else if ui.action(GlobalAction::Open) {
            Some(Command::Open)
        } else if ui.action(GlobalAction::Save) {
            Some(Command::Save)
        } else if ui.action(GlobalAction::ToggleConsole) {
            Some(Command::ToggleConsole)
        } else if ui.action(GlobalAction::FeatureMap) {
            Some(Command::FeatureMap)
        } else {
            None
        };
        if let Some(command) = action {
            self.dispatch(ui, command);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{GlobalAction, MENUS_JSON, keymap_from_menus};
    use cpui::{Action, Shortcut};

    #[test]
    fn global_keymap_is_derived_from_menus_json() {
        let keymap = keymap_from_menus(MENUS_JSON);
        assert_eq!(
            keymap.keys(GlobalAction::Run).next(),
            Some(Shortcut::command('r'))
        );
        assert_eq!(
            keymap.keys(GlobalAction::Open).next(),
            Some(Shortcut::command('o'))
        );
        assert_eq!(
            keymap.keys(GlobalAction::Save).next(),
            Some(Shortcut::command('s'))
        );
        assert_eq!(
            keymap.keys(GlobalAction::ToggleConsole).next(),
            Some(Shortcut::new('c').alt().shift())
        );
        assert_eq!(
            keymap.keys(GlobalAction::FeatureMap).next(),
            Some(Shortcut::command('m'))
        );
        assert!(keymap.keys(GlobalAction::Run).count() == 1);
    }

    #[test]
    fn every_menu_shortcut_maps_to_global_action_except_system_exit() {
        let mut unbound = Vec::new();
        fn walk(value: &serde_json::Value, unbound: &mut Vec<String>) {
            match value {
                serde_json::Value::Array(items) => {
                    for item in items {
                        walk(item, unbound);
                    }
                }
                serde_json::Value::Object(object) => {
                    if let Some(shortcut) = object.get("shortcut").and_then(|v| v.as_str()) {
                        let action = object
                            .get("action")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        if action != "exit" && GlobalAction::from_action(action).is_none() {
                            unbound.push(format!("{action}:{shortcut}"));
                        }
                    }
                    for key in ["items", "sub"] {
                        if let Some(child) = object.get(key) {
                            walk(child, unbound);
                        }
                    }
                }
                _ => {}
            }
        }
        let value: serde_json::Value = serde_json::from_str(MENUS_JSON).unwrap();
        walk(&value, &mut unbound);
        assert!(unbound.is_empty(), "unmapped global shortcuts: {unbound:?}");
        assert_eq!(GlobalAction::Run.name(), "run");
    }
}
