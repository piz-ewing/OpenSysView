use crate::messages::tr;
use crate::ui::controls::menu;
use cpui::t;
use cpui::{IconName, IconSource, Key, Shortcut, Ui};

use crate::ui::theme;

use crate::app::App;
use crate::commands::Command;

pub fn parse_shortcut(text: &str) -> Option<Shortcut> {
    let mut parts: Vec<&str> = text
        .split('+')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    let key = parts.pop()?;
    let mut sc = match key.to_ascii_lowercase().as_str() {
        "del" | "delete" => Shortcut::new(Key::Delete),
        "ins" | "insert" => Shortcut::new(Key::Insert),
        "esc" | "escape" => Shortcut::new(Key::Escape),
        "enter" | "return" => Shortcut::new(Key::Enter),
        "space" => Shortcut::new(Key::Space),
        "tab" => Shortcut::new(Key::Tab),
        "backspace" => Shortcut::new(Key::Backspace),
        "up" => Shortcut::new(Key::Up),
        "down" => Shortcut::new(Key::Down),
        "left" => Shortcut::new(Key::Left),
        "right" => Shortcut::new(Key::Right),
        "home" => Shortcut::new(Key::Home),
        "end" => Shortcut::new(Key::End),
        "pageup" | "pgup" => Shortcut::new(Key::PageUp),
        "pagedown" | "pgdn" => Shortcut::new(Key::PageDown),
        "f1" => Shortcut::new(Key::F1),
        "f2" => Shortcut::new(Key::F2),
        "f3" => Shortcut::new(Key::F3),
        "f4" => Shortcut::new(Key::F4),
        "f5" => Shortcut::new(Key::F5),
        "f6" => Shortcut::new(Key::F6),
        "f7" => Shortcut::new(Key::F7),
        "f8" => Shortcut::new(Key::F8),
        "f9" => Shortcut::new(Key::F9),
        "f10" => Shortcut::new(Key::F10),
        "f11" => Shortcut::new(Key::F11),
        "f12" => Shortcut::new(Key::F12),
        _ => {
            let mut chars = key.chars();
            let ch = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            Shortcut::new(ch)
        }
    };
    for m in parts {
        sc = match m.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => sc.ctrl(),
            "alt" => sc.alt(),
            "shift" => sc.shift(),
            _ => return None,
        };
    }
    Some(sc)
}

fn menu_icon_name(name: &str) -> Option<IconName> {
    Some(match name {
        "Clock" => IconName::Clock,
        "Compass" => IconName::Compass,
        "Contrast" => IconName::Contrast,
        "DownloadLine" => IconName::DownloadLine,
        "EyeOff" => IconName::EyeOff,
        "FolderOpen" => IconName::FolderOpen,
        "Gift" => IconName::Gift,
        "Globe" => IconName::Globe,
        "Heart" => IconName::Heart,
        "Help" => IconName::Help,
        "Info" => IconName::Info,
        "LogOut" => IconName::LogOut,
        "Palette" => IconName::Palette,
        "Pin" => IconName::Pin,
        "Play" => IconName::Play,
        "Refresh" => IconName::Refresh,
        "RotateCcw" => IconName::RotateCcw,
        "Save" => IconName::Save,
        "Settings" => IconName::Settings,
        "Shield" => IconName::Shield,
        "Terminal" => IconName::Terminal,
        "Upload" => IconName::Upload,
        _ => return None,
    })
}

#[derive(Clone)]
enum MenuBarAction {
    Command(Command),
    CloseAll(Vec<u64>),
    FocusWindow { id: u64, title: String },
}

impl App {
    fn menu_bar_icon(
        &mut self,
        obj: &serde_json::Map<String, serde_json::Value>,
        geek_assets: bool,
        vector_icons: bool,
    ) -> Option<IconSource> {
        let named_icon = if geek_assets && !vector_icons {
            None
        } else {
            obj.get("icon_name")
                .and_then(|v| v.as_str())
                .and_then(menu_icon_name)
        };
        if let Some(name) = named_icon {
            return Some(IconSource::Named(name));
        }
        obj.get("icon")
            .and_then(|v| v.as_str())
            .and_then(|path| self.icons.get(path))
            .map(IconSource::Bitmap)
    }

    fn menu_bar_entry(
        &mut self,
        item: &serde_json::Value,
        geek_assets: bool,
        vector_icons: bool,
    ) -> Option<menu::MenuEntry<MenuBarAction>> {
        if item.as_str() == Some("-") {
            return Some(menu::MenuEntry::Separator);
        }
        let obj = item.as_object()?;
        let raw_label = obj.get("label").and_then(|v| v.as_str()).unwrap_or("");
        let label = menu::strip_mnemonic(&tr(raw_label));
        let icon = self.menu_bar_icon(obj, geek_assets, vector_icons);
        let disabled = obj
            .get("disabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(sub) = obj.get("sub").and_then(|v| v.as_array()) {
            let entries = sub
                .iter()
                .filter_map(|child| self.menu_bar_entry(child, geek_assets, vector_icons))
                .collect();
            return Some(menu::MenuEntry::Submenu {
                label,
                icon,
                enabled: !disabled,
                entries,
            });
        }
        let action_name = obj.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let Some(command) = Command::from_action(action_name) else {
            return None;
        };
        let action = MenuBarAction::Command(command);
        let shortcut_text = obj.get("shortcut").and_then(|v| v.as_str());
        let shortcut = shortcut_text.and_then(parse_shortcut);
        let mut entry = menu::MenuItemSpec::new(action, label).enabled(!disabled);
        if let Some(shortcut) = shortcut {
            entry = entry.shortcut(shortcut);
        } else if let Some(text) = shortcut_text {
            entry = entry.description(text.to_owned());
        }
        if let Some(icon) = icon {
            entry = entry.icon(icon);
        }
        if let Some(check) = obj.get("check").and_then(|v| v.as_str()) {
            entry = entry.checked(Some(self.check_state(check)));
        }
        Some(menu::MenuEntry::Item(entry))
    }

    fn menu_bar_spec(
        &mut self,
        items: &[serde_json::Value],
        geek_assets: bool,
        vector_icons: bool,
    ) -> menu::MenuSpec<MenuBarAction> {
        let mut entries = Vec::new();
        for item in items {
            let win_item = item
                .as_object()
                .and_then(|obj| obj.get("winItem"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if win_item {
                let mut children: Vec<_> = self
                    .windows
                    .values()
                    .filter(|window| window.seen_open)
                    .collect();
                children.sort_by_key(|window| window.id);
                let child_ids: Vec<u64> = children.iter().map(|window| window.id).collect();
                let has_children = !child_ids.is_empty();
                let mut close = menu::MenuItemSpec::new(
                    MenuBarAction::CloseAll(child_ids),
                    t!("close_all_windows").to_string(),
                );
                close.enabled = has_children;
                entries.push(menu::MenuEntry::Item(close));
                if has_children {
                    entries.push(menu::MenuEntry::Separator);
                }
                for child in children {
                    let mut entry = menu::MenuItemSpec::new(
                        MenuBarAction::FocusWindow {
                            id: child.id,
                            title: child.title.clone(),
                        },
                        child.title.clone(),
                    );
                    if let Some(icon) = child.icon.as_ref() {
                        entry.icon = Some(IconSource::Bitmap(icon.clone()));
                    }
                    entries.push(menu::MenuEntry::Item(entry));
                }
                continue;
            }
            if let Some(entry) = self.menu_bar_entry(item, geek_assets, vector_icons) {
                entries.push(entry);
            }
        }
        menu::MenuSpec { entries }
    }

    fn handle_menu_bar_action(&mut self, ui: &mut Ui<'_>, action: MenuBarAction) {
        match action {
            MenuBarAction::Command(command) => self.dispatch(ui, command),
            MenuBarAction::CloseAll(ids) => {
                self.pending_close_windows = ids;
            }
            MenuBarAction::FocusWindow { id, title } => {
                ui.open_window(cpui::Window::named(("win", id)), cpui::Options::new(title));
            }
        }
    }

    pub fn render_menubar(&mut self, ui: &mut Ui<'_>) {
        let menus = std::sync::Arc::clone(&self.data.menus);
        let dark = ui.theme().is_dark();
        let geek_assets = theme::uses_classic_bitmap_icons();
        let vector_icons = dark || !theme::uses_classic_bitmap_icons();
        let mut chosen = None;
        let mut bar = ui.menu_bar();
        if let Some(colors) = theme::menu_bar_colors() {
            bar = bar
                .bg(colors.bg)
                .text_color(colors.fg)
                .hover_bg(colors.hover_bg)
                .border(colors.border);
        }
        bar.children(|ui| {
            for menu in menus.iter() {
                let Some(m) = menu.as_object() else { continue };
                let raw_label = m.get("label").and_then(|v| v.as_str()).unwrap_or("");
                let label = menu::strip_mnemonic(&tr(raw_label));
                let items = m
                    .get("items")
                    .and_then(|v| v.as_array())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                ui.menu(label).children(|ui| {
                    let spec = self.menu_bar_spec(items, geek_assets, vector_icons);
                    if let Some(action) = menu::render_menu_spec(ui, &spec) {
                        chosen = Some(action);
                    }
                });
            }
        });
        if let Some(action) = chosen {
            self.handle_menu_bar_action(ui, action);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::menu_icon_name;
    use crate::ui::icons::Icons;

    fn check_items(items: &[serde_json::Value], icons: &Icons) {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if let Some(icon) = obj.get("icon").and_then(|value| value.as_str()) {
                assert!(
                    icons.contains(icon),
                    "menu item {:?} references missing icon asset {icon}",
                    obj.get("label")
                );
                let icon_name = obj
                    .get("icon_name")
                    .and_then(|value| value.as_str())
                    .unwrap_or_else(|| {
                        panic!(
                            "menu item {:?} is missing icon_name for cold moon theme",
                            obj.get("label")
                        )
                    });
                assert!(
                    menu_icon_name(icon_name).is_some(),
                    "menu item {:?} has unknown icon_name {icon_name}",
                    obj.get("label")
                );
            }
            if let Some(sub) = obj.get("sub").and_then(|value| value.as_array()) {
                check_items(sub, icons);
            }
        }
    }

    #[test]
    fn menu_actions_all_map_to_known_commands() {
        fn walk(items: &[serde_json::Value]) {
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                if let Some(sub) = obj.get("sub").and_then(|value| value.as_array()) {
                    walk(sub);
                    continue;
                }
                if obj
                    .get("winItem")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false)
                {
                    continue;
                }
                let action = obj
                    .get("action")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                assert!(
                    crate::commands::Command::from_action(action).is_some(),
                    "menu item {:?} has unknown action {action:?}",
                    obj.get("label")
                );
            }
        }
        let data = crate::data::Data::load();
        for menu in data.menus.iter() {
            if let Some(items) = menu.get("items").and_then(|value| value.as_array()) {
                walk(items);
            }
        }
    }

    #[test]
    fn unknown_actions_are_rejected_instead_of_demo_toast() {
        assert!(crate::commands::Command::from_action("").is_none());
        assert!(crate::commands::Command::from_action("unknownAction").is_none());
        assert!(crate::commands::Command::from_action("plugins").is_none());
        assert!(crate::commands::Command::from_action("aiAssistant").is_none());
    }

    #[test]
    fn menu_icons_exist_and_have_theme_variants() {
        let data = crate::data::Data::load();
        let icons = Icons::new();
        for menu in data.menus.iter() {
            if let Some(items) = menu.get("items").and_then(|value| value.as_array()) {
                check_items(items, &icons);
            }
        }
    }
}
