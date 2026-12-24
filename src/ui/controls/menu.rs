//! 声明式菜单模型与快捷键分发。

use cpui::{IconSource, Response, Shortcut, Ui};

/// 声明式菜单模型：菜单渲染与快捷键分发共用的唯一数据源。
#[derive(Clone, Debug)]
pub struct MenuSpec<A> {
    pub entries: Vec<MenuEntry<A>>,
}

impl<A> Default for MenuSpec<A> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum MenuEntry<A> {
    Item(MenuItemSpec<A>),
    Submenu {
        label: String,
        icon: Option<IconSource>,
        enabled: bool,
        entries: Vec<MenuEntry<A>>,
    },
    Separator,
}

#[derive(Clone, Debug)]
pub struct MenuItemSpec<A> {
    pub action: A,
    pub label: String,
    /// 菜单命令快捷键：菜单里显示，并参与 `dispatch_menu_shortcuts` 匹配。
    pub shortcut: Option<Shortcut>,
    /// 仅用于显示提示的快捷键（例如由控件输入层处理的 Ctrl+C/V/Z/A）。
    pub hint: Option<Shortcut>,
    pub enabled: bool,
    pub checked: Option<bool>,
    pub description: Option<String>,
    pub icon: Option<IconSource>,
}

impl<A> MenuItemSpec<A> {
    pub fn new(action: A, label: impl Into<String>) -> Self {
        Self {
            action,
            label: label.into(),
            shortcut: None,
            hint: None,
            enabled: true,
            checked: None,
            description: None,
            icon: None,
        }
    }

    pub fn shortcut(mut self, shortcut: Shortcut) -> Self {
        self.shortcut = Some(shortcut);
        self
    }

    pub fn hint(mut self, shortcut: Shortcut) -> Self {
        self.hint = Some(shortcut);
        self
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn checked(mut self, checked: Option<bool>) -> Self {
        self.checked = checked;
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn icon(mut self, icon: IconSource) -> Self {
        self.icon = Some(icon);
        self
    }
}

impl<A> MenuSpec<A> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn item(mut self, item: MenuItemSpec<A>) -> Self {
        self.entries.push(MenuEntry::Item(item));
        self
    }

    /// 某个动作在当前菜单中是否可执行（父菜单禁用或自身禁用都返回 false）。
    pub fn is_enabled(&self, action: &A) -> bool
    where
        A: PartialEq,
    {
        fn find<A: PartialEq>(
            entries: &[MenuEntry<A>],
            action: &A,
            parent_enabled: bool,
        ) -> Option<bool> {
            for entry in entries {
                match entry {
                    MenuEntry::Item(item) => {
                        if &item.action == action {
                            return Some(parent_enabled && item.enabled);
                        }
                    }
                    MenuEntry::Submenu {
                        enabled, entries, ..
                    } => {
                        if let Some(found) = find(entries, action, parent_enabled && *enabled) {
                            return Some(found);
                        }
                    }
                    MenuEntry::Separator => {}
                }
            }
            None
        }
        find(&self.entries, action, true).unwrap_or(false)
    }
}

fn render_menu_entries<A: Clone>(ui: &mut Ui<'_>, entries: &[MenuEntry<A>]) -> Option<A> {
    let mut chosen = None;
    for entry in entries {
        match entry {
            MenuEntry::Separator => ui.menu_separator(),
            MenuEntry::Item(item) => {
                let mut element = ui.menu_item(item.label.clone());
                if let Some(icon) = item.icon.as_ref() {
                    element = element.icon(icon.clone());
                }
                if let Some(shortcut) = item.shortcut.or(item.hint) {
                    element = element.shortcut(shortcut);
                }
                if let Some(description) = item.description.as_ref() {
                    element = element.description(description.clone());
                }
                if let Some(checked) = item.checked {
                    // 勾选项在这里按普通命令处理：选择后关闭菜单。
                    element = element.checked(checked).keep_open(false);
                }
                if !item.enabled {
                    element = element.disabled(true);
                }
                if element.clicked() {
                    chosen = Some(item.action.clone());
                }
            }
            MenuEntry::Submenu {
                label,
                icon,
                enabled,
                entries,
            } => {
                let mut submenu = ui.submenu(label.clone());
                if let Some(icon) = icon.as_ref() {
                    submenu = submenu.icon(icon.clone());
                }
                if !enabled {
                    submenu = submenu.disabled(true);
                }
                submenu.children(|ui| {
                    if let Some(action) = render_menu_entries(ui, entries) {
                        chosen = Some(action);
                    }
                });
            }
        }
    }
    chosen
}

/// 在任意 CPUI 菜单容器（下拉菜单、菜单栏等）中渲染 `MenuSpec` 的菜单项。
pub fn render_menu_spec<A: Clone>(ui: &mut Ui<'_>, spec: &MenuSpec<A>) -> Option<A> {
    render_menu_entries(ui, &spec.entries)
}

/// 懒构造版本：只有菜单实际打开或右键触发时才构造 `MenuSpec`，
/// 避免表格/自定义控件在菜单关闭的每一帧都重复解析和翻译菜单数据。
pub fn context_menu_spec_lazy_open<A: Clone>(
    ui: &mut Ui<'_>,
    target: &Response,
    build: impl FnOnce() -> MenuSpec<A>,
) -> (Option<A>, bool) {
    let mut action = None;
    let open = ui
        .context_menu(target)
        .children(|ui| {
            let spec = build();
            action = render_menu_entries(ui, &spec.entries);
        })
        .is_some();
    (action, open)
}

/// 懒构造版本：只有菜单实际打开或右键触发时才构造 `MenuSpec`。
pub fn context_menu_spec_lazy<A: Clone>(
    ui: &mut Ui<'_>,
    target: &Response,
    build: impl FnOnce() -> MenuSpec<A>,
) -> Option<A> {
    context_menu_spec_lazy_open(ui, target, build).0
}

/// 在控件聚焦且菜单未打开时，按 `MenuSpec` 中声明的菜单命令快捷键分发动作。
///
/// `hint` 字段只负责显示，不参与匹配；子菜单父项禁用时其子项也不会响应。
pub fn dispatch_menu_shortcuts<A: Clone>(ui: &Ui<'_>, spec: &MenuSpec<A>) -> Option<A> {
    if ui.context_menu_open() || !ui.window_focused() || ui.input().shortcuts.is_empty() {
        return None;
    }
    fn find<A: Clone>(ui: &Ui<'_>, entries: &[MenuEntry<A>]) -> Option<A> {
        for entry in entries {
            match entry {
                MenuEntry::Item(item) => {
                    if item.enabled
                        && let Some(shortcut) = item.shortcut
                        && ui.shortcut_pressed(shortcut)
                    {
                        return Some(item.action.clone());
                    }
                }
                MenuEntry::Submenu {
                    enabled: true,
                    entries,
                    ..
                } => {
                    if let Some(action) = find(ui, entries) {
                        return Some(action);
                    }
                }
                MenuEntry::Submenu { .. } | MenuEntry::Separator => {}
            }
        }
        None
    }
    find(ui, &spec.entries)
}

/// 去掉菜单文案中由截图识别带入的助记符后缀，例如 `结束进程(E)` → `结束进程`。
pub fn strip_mnemonic(label: &str) -> String {
    let chars: Vec<char> = label.chars().collect();
    let mut out = String::with_capacity(label.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '('
            && index + 2 < chars.len()
            && chars[index + 1].is_ascii_alphabetic()
            && chars[index + 2] == ')'
        {
            index += 3;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// 动作文案归并：菜单来源不同时同一个动作可能只差一两个字（助记符、省略号、
/// 空格、同义措辞）。分发到处理器前统一成唯一规范名，处理器只保留一份分支。
pub fn canonical_action_label(label: &str) -> String {
    let mut text = label.trim().to_string();
    if text
        .chars()
        .any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch))
    {
        text.retain(|ch| !ch.is_whitespace());
    }
    loop {
        let before = text.clone();
        if let Some(stripped) = text.strip_suffix("...") {
            text = stripped.to_string();
        } else if let Some(stripped) = text.strip_suffix('…') {
            text = stripped.to_string();
        }
        let bytes = text.as_bytes();
        let len = bytes.len();
        if len >= 3
            && bytes[len - 1] == b')'
            && bytes[len - 3] == b'('
            && bytes[len - 2].is_ascii_uppercase()
        {
            text.truncate(len - 3);
        }
        if text == before {
            break;
        }
    }
    let canonical = match text.as_str() {
        "反汇编" => "反汇编地址",
        "定位到文件管理器" | "定位文件" => "定位到文件管理",
        "定位到资源管理" => "定位到资源管理器",
        "添加环境变量" => "新增环境变量",
        "注入DLL" => "远程线程注入",
        "转存文件" => "转存到文件",
        "转到服务列表" => "转到服务",
        "一键排除所有磁盘" => "排除所有固定磁盘",
        "最大化窗口" => "最大化",
        "最小化窗口" => "最小化",
        "内存编辑" => "编辑内存",
        "复制文件路径" => "复制完整路径",
        _ => return text,
    };
    canonical.to_string()
}

#[cfg(test)]
mod tests {
    use super::canonical_action_label;

    #[test]
    fn canonical_action_label_merges_aliases() {
        assert_eq!(canonical_action_label("反汇编"), "反汇编地址");
        assert_eq!(canonical_action_label("定位到资源管理"), "定位到资源管理器");
        assert_eq!(canonical_action_label("定位到文件管理器"), "定位到文件管理");
        assert_eq!(canonical_action_label("定位文件(L)"), "定位到文件管理");
        assert_eq!(canonical_action_label("移除 回调"), "移除回调");
        assert_eq!(canonical_action_label("查看 网络连接"), "查看网络连接");
        assert_eq!(
            canonical_action_label("动态刷新（1 秒）"),
            "动态刷新（1秒）"
        );
        assert_eq!(canonical_action_label("内存编辑"), "编辑内存");
        assert_eq!(canonical_action_label("编辑内存(E)"), "编辑内存");
        assert_eq!(canonical_action_label("转储 PE(D)..."), "转储PE");
        assert_eq!(canonical_action_label("转储驱动 PE...(D)"), "转储驱动PE");
        assert_eq!(canonical_action_label("最大化窗口"), "最大化");
        assert_eq!(canonical_action_label("结束进程(E)"), "结束进程");
        assert_eq!(canonical_action_label("转到进程(J)..."), "转到进程");
        assert_eq!(canonical_action_label("删除资源..."), "删除资源");
        assert_eq!(canonical_action_label("移除 RHS 属性"), "移除RHS属性");
        assert_eq!(canonical_action_label("选择进程(PID)"), "选择进程(PID)");
    }
}

#[cfg(test)]
mod selected_item_tests {
    use super::{MenuEntry, MenuItemSpec, MenuSpec, context_menu_spec_lazy_open};
    use cpui::{App as CpuiApp, Context, Key, Offscreen, Rect, Theme, Ui};

    struct Harness {
        target: Rect,
        chosen: u32,
        open: bool,
    }

    impl CpuiApp for Harness {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            let target = ui.button("target").response();
            self.target = target.rect();
            let (action, _) = context_menu_spec_lazy_open(ui, &target, || MenuSpec {
                entries: vec![MenuEntry::Item(
                    MenuItemSpec::new("toggle".to_owned(), "Hide system processes")
                        .checked(Some(false)),
                )],
            });
            if action.is_some() {
                self.chosen += 1;
            }
            self.open = ui.context_menu_open();
        }
    }

    #[test]
    fn choosing_a_checked_menu_item_closes_the_context_menu() {
        let Ok(mut target) = Offscreen::new(400.0, 200.0, 1.0) else {
            return;
        };
        let mut ctx = Context::new(Theme::light());
        let mut harness = Harness {
            target: Rect::default(),
            chosen: 0,
            open: false,
        };
        ctx.frame(&mut target, &mut harness);
        ctx.frame(&mut target, &mut harness);
        let point = (
            harness.target.x + harness.target.w / 2.0,
            harness.target.y + harness.target.h / 2.0,
        );
        ctx.input.pointer = Some(point);
        ctx.frame(&mut target, &mut harness);
        ctx.input.secondary = true;
        ctx.frame(&mut target, &mut harness);
        ctx.input.secondary = false;
        ctx.frame(&mut target, &mut harness);
        assert!(harness.open, "context menu should be open");

        ctx.input.keys.push(Key::Down);
        ctx.frame(&mut target, &mut harness);
        ctx.input.keys.push(Key::Enter);
        ctx.frame(&mut target, &mut harness);
        for _ in 0..3 {
            ctx.frame(&mut target, &mut harness);
        }
        assert_eq!(harness.chosen, 1, "checked menu item should run its action");
        assert!(
            !harness.open,
            "choosing a checked menu item should close the menu"
        );
    }
}

#[cfg(test)]
mod menu_spec_tests {
    use super::{MenuEntry, MenuItemSpec, MenuSpec};

    #[test]
    fn enabled_state_respects_item_and_parent_submenu() {
        let spec = MenuSpec {
            entries: vec![
                MenuEntry::Item(MenuItemSpec::new("enabled".to_owned(), "enabled")),
                MenuEntry::Item(
                    MenuItemSpec::new("disabled".to_owned(), "disabled").enabled(false),
                ),
                MenuEntry::Submenu {
                    label: "sub".into(),
                    icon: None,
                    enabled: false,
                    entries: vec![MenuEntry::Item(MenuItemSpec::new(
                        "child".to_owned(),
                        "child",
                    ))],
                },
            ],
        };
        assert!(spec.is_enabled(&"enabled".to_owned()));
        assert!(!spec.is_enabled(&"disabled".to_owned()));
        assert!(!spec.is_enabled(&"child".to_owned()));
    }

    #[test]
    fn checked_state_does_not_change_enabled_state() {
        let spec = MenuSpec {
            entries: vec![MenuEntry::Item(
                MenuItemSpec::new("toggle".to_owned(), "toggle").checked(Some(true)),
            )],
        };
        assert!(spec.is_enabled(&"toggle".to_owned()));
    }
}

#[cfg(test)]
mod dispatch_tests {
    use super::{MenuEntry, MenuItemSpec, MenuSpec, dispatch_menu_shortcuts};
    use cpui::{App as CpuiApp, Context, Offscreen, Shortcut, Theme, Ui};

    struct Harness {
        chosen: Option<&'static str>,
    }

    impl CpuiApp for Harness {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            let spec = MenuSpec {
                entries: vec![
                    MenuEntry::Item(
                        MenuItemSpec::new("disabled".to_owned(), "disabled")
                            .shortcut(Shortcut::command('d'))
                            .enabled(false),
                    ),
                    MenuEntry::Item(
                        MenuItemSpec::new("enabled".to_owned(), "enabled")
                            .shortcut(Shortcut::command('e')),
                    ),
                    MenuEntry::Item(
                        MenuItemSpec::new("hint-only".to_owned(), "hint")
                            .hint(Shortcut::command('h')),
                    ),
                    MenuEntry::Submenu {
                        label: "sub".into(),
                        icon: None,
                        enabled: false,
                        entries: vec![MenuEntry::Item(
                            MenuItemSpec::new("child".to_owned(), "child")
                                .shortcut(Shortcut::command('s')),
                        )],
                    },
                ],
            };
            if let Some(action) = dispatch_menu_shortcuts(ui, &spec) {
                self.chosen = Some(match action.as_str() {
                    "disabled" => "disabled",
                    "enabled" => "enabled",
                    "child" => "child",
                    _ => "other",
                });
            }
        }
    }

    fn dispatch(key: Shortcut) -> Option<&'static str> {
        let Ok(mut target) = Offscreen::new(400.0, 200.0, 1.0) else {
            return None;
        };
        let mut ctx = Context::new(Theme::light());
        let mut harness = Harness { chosen: None };
        ctx.frame(&mut target, &mut harness);
        ctx.input.shortcuts.push(key);
        ctx.frame(&mut target, &mut harness);
        harness.chosen
    }

    #[test]
    fn dispatch_skips_disabled_hints_and_disabled_submenus() {
        assert_eq!(dispatch(Shortcut::command('d')), None);
        assert_eq!(dispatch(Shortcut::command('e')), Some("enabled"));
        assert_eq!(dispatch(Shortcut::command('h')), None);
        assert_eq!(dispatch(Shortcut::command('s')), None);
    }
}
