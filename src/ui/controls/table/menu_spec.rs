use super::*;
use crate::ui::controls::menu::{MenuEntry, MenuItemSpec, MenuSpec};

/// 构造表格上下文菜单时的当前行/表状态。
pub(crate) struct TableMenuContext<'a> {
    pub menu_key: &'a str,
    pub cells: Option<&'a [String]>,
    pub rows_empty: bool,
    pub empty_table: bool,
}

fn default_ctx_items() -> Vec<Value> {
    vec![
        Value::String("刷新".into()),
        Value::String("-".into()),
        serde_json::json!({
            "label": "复制",
            "sub": ["复制单格", "复制选中行", "复制全部数据"]
        }),
    ]
}

/// 把 `extras.json` 的 `CTX` 菜单项转换为统一菜单模型。
///
/// `action` 保留原始菜单标签（与 `handle_table_ctx` 的匹配口径一致），
/// `label` 才是经过本地化和助记符清理的显示文案。
pub(crate) fn ctx_items_to_menu_spec(items: &[Value]) -> MenuSpec<String> {
    let mut spec = MenuSpec::new();
    for item in items {
        if let Some(text) = item.as_str() {
            if text == "-" {
                spec.entries.push(MenuEntry::Separator);
            } else {
                spec.entries.push(MenuEntry::Item(MenuItemSpec::new(
                    text.to_owned(),
                    menu::strip_mnemonic(&tr(text)),
                )));
            }
            continue;
        }
        let Some(object) = item.as_object() else {
            continue;
        };
        let raw_label = object
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let label = menu::strip_mnemonic(&tr(raw_label));
        let disabled = object
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let checked = object.get("checked").and_then(Value::as_bool);
        let shortcut_text = object.get("shortcut").and_then(Value::as_str);
        let parsed_shortcut = shortcut_text.and_then(crate::ui::parse_shortcut);
        let description = object
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                shortcut_text
                    .filter(|_| parsed_shortcut.is_none())
                    .map(str::to_owned)
            });
        if let Some(sub) = object.get("sub").and_then(Value::as_array) {
            let children = ctx_items_to_menu_spec(sub).entries;
            spec.entries.push(MenuEntry::Submenu {
                label,
                icon: None,
                enabled: !disabled,
                entries: children,
            });
        } else {
            let mut entry = MenuItemSpec::new(raw_label.to_owned(), label);
            entry.shortcut = parsed_shortcut;
            entry.enabled = !disabled;
            entry.checked = checked;
            entry.description = description;
            spec.entries.push(MenuEntry::Item(entry));
        }
    }
    spec
}

impl App {
    fn table_menu_disabled(&self, menu_key: &str, label: &str, ctx: &TableMenuContext<'_>) -> bool {
        let cells = ctx.cells;
        let disabled = match menu_key {
            "scan_res" => {
                let memory_scan = self.scan_mem_target().is_some();
                let has_icon = self.scan_res_ico_bytes.is_some();
                let has_bytes = !self.scan_res_bytes.is_empty();
                let can_delete = !memory_scan && self.scan_res_key.is_some();
                (memory_scan && matches!(label, "删除资源..." | "修改 PE 图标..."))
                    || (label == "删除资源..." && !can_delete)
                    || (label == "导出资源..." && !has_bytes)
                    || (label == "导出 PE 图标..." && !has_icon)
            }
            "p_memory" => {
                let has_row = cells.is_some();
                let module_path = cells
                    .and_then(|cells| cells.get(7))
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .is_some();
                let executable = cells
                    .and_then(|cells| cells.get(3))
                    .is_some_and(|state| state == "MEM_COMMIT")
                    && cells
                        .and_then(|cells| cells.get(2))
                        .is_some_and(|protect| protect.contains('X'));
                match label {
                    "查看内存" | "Dump内存" | "扫描模块内存" | "修改内存属性" => {
                        !has_row
                    }
                    "查看VAD" => !has_row,
                    "查看进程页表" => {
                        !has_row || !crate::windows::kernel::driver_control::driver_available()
                    }
                    "OEP 对比" => !module_path,
                    "转储为 PE..." => !has_row || !executable,
                    "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性" => {
                        !module_path
                    }
                    _ => false,
                }
            }
            "p_module" => {
                let base = cells
                    .and_then(|cells| cells.get(crate::domain::process_details::MODULE_COL_BASE))
                    .and_then(|value| parse_hex_address(value))
                    .filter(|address| *address != 0);
                let path = cells
                    .and_then(|cells| cells.get(crate::domain::process_details::MODULE_COL_PATH))
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .is_some();
                match label {
                    "OEP 对比" => base.is_none() || !path,
                    "转储模块 PE" | "转储模块 PE..." | "查看内存" | "卸载模块" => {
                        base.is_none()
                    }
                    "校验签名" | "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性" => {
                        !path
                    }
                    _ => false,
                }
            }
            "p_thread" => {
                let has_row = cells.is_some();
                let tid = cells
                    .and_then(|cells| cells.get(crate::domain::process_details::THREAD_COL_TID))
                    .is_some_and(|value| value.trim().parse::<u32>().is_ok());
                let address = cells
                    .and_then(|cells| cells.get(crate::domain::process_details::THREAD_COL_ADDRESS))
                    .and_then(|value| parse_hex_address(value))
                    .filter(|address| *address != 0);
                let path = cells
                    .and_then(|cells| cells.get(crate::domain::process_details::THREAD_COL_PATH))
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .is_some();
                match label {
                    "挂起线程" | "恢复线程" | "结束线程" | "查看基本信息" | "查看TEB"
                    | "查看ETHREAD" | "查看线程栈" => !has_row || !tid,
                    "反汇编地址" | "查看入口内存区域" => address.is_none(),
                    "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性" => {
                        !path
                    }
                    _ => false,
                }
            }
            "k_objcallback" => {
                let has_row = cells.is_some();
                let enabled = cells
                    .and_then(|cells| cells.get(2))
                    .is_some_and(|value| value.trim() == "Enabled");
                match label {
                    "移除回调" => !has_row,
                    "禁用回调" => !has_row || !enabled,
                    "启用回调" => !has_row || enabled,
                    _ => false,
                }
            }
            "p_network" => ctx.rows_empty && label == "导出数据",
            "k_av" => {
                let status = cells
                    .and_then(|cells| cells.get(1))
                    .map(|value| value.trim())
                    .unwrap_or("");
                let is_enabled = status == "已启用";
                let is_disabled = matches!(status, "已禁用" | "已暂停");
                cells.is_none()
                    || (label == "启用" && is_enabled)
                    || (label == "禁用" && is_disabled)
            }
            "k_route" => {
                let has_row = cells.is_some();
                let route_disabled = cells.is_some_and(|cells| self.route_is_disabled(cells));
                match label {
                    "禁用路由" => !has_row || route_disabled,
                    "恢复路由" => !has_row || !route_disabled,
                    _ => false,
                }
            }
            _ => false,
        };
        disabled || self.empty_table_menu_disabled(menu_key, label, ctx.empty_table)
    }

    fn empty_table_menu_disabled(&self, menu_key: &str, label: &str, empty_table: bool) -> bool {
        if !empty_table {
            return false;
        }
        match menu_key {
            "k_defender_excl" => label == "删除所选",
            "k_unlock" => matches!(label, "全部解锁" | "扫描文件" | "结束进程"),
            "k_kdebugcb" => matches!(
                label,
                "移除回调"
                    | "反汇编地址"
                    | "扫描文件"
                    | "定位到文件管理"
                    | "定位到资源管理器"
                    | "属性"
            ),
            "k_kplugins" => matches!(
                label,
                "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性"
            ),
            "k_minifilterOps" => label == "反汇编地址",
            _ => false,
        }
    }

    fn table_menu_checked(&self, menu_key: &str, label: &str) -> Option<bool> {
        match (menu_key, label) {
            (_, "不显示系统模块") => Some(match menu_key {
                "p_thread" | "thread_stack" => self.thread_hide_system_module,
                "p_module" => self.module_hide_system_module,
                key => self
                    .table_hide_system_modules
                    .get(key)
                    .copied()
                    .unwrap_or(false),
            }),
            ("k_guihook", "仅显示全局钩子") => Some(self.gui_global_hooks_only),
            ("p_handle", "隐藏无名称") => Some(self.handle_hide_unnamed),
            ("p_memory", "隐藏未提交内存") => Some(self.memory_hide_uncommitted),
            ("p_memory", "隐藏不可执行内存") => Some(self.memory_hide_non_exec),
            ("p_memory", "隐藏非模块内存") => Some(self.memory_hide_non_module),
            ("p_memory", "隐藏释放区域") => Some(self.memory_hide_free),
            ("p_thread", "高亮非模块线程") => Some(self.thread_highlight_non_module),
            ("p_thread", "仅显示非模块线程") => Some(self.thread_non_module_only),
            ("k_port", "动态刷新（1秒）") | ("p_network", "动态刷新（1秒）") => {
                Some(self.network_auto_refresh)
            }
            ("proc", "不显示系统进程") => Some(self.proc_hide_system),
            ("proc", "暴力搜索进程ID") => Some(self.proc_brute_pid),
            _ => None,
        }
    }

    fn apply_table_menu_dynamic(
        &self,
        entries: &mut [MenuEntry<String>],
        ctx: &TableMenuContext<'_>,
    ) {
        for entry in entries {
            match entry {
                MenuEntry::Item(item) => {
                    if self.table_menu_disabled(ctx.menu_key, &item.action, ctx) {
                        item.enabled = false;
                        if ctx.menu_key == "p_memory" && item.action == "查看进程页表" {
                            item.description = Some(t!("kernel_driver_required").to_string());
                        }
                    }
                    if let Some(checked) = self.table_menu_checked(ctx.menu_key, &item.action) {
                        item.checked = Some(checked);
                    }
                }
                MenuEntry::Submenu { entries, .. } => {
                    self.apply_table_menu_dynamic(entries, ctx);
                }
                MenuEntry::Separator => {}
            }
        }
    }

    /// 根据当前行/表状态构造表格右键菜单的最终有效 spec。
    pub(crate) fn table_menu_spec(&self, ctx: &TableMenuContext<'_>) -> MenuSpec<String> {
        let items = self
            .data
            .extras
            .ctx
            .get(ctx.menu_key)
            .cloned()
            .unwrap_or_else(default_ctx_items);
        let mut spec = ctx_items_to_menu_spec(&items);
        if matches!(ctx.menu_key, "scan_import" | "scan_export") {
            let has_demangle = spec
                .entries
                .iter()
                .any(|entry| matches!(entry, MenuEntry::Item(item) if item.action == "Demangle"));
            if !has_demangle {
                spec.entries.insert(0, MenuEntry::Separator);
                spec.entries.insert(
                    0,
                    MenuEntry::Item(MenuItemSpec::new(
                        "Demangle".to_owned(),
                        menu::strip_mnemonic(&tr("Demangle")),
                    )),
                );
            }
        }
        self.apply_table_menu_dynamic(&mut spec.entries, ctx);
        spec
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::controls::menu::MenuItemSpec;

    fn find<'a>(
        entries: &'a [MenuEntry<String>],
        action: &str,
    ) -> Option<&'a MenuItemSpec<String>> {
        for entry in entries {
            match entry {
                MenuEntry::Item(item) if item.action == action => return Some(item),
                MenuEntry::Submenu { entries, .. } => {
                    if let Some(found) = find(entries, action) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn item_enabled(spec: &MenuSpec<String>, action: &str) -> bool {
        find(&spec.entries, action)
            .map(|item| item.enabled)
            .unwrap_or(false)
    }

    fn item_checked(spec: &MenuSpec<String>, action: &str) -> Option<bool> {
        find(&spec.entries, action).and_then(|item| item.checked)
    }

    #[test]
    fn antivirus_menu_disables_current_state_action() {
        let app = App::default();
        let enabled_cells = vec![String::new(), "已启用".to_owned()];
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_av",
            cells: Some(&enabled_cells),
            rows_empty: false,
            empty_table: false,
        });
        assert!(!item_enabled(&spec, "启用"));
        assert!(item_enabled(&spec, "禁用"));

        let disabled_cells = vec![String::new(), "已禁用".to_owned()];
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_av",
            cells: Some(&disabled_cells),
            rows_empty: false,
            empty_table: false,
        });
        assert!(item_enabled(&spec, "启用"));
        assert!(!item_enabled(&spec, "禁用"));

        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_av",
            cells: None,
            rows_empty: true,
            empty_table: false,
        });
        assert!(!item_enabled(&spec, "启用"));
        assert!(!item_enabled(&spec, "禁用"));
    }

    #[test]
    fn route_menu_requires_row_and_matches_disabled_state() {
        let app = App::default();
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_route",
            cells: None,
            rows_empty: true,
            empty_table: true,
        });
        assert!(!item_enabled(&spec, "禁用路由"));
        assert!(!item_enabled(&spec, "恢复路由"));

        let cells = vec!["1.2.3.0".to_owned()];
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_route",
            cells: Some(&cells),
            rows_empty: false,
            empty_table: false,
        });
        assert!(item_enabled(&spec, "禁用路由"));
        assert!(!item_enabled(&spec, "恢复路由"));
    }

    #[test]
    fn checked_items_use_dynamic_state_without_affecting_enabled() {
        let mut app = App::default();
        app.proc_hide_system = true;
        app.proc_brute_pid = true;
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "proc",
            cells: None,
            rows_empty: true,
            empty_table: false,
        });
        let hide = find(&spec.entries, "不显示系统进程").expect("hide item");
        assert_eq!(hide.checked, Some(true));
        assert!(hide.enabled);
        assert_eq!(item_checked(&spec, "暴力搜索进程ID"), Some(true));
    }

    #[test]
    fn empty_table_menu_disables_row_dependent_actions() {
        let app = App::default();
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_unlock",
            cells: None,
            rows_empty: true,
            empty_table: true,
        });
        assert!(!item_enabled(&spec, "全部解锁"));
        assert!(item_enabled(&spec, "刷新"));
    }

    #[test]
    fn empty_callback_menu_keeps_actions_available() {
        let app = App::default();
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_callback",
            cells: None,
            rows_empty: true,
            empty_table: true,
        });
        assert!(item_enabled(&spec, "刷新"));
        assert!(item_enabled(&spec, "不显示系统模块"));
        assert!(item_enabled(&spec, "移除回调"));
        assert!(item_enabled(&spec, "复制单格"));
    }

    #[test]
    fn empty_table_global_actions_stay_enabled() {
        let app = App::default();
        let firewall = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_firewall",
            cells: None,
            rows_empty: true,
            empty_table: true,
        });
        assert!(item_enabled(&firewall, "刷新"));
        assert!(item_enabled(&firewall, "添加规则"));

        let spi = app.table_menu_spec(&TableMenuContext {
            menu_key: "k_spi",
            cells: None,
            rows_empty: true,
            empty_table: true,
        });
        assert!(item_enabled(&spi, "备份所有SPI"));
        assert!(item_enabled(&spi, "恢复所有SPI"));
    }

    #[test]
    fn scan_resource_menu_disables_actions_without_resource_data() {
        let app = App::default();
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "scan_res",
            cells: None,
            rows_empty: false,
            empty_table: false,
        });
        assert!(!item_enabled(&spec, "删除资源..."));
        assert!(!item_enabled(&spec, "导出资源..."));
        assert!(!item_enabled(&spec, "导出 PE 图标..."));
    }

    #[test]
    fn memory_menu_has_no_unwired_enabled_items_without_row() {
        fn collect<'a>(entries: &'a [MenuEntry<String>], out: &mut Vec<&'a MenuItemSpec<String>>) {
            for entry in entries {
                match entry {
                    MenuEntry::Item(item) => out.push(item),
                    MenuEntry::Submenu { entries, .. } => collect(entries, out),
                    MenuEntry::Separator => {}
                }
            }
        }
        let app = App::default();
        let spec = app.table_menu_spec(&TableMenuContext {
            menu_key: "p_memory",
            cells: None,
            rows_empty: true,
            empty_table: true,
        });
        let mut items = Vec::new();
        collect(&spec.entries, &mut items);
        let allowed = [
            "刷新",
            "隐藏未提交内存",
            "隐藏不可执行内存",
            "隐藏非模块内存",
            "隐藏释放区域",
            "不显示系统模块",
            "定位内存",
            "复制单格",
            "复制选中行",
            "复制全部数据",
            "导出json",
            "导出txt",
            "导出html",
        ];
        assert!(!items.is_empty());
        for item in items {
            if item.enabled {
                assert!(
                    allowed.contains(&item.action.as_str()),
                    "p_memory item is enabled but unwired: {}",
                    item.action
                );
            }
        }
        assert!(!item_enabled(&spec, "查看进程页表"));
        assert!(!item_enabled(&spec, "查看VAD"));
        assert!(!item_enabled(&spec, "Dump内存"));
        assert!(!item_enabled(&spec, "转储为 PE..."));
        assert!(!item_enabled(&spec, "OEP 对比"));
    }
}
