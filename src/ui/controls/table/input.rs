use super::*;

impl App {
    fn redirectable_table_input(ui: &Ui<'_>) -> Option<TableRedirectInput> {
        let input = ui.input();
        if !input.preedit.is_empty() {
            return Some(TableRedirectInput::Text);
        }
        // 带 Ctrl/Alt/Command 的组合键留给菜单和快捷键，不抢走。
        if input
            .shortcuts
            .iter()
            .any(|shortcut| shortcut.mods.cmd || shortcut.mods.ctrl || shortcut.mods.alt)
        {
            return None;
        }
        if input.text.chars().any(|ch| !ch.is_control()) {
            return Some(TableRedirectInput::Text);
        }
        if input.shortcuts.iter().any(|&shortcut| {
            matches!(shortcut.key, cpui::KeyCode::Named(Key::Backspace))
                && ui.shortcut_pressed(shortcut)
        }) {
            return Some(TableRedirectInput::Backspace);
        }
        None
    }

    pub(crate) fn sync_filter_host_panel(&mut self, host: &str, mark_present: bool) {
        let panel = match self.filter_panel_context.as_deref() {
            Some(panel) => panel,
            None => host,
        };
        if self.filter_host_panels.get(host).map(String::as_str) != Some(panel) {
            self.filter_host_panels
                .insert(host.to_owned(), panel.to_owned());
        }
        if mark_present && !self.page_filter_panels.iter().any(|p| p == panel) {
            self.page_filter_panels.push(panel.to_owned());
        }
    }

    pub(crate) fn register_table_response(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        response: &Response,
    ) {
        self.sync_filter_host_panel(host, false);
        let was_focused = self
            .table_responses
            .get(host)
            .is_some_and(|previous| previous.id() == response.id() && previous.focused());
        self.table_responses.insert(host.to_owned(), *response);
        if response.focused() && !was_focused {
            if let Some(panel) = self.filter_host_panels.get(host).cloned() {
                self.note_filter_panel_interaction(&panel);
            }
        }
        if self
            .pending_filter_table_focus
            .as_ref()
            .is_some_and(|(window, pending, _, _)| {
                *window == self.current_filter_window && pending == host
            })
        {
            // 过滤框删空时表格可能正处在“无匹配行”而未渲染，等它重新出现再还焦点。
            self.pending_filter_table_focus = None;
            ui.focus(response);
            self.filter_redirect_this_pass = true;
        }
    }

    /// 过滤输入框构建之前调用：若对应列表正持有键盘焦点且输入了内容，把焦点请求
    /// 发给上一帧的过滤输入框，由 cpui 的聚焦输入暂存/重放机制送入字符。
    pub(crate) fn begin_filter_input(&mut self, ui: &mut Ui<'_>, host: &str) {
        if !self.settings.table_typing_focus_filter || ui.context_menu_open() {
            return;
        }
        let Some(table) = self.table_responses.get(host).copied() else {
            return;
        };
        if !table.focused() {
            return;
        }
        let Some(input) = Self::redirectable_table_input(ui) else {
            return;
        };
        if input == TableRedirectInput::Backspace
            && self
                .filter_snapshots
                .get(host)
                .is_none_or(|(len, _)| *len == 0)
        {
            // 过滤框本身为空时，Backspace 不应该把焦点吸进过滤框。
            return;
        }
        let host_panel = self
            .filter_host_panels
            .get(host)
            .map(String::as_str)
            .unwrap_or(host);
        if let Some(active) = self.active_filter_panel.as_deref()
            && active != host_panel
            && self.filter_panel_present(active)
        {
            // 另一个面板是当前焦点/交互区域（例如点击了下方属性面板的标签），
            // 旧列表残留的焦点不应把输入拉回上方过滤框。
            return;
        }
        if let Some(filter) = self.filter_responses.get(host).copied() {
            ui.focus(&filter);
            self.filter_redirect_this_pass = true;
        }
    }

    pub(crate) fn register_filter_input(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        response: &Response,
        value: &str,
    ) {
        // 过滤框内的 Escape 会先由 cpui 清除焦点，这里根据上一帧焦点状态接住它并把
        // 焦点还给列表；若补全弹层打开，Escape 已被弹层消费，不会走到这里。
        self.sync_filter_host_panel(host, true);
        let was_focused = self
            .filter_responses
            .get(host)
            .is_some_and(|previous| previous.id() == response.id() && previous.focused());
        let previous_len = self
            .filter_snapshots
            .get(host)
            .map(|(len, _)| *len)
            .unwrap_or(0);
        self.filter_responses.insert(host.to_owned(), *response);
        let last_start = value
            .char_indices()
            .next_back()
            .map(|(i, _)| i)
            .unwrap_or(0);
        self.filter_snapshots
            .insert(host.to_owned(), (value.len(), last_start));
        if !self
            .page_filter_hosts
            .iter()
            .any(|existing| existing == host)
        {
            self.page_filter_hosts.push(host.to_owned());
        }
        if response.focused() && !was_focused {
            if let Some(panel) = self.filter_host_panels.get(host).cloned() {
                self.note_filter_panel_interaction(&panel);
            }
        }
        if !self.settings.table_typing_focus_filter || ui.context_menu_open() {
            return;
        }
        if previous_len == 0
            && !value.is_empty()
            && !self.filter_selection_before.contains_key(host)
        {
            // 开始过滤前记录当前选中表项；清除过滤词时据此恢复。
            let selected = self.selected_row_keys.get(host).cloned().flatten();
            self.filter_selection_before
                .insert(host.to_owned(), selected);
        }
        if let Some((window, pending, pending_pass, _)) = self.pending_filter_table_focus.as_ref()
            && *window == self.current_filter_window
            && pending == host
            && *pending_pass != self.filter_pass
            && response.focused()
            && (response.changed() || !was_focused)
        {
            // 表格尚未出现时用户又重新编辑/聚焦过滤框，取消延迟还焦点。
            self.pending_filter_table_focus = None;
        }
        // 过滤框在焦点重放或同一帧多 pass 中删空时，上一 pass 可能还不算聚焦，
        // 按键也可能只存在于 cpui 的持有输入里；按“非空 -> 空且当前聚焦”判断。
        if previous_len > 0 && value.is_empty() && response.focused() {
            // 延迟到下一 pass 的表格注册时再 focus：此时按键输入已被清理，
            // cpui 不会把列表当作键盘焦点来源去绘制整块焦点框，同时也避免表格
            // 因 0 行未渲染而拿到过期响应。
            self.pending_filter_table_focus = Some((
                self.current_filter_window,
                host.to_owned(),
                self.filter_pass,
                FilterSelectionReturn::Restore,
            ));
            self.filter_redirect_this_pass = true;
            return;
        }
        if was_focused && ui.take_key(Key::Escape) {
            self.filter_selection_before.remove(host);
            self.pending_filter_table_focus = Some((
                self.current_filter_window,
                host.to_owned(),
                self.filter_pass,
                FilterSelectionReturn::Clear,
            ));
            self.filter_redirect_this_pass = true;
        }
    }

    pub(crate) fn table_gutter_enabled(&self, key: &str) -> bool {
        self.table_gutter.get(key).copied().unwrap_or(false)
    }

    pub(crate) fn update_table_gutter(&mut self, ui: &mut Ui<'_>, key: &str, response: &Response) {
        let vertical = ui
            .scroll_metrics(response)
            .is_some_and(|metrics| metrics.extent > metrics.viewport + 0.5);
        let horizontal = ui
            .scroll_metrics_x(response)
            .is_some_and(|metrics| metrics.extent > metrics.viewport + 0.5);
        let needs = vertical || horizontal;
        if self.table_gutter.get(key).copied().unwrap_or(false) != needs {
            self.table_gutter.insert(key.to_owned(), needs);
            ui.request_repaint();
        }
    }
}
