use super::*;

impl App {
    /// 渲染此前以 `show_filter = false` 绘制的表格的过滤栏（用于在表格与过滤栏之间插入自定义行）。
    pub fn table_filter_bar_for_host(&mut self, ui: &mut Ui<'_>, host: &str) {
        let width_key = table_layout_key(host);
        let count = self.table_filtered_count.get(host).copied().unwrap_or(0);
        let headers = self
            .table_filter_headers
            .get(host)
            .cloned()
            .unwrap_or_default();
        self.table_filter_bar(ui, host, &width_key, count, &headers);
    }

    pub(crate) fn table_filter_bar(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        regex_key: &str,
        count: usize,
        headers: &[(usize, String)],
    ) {
        let mut filter_type = self.table_filter_type.get(host).copied().unwrap_or(0);
        let mut filter = self.table_filter.get(host).cloned().unwrap_or_default();
        let mut regex = self.table_regex.get(regex_key).copied().unwrap_or(true);
        let options: Vec<(usize, String)> = std::iter::once((0, t!("all").to_string()))
            .chain(
                headers
                    .iter()
                    .map(|(source, header)| (source + 1, header.clone())),
            )
            .collect();
        let handle_pid = host
            .strip_prefix("prop")
            .and_then(|rest| rest.strip_suffix("-3"))
            .and_then(|pid| pid.parse::<u32>().ok());
        let current_handle_kind = self.handle_kind_filters.get(host).cloned().flatten();
        let mut handle_kind_options: Vec<(usize, String)> = Vec::new();
        let mut handle_kind_index = 0usize;
        if let Some(pid) = handle_pid {
            handle_kind_options.push((0, t!("all_types").to_string()));
            let mut kinds: Vec<String> = self
                .proc_details
                .get(&pid)
                .map(|details| {
                    details
                        .handle_records
                        .iter()
                        .map(|record| record.kind.clone())
                        .filter(|kind| !kind.trim().is_empty())
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect()
                })
                .unwrap_or_default();
            if let Some(current) = current_handle_kind.as_ref()
                && !kinds.contains(current)
            {
                kinds.push(current.clone());
            }
            for kind in kinds {
                handle_kind_options.push((handle_kind_options.len(), kind));
            }
            if let Some(current) = current_handle_kind.as_ref() {
                handle_kind_index = handle_kind_options
                    .iter()
                    .position(|(_, label)| label == current)
                    .unwrap_or(0);
            }
        }
        let is_firewall = self.data.table_key_for(host) == Some("firewall");
        let is_ports = self.data.table_key_for(host) == Some("ports");
        let is_monitor = matches!(
            self.data.table_key_for(host),
            Some("monEtw" | "monCallback" | "monIntercept")
        );
        let filter_placeholder = if is_monitor {
            t!("enter_filter_text_press_enter_to_save_se_5c39372c")
        } else {
            t!("enter_filter_text")
        };
        let count_text = if is_monitor {
            let total = self
                .data
                .table_key_for(host)
                .and_then(|key| self.data.tables.get(key))
                .map(|def| def.rows.len())
                .unwrap_or(0);
            format!("{}: {count} / {total}", t!("count"))
        } else {
            format!("{}: {count}", t!("count"))
        };
        let firewall_enabled = self.firewall_enabled;
        let mut toggle_firewall: Option<bool> = None;
        let mut port_v4 = self.port_filter_v4;
        let mut port_v6 = self.port_filter_v6;
        let mut port_tcp_listen = self.port_filter_tcp_listen;
        let mut port_tcp_conn = self.port_filter_tcp_conn;
        let mut port_udp = self.port_filter_udp;
        self.begin_filter_input(ui, host);
        let mut filter_response = None;
        ui.row().w_fill().gap(6).p(4).items_center().children(|ui| {
            ui.select(&mut filter_type, &options).small();
            filter_response = Some(
                ui.text_input(&mut filter)
                    .placeholder(filter_placeholder)
                    .small()
                    .w_fill()
                    .response(),
            );
            ui.checkbox(&mut regex, t!("regex"));
            if handle_pid.is_some() {
                ui.vertical_separator();
                ui.text(t!("handle_type").to_string());
                ui.select(&mut handle_kind_index, &handle_kind_options)
                    .small();
            }
            ui.text(count_text).muted();
            if is_ports {
                ui.vertical_separator();
                ui.checkbox(&mut port_v4, t!("ipv4"));
                ui.checkbox(&mut port_v6, t!("ipv6"));
                ui.vertical_separator();
                ui.checkbox(&mut port_tcp_listen, t!("tcp_listen"));
                ui.checkbox(&mut port_tcp_conn, t!("tcp_connection"));
                ui.checkbox(&mut port_udp, t!("udp_listen"));
            }
            if is_firewall {
                if ui
                    .button(t!("enable_firewall").to_string())
                    .small()
                    .disabled(matches!(firewall_enabled, Some(true)))
                    .clicked()
                {
                    toggle_firewall = Some(true);
                }
                if ui
                    .button(t!("disable_firewall").to_string())
                    .small()
                    .disabled(matches!(firewall_enabled, Some(false)))
                    .clicked()
                {
                    toggle_firewall = Some(false);
                }
            }
        });
        if let Some(response) = filter_response.as_ref() {
            self.register_filter_input(ui, host, response, &filter);
        }
        self.table_filter_type.insert(host.to_owned(), filter_type);
        self.table_filter.insert(host.to_owned(), filter);
        self.table_regex.insert(regex_key.to_owned(), regex);
        if handle_pid.is_some() {
            let next_kind = if handle_kind_index == 0 {
                None
            } else {
                handle_kind_options
                    .get(handle_kind_index)
                    .map(|(_, label)| label.clone())
            };
            self.handle_kind_filters.insert(host.to_owned(), next_kind);
        }
        if is_ports {
            self.port_filter_v4 = port_v4;
            self.port_filter_v6 = port_v6;
            self.port_filter_tcp_listen = port_tcp_listen;
            self.port_filter_tcp_conn = port_tcp_conn;
            self.port_filter_udp = port_udp;
        }
        if let Some(enabled) = toggle_firewall {
            let request = crate::application::network::FirewallToggleRequest::new(enabled)
                .with_origin(crate::application::operation::UiOrigin {
                    page: "firewall",
                    entry: "toolbar_toggle",
                });
            if self.execute_user(Ok(request)).completed().is_some() {
                self.firewall_enabled = Some(enabled);
                if enabled {
                    log::info!("Firewall enabled");
                } else {
                    log::info!("Firewall disabled");
                }
                self.notify_toast(Some(ToastMessage::info(
                    t!(if enabled {
                        "windows_firewall_enabled"
                    } else {
                        "windows_firewall_disabled"
                    })
                    .to_string(),
                )));
            }
        }
    }
}
