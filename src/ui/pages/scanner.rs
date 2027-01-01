use crate::application::error::{AppError, BackgroundError};
use crate::ui::toast::ToastMessage;
use cpui::t;
use cpui::{FileDialog, Style, TableColumn, Ui};

use crate::app::{App, PendingDialogAction};
use crate::ui::controls::menu;
use crate::ui::controls::table::{
    TABLE_COLUMN_GAP, TableMenuContext, selection_cell_background, selection_over, table_row_height,
};
use crate::ui::{nav_sidebar, page_tabs_muted};
use crate::windows::system::pe_resources::{ResourceId, ResourceKey};

const SCAN_KEYS: [&str; 4] = ["general", "pe", "elf", "macho"];

pub struct ResourcePreviewData {
    pub bytes: Vec<u8>,
    pub dump: String,
    pub preview_icon: Option<cpui::Bitmap>,
    pub preview_text: Option<String>,
    pub ico_bytes: Option<Vec<u8>>,
}

pub struct ScanResourcePreviewJob {
    pub key: (u64, usize, u64),
    pub root_type: String,
    pub job: crate::services::background::OneShot<Result<ResourcePreviewData, AppError>>,
}

#[derive(Clone)]
struct ResourceReadContext {
    path: String,
    mem_target: Option<(u32, u64, usize)>,
    size_of_headers: u64,
    sections: Vec<crate::domain::scanner::ScanSection>,
    icons: std::collections::HashMap<u16, (u64, usize)>,
}

impl ResourceReadContext {
    fn rva_to_file_offset(&self, rva: u64) -> Option<u64> {
        if self.size_of_headers > 0 && rva < self.size_of_headers {
            return Some(rva);
        }
        for section in &self.sections {
            let span = section.virtual_size.max(section.raw_size);
            if rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span)
            {
                let delta = rva - section.virtual_address;
                if delta < section.raw_size {
                    return Some(section.raw_pointer.wrapping_add(delta));
                }
            }
        }
        if self.sections.is_empty() {
            return Some(rva);
        }
        None
    }

    fn read_bytes(&self, rva: u64, size: usize) -> Result<Vec<u8>, AppError> {
        let size = size.min(4 * 1024 * 1024);
        if let Some((pid, base, _)) = self.mem_target {
            return crate::windows::kernel::sys_ops::read_process_memory(
                pid,
                base.wrapping_add(rva),
                size,
            )
            .map_err(AppError::from);
        }
        use std::io::{Read, Seek, SeekFrom};
        let offset = self
            .rva_to_file_offset(rva)
            .ok_or_else(|| AppError::backend_other("无法将资源 RVA 映射到文件偏移"))?;
        let mut file = std::fs::File::open(&self.path)
            .map_err(|error| AppError::io("open resource file", error))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|error| AppError::io("seek resource file", error))?;
        let mut buffer = vec![0u8; size];
        let read = file
            .read(&mut buffer)
            .map_err(|error| AppError::io("read resource file", error))?;
        buffer.truncate(read);
        Ok(buffer)
    }

    fn decode_icon(
        &self,
        root_type: &str,
        bytes: &[u8],
    ) -> Option<(cpui::Bitmap, Option<Vec<u8>>)> {
        let lower = root_type.to_ascii_lowercase();
        if lower.contains("group icon") {
            if bytes.len() < 6 {
                return None;
            }
            let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
            let mut entries = Vec::new();
            for index in 0..count.min(256) {
                let start = 6 + index * 14;
                let entry = bytes.get(start..start + 14)?;
                let width = entry[0];
                let height = entry[1];
                let color_count = entry[2];
                let reserved = entry[3];
                let planes = u16::from_le_bytes([entry[4], entry[5]]);
                let bit_count = u16::from_le_bytes([entry[6], entry[7]]);
                let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
                let icon_id = u16::from_le_bytes([entry[12], entry[13]]);
                let Some((rva, size)) = self.icons.get(&icon_id).copied() else {
                    continue;
                };
                let read_size = if bytes_in_res > 0 {
                    size.min(bytes_in_res as usize)
                } else {
                    size
                };
                match self.read_bytes(rva, read_size) {
                    Ok(data) => {
                        entries.push((
                            width,
                            height,
                            color_count,
                            reserved,
                            planes,
                            bit_count,
                            data,
                        ));
                    }
                    Err(error) => {
                        log::warn!("无法读取图标资源：{error}");
                    }
                }
            }
            if entries.is_empty() {
                return None;
            }
            let ico = build_ico_bytes(&entries);
            if let Some(bitmap) = crate::ui::icons::decode_bitmap(&ico, "ico") {
                return Some((bitmap, Some(ico)));
            }
            for entry in &entries {
                if let Some(bitmap) = crate::ui::icons::decode_bitmap(&entry.6, "png") {
                    return Some((bitmap, Some(ico)));
                }
            }
            return None;
        }
        if lower == "icon" || lower.ends_with(" icon") {
            let (width, height, color_count, reserved, planes, bit_count) = icon_entry_info(bytes);
            let ico = build_ico_bytes(&[(
                width,
                height,
                color_count,
                reserved,
                planes,
                bit_count,
                bytes.to_vec(),
            )]);
            if let Some(bitmap) = crate::ui::icons::decode_bitmap(&ico, "ico") {
                return Some((bitmap, Some(ico)));
            }
            if let Some(bitmap) = crate::ui::icons::decode_bitmap(bytes, "png") {
                return Some((bitmap, Some(ico)));
            }
        }
        None
    }
}

impl App {
    pub fn scanner_page(&mut self, ui: &mut Ui<'_>) {
        let types = self.data.layout.scanner.top.clone();
        let type_labels: Vec<String> = types.iter().map(|t| t.label.clone()).collect();
        let type_idx = self.scan_type.min(type_labels.len().saturating_sub(1));
        let surface = crate::ui::theme::page_surface(ui.theme());
        ui.column()
            .w_fill()
            .h_fill()
            .gap(0)
            .bg(surface)
            .children(|ui| {
                crate::ui::theme::paint_page_background(ui, &mut self.icons);
                ui.row().w_fill().h_fill().gap(0).children(|ui| {
                    let mut type_current = type_idx;
                    nav_sidebar(ui, &mut type_current, &type_labels);
                    self.scan_type = type_current;
                    let mode = self.scan_type.min(SCAN_KEYS.len().saturating_sub(1));
                    let type_key = SCAN_KEYS[mode].to_owned();
                    let spec = self
                        .data
                        .layout
                        .scanner
                        .types
                        .get(&type_key)
                        .cloned()
                        .unwrap_or_default();
                    let left_labels: Vec<String> =
                        spec.left.iter().map(|t| t.label.clone()).collect();
                    let muted: Vec<bool> = spec
                        .left
                        .iter()
                        .map(|tab_def| {
                            if tab_def.tab == "strings" {
                                return false;
                            }
                            let Some(pane) = spec.panes.iter().find(|pane| pane.tab == tab_def.tab)
                            else {
                                return false;
                            };
                            if pane.tables.is_empty() {
                                return false;
                            }
                            pane.tables.iter().all(|host| {
                                let key = self.data.table_key_for(host).unwrap_or(host.as_str());
                                self.data.tables.get(key).is_none_or(|def| {
                                    def.rows.is_empty()
                                        && def
                                            .tree_nodes
                                            .as_ref()
                                            .is_none_or(|nodes| nodes.is_empty())
                                })
                            })
                        })
                        .collect();
                    let mut left_current =
                        self.scan_left[mode].min(left_labels.len().saturating_sub(1));
                    ui.column().w_fill().h_fill().gap(0).children(|ui| {
                        ui.column().w_fill().px(12).pt(6).children(|ui| {
                            page_tabs_muted(ui, &mut left_current, &left_labels, &muted);
                        });
                        ui.separator();
                        ui.column()
                            .w_fill()
                            .h_fill()
                            .gap(0)
                            .px(6)
                            .pt(2)
                            .pb(2)
                            .children(|ui| {
                                let pane = spec
                                    .panes
                                    .iter()
                                    .find(|p| {
                                        p.tab
                                            == spec
                                                .left
                                                .get(left_current)
                                                .map(|t| t.tab.as_str())
                                                .unwrap_or("")
                                    })
                                    .cloned();
                                let Some(pane) = pane else {
                                    ui.text(t!("no_content")).muted();
                                    return;
                                };
                                self.scan_pane(ui, &type_key, &pane.tab, pane.tables.as_slice());
                            });
                    });
                    self.scan_left[mode] = left_current;
                });
            });
    }

    fn scan_pane(&mut self, ui: &mut Ui<'_>, type_key: &str, tab: &str, tables: &[String]) {
        if type_key == "pe" && tab == "rva" {
            self.scan_rva_pane(ui);
            return;
        }
        let is_strings = tab == "strings";
        if is_strings {
            if let Some(id) = tables.first() {
                self.scan_table(ui, id, true, false);
            } else {
                ui.text(t!("no_data_2")).muted();
            }
            ui.separator();
            let strings_host = tables.first().cloned().unwrap_or_default();
            self.begin_filter_input(ui, &strings_host);
            let mut filter_response = None;
            let strings_filter_host = strings_host.clone();
            ui.row().w_fill().gap(6).items_center().p(4).children(|ui| {
                if ui.button(t!("collect_all")).small().clicked()
                    && !self.scan_service.is_strings_loading()
                {
                    self.request_strings_collection();
                }
                let response = ui
                    .text_input(&mut self.scan_strings_q)
                    .placeholder(t!("search_strings"))
                    .small()
                    .w_fill()
                    .response();
                let submitted = response.submitted();
                filter_response = Some(response);
                if submitted {
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("search"),
                        self.scan_strings_q
                    ))));
                }
                ui.checkbox(&mut self.scan_strings_regex, t!("regex"));
                let rows = tables
                    .first()
                    .and_then(|host| self.data.table_key_for(host))
                    .and_then(|key| self.data.tables.get(key))
                    .map(|def| def.rows.len())
                    .unwrap_or(0);
                ui.text(format!("{}: {rows}", t!("count")))
                    .muted()
                    .text_sm();
            });
            if let Some(response) = filter_response.as_ref() {
                let filter_value = self.scan_strings_q.clone();
                self.register_filter_input(ui, &strings_filter_host, response, &filter_value);
            }
            return;
        }
        let two = tables.len() == 2;
        if type_key == "pe" && tab == "resources" {
            if let Some(id) = tables.first() {
                let mut split = ui.local_mut(("scan_res_split",), || 210.0_f32, |value| *value);
                ui.resizable(&mut split)
                    .vertical()
                    .size_second()
                    .min(90.0)
                    .min_rest(150.0)
                    .first(|ui| {
                        ui.column().w_fill().h_fill().gap(0).children(|ui| {
                            self.scan_table(ui, id, false, false);
                        });
                    })
                    .second(|ui| {
                        self.scan_resource_detail(ui);
                    });
                ui.local_mut(("scan_res_split",), || 210.0_f32, |value| *value = split);
            } else {
                ui.text(t!("no_data_2")).muted();
            }
            return;
        }
        if type_key == "pe" && tab == "summary" && two {
            ui.grid_cols(1)
                .w_fill()
                .h_fill()
                .row_weights(&[2.0, 1.0])
                .gap(2)
                .children(|ui| {
                    ui.column().w_fill().h_fill().gap(0).children(|ui| {
                        self.scan_table(ui, &tables[0], is_strings, false);
                    });
                    ui.column().w_fill().h_fill().gap(0).children(|ui| {
                        self.scan_table(ui, &tables[1], is_strings, false);
                    });
                });
            return;
        }
        if two {
            ui.column().w_fill().h_fill().gap(2).children(|ui| {
                ui.column().w_fill().h_fill().gap(0).children(|ui| {
                    self.scan_table(ui, &tables[0], is_strings, false);
                });
                ui.separator();
                ui.column().w_fill().h_fill().gap(0).children(|ui| {
                    self.scan_table(ui, &tables[1], is_strings, true);
                });
            });
        } else if let Some(id) = tables.first() {
            let show_filter = match (type_key, tab) {
                ("general", "summary") => false,
                (
                    "pe",
                    "summary" | "headers" | "datadir" | "sections" | "delayimport" | "resources"
                    | "loadconfig" | "dotnet" | "reloc" | "debug",
                ) => false,
                _ => true,
            };
            self.scan_table(ui, id, is_strings, show_filter);
        } else {
            ui.text(t!("no_data_2")).muted();
        }
        if type_key == "general" && tab == "summary" {
            self.scan_bottom_buttons(ui);
        }
    }

    fn scan_table(&mut self, ui: &mut Ui<'_>, table_id: &str, is_strings: bool, show_filter: bool) {
        let key = self
            .data
            .table_key_for(table_id)
            .map(str::to_owned)
            .unwrap_or_else(|| table_id.to_owned());
        if is_strings {
            let host = table_id.to_owned();
            let q = self.scan_strings_q.clone();
            let regex = self.scan_strings_regex;
            self.table_filter.insert(host.clone(), q);
            self.table_regex.insert(host.clone(), regex);
            self.table_pane(ui, &host, &key, false);
        } else if self
            .data
            .tables
            .get(&key)
            .is_some_and(|def| def.hide_header)
        {
            self.scan_headerless_table(ui, &key);
        } else {
            self.table_pane(ui, table_id, &key, show_filter);
        }
    }

    fn scan_headerless_table(&mut self, ui: &mut Ui<'_>, key: &str) {
        let (key_width, striped, rows, menu_key) = {
            let Some(def) = self.data.tables.get(key) else {
                return;
            };
            (
                def.cols.first().map(|col| col.w.max(30.0)).unwrap_or(170.0),
                def.striped,
                def.rows.clone(),
                def.menu.clone().unwrap_or_default(),
            )
        };
        let host = format!("table-{key}");
        let mut cell_selection = self
            .table_cell_selection
            .get(key)
            .cloned()
            .unwrap_or_default();
        let alt_color = crate::ui::theme::system_palette::resolve_system_palette(
            &self.settings,
            ui.theme().is_dark(),
        )[7];
        let (row_selected_bg, row_selected_fg) =
            crate::ui::theme::table_selection_colors(ui.theme());
        let hover_overlay = crate::ui::theme::table_hover_overlay(ui.theme());
        let table_surface = ui.theme().surface;
        let foreground = ui.theme().foreground;
        let row_h = table_row_height(ui, 23.0);
        let rendered_cell_sel = cell_selection.clone();
        let columns = [
            TableColumn::new("").w(key_width),
            TableColumn::new("").w_fill(),
        ];
        let mut table_builder = ui
            .table(&columns, rows.len())
            .header(false)
            .row_height(23)
            .column_gap(TABLE_COLUMN_GAP)
            .h_fill()
            .cell_selection(&mut cell_selection);
        if striped {
            table_builder = table_builder.stripe(alt_color);
        }
        let table = table_builder.show(|row, index| {
            let first = rows
                .get(index)
                .and_then(|row| row.first())
                .map(String::as_str)
                .unwrap_or("");
            let second = rows
                .get(index)
                .and_then(|row| row.get(1))
                .map(String::as_str)
                .unwrap_or("");
            let cell_base = if striped && index % 2 == 1 {
                alt_color
            } else {
                table_surface
            };
            let row_hovered = row.response().hovered();
            let hover_bg = selection_over(cell_base, hover_overlay);
            let left_selected = rendered_cell_sel.contains(&(index, 0));
            let right_selected = rendered_cell_sel.contains(&(index, 1));
            for (col, text) in [(0usize, first), (1usize, second)] {
                let selected = rendered_cell_sel.contains(&(index, col));
                let connect_left = col == 1 && left_selected;
                let connect_right = col == 0 && right_selected;
                let style = Style::row().w_fill().h(row_h);
                row.cell(|ui| {
                    if row_hovered {
                        selection_cell_background(ui, hover_bg, col == 1, col == 0);
                    }
                    if selected {
                        selection_cell_background(
                            ui,
                            selection_over(cell_base, row_selected_bg),
                            connect_left,
                            connect_right,
                        );
                    }
                    ui.container(style).children(|ui| {
                        ui.text(text).truncate().text_color(if selected {
                            row_selected_fg
                        } else {
                            foreground
                        });
                    });
                });
            }
        });
        let pointer_pos = ui.input().pointer;
        let table_rect = table.response().rect();
        let pointer_inside = pointer_pos.is_some_and(|(px, py)| {
            px >= table_rect.x
                && px <= table_rect.x + table_rect.w
                && py >= table_rect.y
                && py <= table_rect.y + table_rect.h
        });
        let menu_open = ui.context_menu_open() || table.response().secondary_clicked();
        let scroll_host = format!("scroll:scan-headerless-{key}");
        self.sync_scroll_position(ui, &scroll_host, &table.response());
        if ui.input().pressed && !menu_open {
            if !pointer_inside && !cell_selection.is_empty() {
                cell_selection.clear();
                ui.request_repaint();
            } else if pointer_inside && table.hovered().is_none() && !cell_selection.is_empty() {
                cell_selection.clear();
                ui.request_repaint();
            }
        }
        let pointer_cell = pointer_pos.and_then(|at| ui.table_cell_at(&table, at));
        if table.response().secondary_clicked()
            && let Some((row, col)) = pointer_cell
        {
            ui.local_mut(
                ("scan_headerless_ctx_row", key.to_owned()),
                || None::<usize>,
                |saved| *saved = Some(row),
            );
            ui.local_mut(
                ("scan_headerless_ctx_col", key.to_owned()),
                || 0usize,
                |saved| *saved = col,
            );
        }
        let mut action: Option<(Option<usize>, String)> = None;
        let mut menu_shortcut_handled = false;
        if pointer_inside && !menu_open && !ui.input().shortcuts.is_empty() {
            let selected_cell = cell_selection
                .iter()
                .min_by_key(|(row, col)| (*row, *col))
                .copied();
            let row_idx = selected_cell
                .map(|(row, _)| row)
                .filter(|row| *row < rows.len());
            let col = selected_cell.map(|(_, col)| col).unwrap_or(0);
            let ctx = TableMenuContext {
                menu_key: &menu_key,
                cells: row_idx.and_then(|row| rows.get(row)).map(Vec::as_slice),
                rows_empty: rows.is_empty(),
                empty_table: rows.is_empty(),
            };
            let spec = self.table_menu_spec(&ctx);
            if let Some(label) = menu::dispatch_menu_shortcuts(ui, &spec) {
                ui.local_mut(
                    ("scan_headerless_ctx_row", key.to_owned()),
                    || None::<usize>,
                    |saved| *saved = row_idx,
                );
                ui.local_mut(
                    ("scan_headerless_ctx_col", key.to_owned()),
                    || 0usize,
                    |saved| *saved = col,
                );
                action = Some((row_idx, label));
                menu_shortcut_handled = true;
                ui.request_repaint();
            }
        }
        if !menu_shortcut_handled
            && action.is_none()
            && pointer_inside
            && !menu_open
            && ui.shortcut_pressed(cpui::Shortcut::command('c'))
        {
            let mut lines: Vec<String> = Vec::new();
            let mut row_indices: Vec<usize> = cell_selection.iter().map(|(r, _)| *r).collect();
            row_indices.sort_unstable();
            row_indices.dedup();
            for row_index in row_indices {
                if let Some(row) = rows.get(row_index) {
                    let mut cols: Vec<usize> = cell_selection
                        .iter()
                        .filter(|(r, _)| *r == row_index)
                        .map(|(_, c)| *c)
                        .collect();
                    cols.sort_unstable();
                    lines.push(
                        cols.iter()
                            .filter_map(|col| row.get(*col))
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join("\t"),
                    );
                }
            }
            if !lines.is_empty() {
                ui.copy_text(lines.join("\n"));
                self.notify_toast(Some(ToastMessage::info(t!("copied_to_clipboard").to_string())));
            }
        }
        self.table_cell_selection
            .insert(key.to_owned(), cell_selection);
        if !menu_key.is_empty() {
            let ctx_row = ui.local_mut(
                ("scan_headerless_ctx_row", key.to_owned()),
                || None::<usize>,
                |saved| *saved,
            );
            let chosen = menu::context_menu_spec_lazy(ui, &table.response(), || {
                let ctx = TableMenuContext {
                    menu_key: &menu_key,
                    cells: ctx_row.and_then(|row| rows.get(row)).map(Vec::as_slice),
                    rows_empty: rows.is_empty(),
                    empty_table: rows.is_empty(),
                };
                self.table_menu_spec(&ctx)
            });
            if let Some(label) = chosen {
                action = Some((ctx_row, label));
            }
        }
        if let Some((row_index, label)) = action {
            let row_index = row_index.or_else(|| {
                ui.local_mut(
                    ("scan_headerless_ctx_row", key.to_owned()),
                    || None::<usize>,
                    |saved| *saved,
                )
            });
            let col = ui.local_mut(
                ("scan_headerless_ctx_col", key.to_owned()),
                || 0usize,
                |saved| *saved,
            );
            let row = row_index
                .and_then(|index| rows.get(index))
                .cloned()
                .unwrap_or_default();
            self.handle_table_ctx(ui, &host, &menu_key, &label, None, Some(&row), col);
        }
    }

    pub(crate) fn start_scan_dump_pe(&mut self, ui: &mut Ui<'_>) {
        let target = self.scan_path.trim().to_owned();
        if target.is_empty() {
            log::warn!("Select a file to scan");
            self.notify_toast(Some(ToastMessage::warn(t!("select_a_file_to_scan").to_string())));
            return;
        }
        if self.scan_dump_save_job.is_some() {
            return;
        }
        let file_name = if let Some((_, _, _)) = self.scan_mem_target() {
            "memory.dumped".to_owned()
        } else {
            std::path::Path::new(&target)
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .map(|name| format!("{name}.dumped"))
                .unwrap_or_else(|| "dump.bin".to_owned())
        };
        let source = if let Some((pid, base, size)) = self.scan_mem_target() {
            crate::app::ScanDumpSource::Process { pid, base, size }
        } else {
            crate::app::ScanDumpSource::File(std::path::PathBuf::from(target))
        };
        self.scan_dump_file_name = Some(file_name.clone());
        self.pending_scan_dump = Some(source);
        let title = crate::messages::tr("转储 PE...").into_owned();
        ui.show_file_dialog(
            "scan-dump-pe",
            cpui::FileDialog::save_file()
                .title(title)
                .file_name(file_name),
        );
    }

    fn scan_bottom_buttons(&mut self, ui: &mut Ui<'_>) {
        let mut virustotal = false;
        let mut upx_pack = false;
        let mut upx_unpack = false;
        let mut winchecksec = false;
        let mut pe_detect = false;
        ui.row().w_fill().gap(6).items_center().p(4).children(|ui| {
            if ui.button("VirusTotal").small().clicked() {
                virustotal = true;
            }
            if ui.button("HexEditor").small().clicked() {
                self.open_scan_editor(ui, None);
            }
            if ui.button(t!("upx_pack")).small().clicked() {
                upx_pack = true;
            }
            if ui.button(t!("upx_unpack")).small().clicked() {
                upx_unpack = true;
            }
            if ui.button("WinCheckSec").small().clicked() {
                winchecksec = true;
            }
            if ui.button(t!("packer_detection")).small().clicked() {
                pe_detect = true;
            }
            ui.spacer();
        });
        if virustotal {
            self.scan_virustotal();
        }
        if upx_pack {
            self.scan_start_upx(ui, true);
        }
        if upx_unpack {
            self.scan_start_upx(ui, false);
        }
        if winchecksec {
            self.scan_winchecksec(ui);
        }
        if pe_detect {
            self.scan_start_pe_detect();
        }
    }

    fn scan_start_pe_detect(&mut self) {
        if self.scan_mem_target().is_some() {
            self.notify_toast(Some(ToastMessage::warn(t!("pe_detect_file_only").to_string())));
            return;
        }
        let source = std::path::PathBuf::from(self.scan_path.trim());
        if self.scan_path.trim().is_empty() || !source.is_file() {
            self.notify_toast(Some(ToastMessage::warn(t!("select_a_file_to_scan").to_string())));
            return;
        }
        let wake = self.background_wake();
        self.notify_toast(Some(ToastMessage::info(t!("pe_detect_started").to_string())));
        self.pe_detect_job = Some(
            crate::services::background::OneShot::spawn_cancellable_with_wake(
                move |cancel| crate::services::pe_analysis::analyze_file(&source, &cancel),
                wake,
            ),
        );
    }

    fn scan_general_value(&self, name: &str) -> Option<String> {
        self.data.tables.get("scanGeneral").and_then(|def| {
            def.rows.iter().find_map(|row| {
                (row.first().map(String::as_str) == Some(name))
                    .then(|| row.get(1).map(|value| value.trim().to_owned()))
                    .flatten()
                    .filter(|value| !value.is_empty() && value != "-")
            })
        })
    }

    fn scan_header_value(&self, name: &str) -> Option<String> {
        let nodes = self
            .data
            .tables
            .get("headers")
            .and_then(|def| def.tree_nodes.as_deref())?;
        find_header_value(nodes, name)
    }

    fn scan_load_config_fields(&self) -> Vec<(String, String)> {
        self.data
            .tables
            .get("scanLoadConfig")
            .map(|def| {
                def.rows
                    .iter()
                    .filter_map(|row| {
                        Some((
                            row.first()?.trim().to_owned(),
                            row.get(2)?.trim().to_owned(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn scan_is_64_pe(&self) -> bool {
        self.scan_general_value("文件类型")
            .is_some_and(|value| value.contains("64"))
    }

    fn scan_winchecksec(&mut self, ui: &mut Ui<'_>) {
        let dll_characteristics = self
            .scan_header_value("DllCharacteristics")
            .and_then(|value| {
                let text = value.trim();
                let hex = text
                    .strip_prefix("0x")
                    .or_else(|| text.strip_prefix("0X"))?;
                u16::from_str_radix(hex, 16).ok()
            });
        let Some(dll_characteristics) = dll_characteristics else {
            self.notify_toast(Some(ToastMessage::warn(t!("scan_pe_required").to_string())));
            return;
        };
        let load_config = self.scan_load_config_fields();
        match crate::domain::scanner::security::security_checks(
            self.scan_is_64_pe(),
            Some(dll_characteristics),
            &load_config,
        ) {
            Ok(checks) => {
                let rows: Vec<(String, String, String)> = checks
                    .iter()
                    .map(|check| {
                        let state = match check.enabled {
                            Some(true) => "ON",
                            Some(false) => "OFF",
                            None => "N/A",
                        };
                        (
                            check.name.to_owned(),
                            state.to_owned(),
                            check.detail.clone(),
                        )
                    })
                    .collect();
                let summary = rows
                    .iter()
                    .map(|(name, state, _)| format!("{name}={state}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                log::info!("WinCheckSec: {summary}");
                let path = if self.scan_path.trim().is_empty() {
                    "-"
                } else {
                    self.scan_path.trim()
                };
                self.open_page_dialog(
                    ui,
                    format!("WinCheckSec - {path}"),
                    crate::ui::windows::PageDialog::WinCheckSec {
                        path: path.to_owned(),
                        rows,
                    },
                );
            }
            Err(error) => {
                log::warn!("WinCheckSec failed: {error}");
                self.notify_toast(Some(ToastMessage::warn(format!("WinCheckSec: {error}"))));
            }
        }
    }

    fn scan_virustotal(&mut self) {
        let Some(hash) = self.scan_general_value("SHA256") else {
            self.notify_toast(Some(ToastMessage::warn(t!("scan_result_required").to_string())));
            return;
        };
        let url = format!("https://www.virustotal.com/gui/file/{hash}");
        let request = crate::application::shell::OpenShellRequest::new(
            crate::application::shell::ShellOpenTarget::Url(url),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "scanner",
            entry: "virustotal",
        });
        if self.execute_user(Ok(request)).completed().is_some() {
            self.notify_toast(Some(ToastMessage::info(
                t!("virustotal_opened", hash = hash.as_str()).to_string(),
            )));
        }
    }

    fn scan_start_upx(&mut self, ui: &mut Ui<'_>, pack: bool) {
        if self.scan_mem_target().is_some() {
            self.notify_toast(Some(ToastMessage::warn(t!("upx_file_only").to_string())));
            return;
        }
        let source = std::path::PathBuf::from(self.scan_path.trim());
        if self.scan_path.trim().is_empty() || !source.is_file() {
            self.notify_toast(Some(ToastMessage::warn(t!("select_a_file_to_scan").to_string())));
            return;
        }
        let stem = source
            .file_stem()
            .map(|value| value.to_string_lossy().into_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "program".to_owned());
        let file_name = if pack {
            format!("{stem}.packed.exe")
        } else {
            format!("{stem}.unpacked.exe")
        };
        let title = if pack {
            t!("upx_pack").to_string()
        } else {
            t!("upx_unpack").to_string()
        };
        self.pending_upx_job = Some((pack, source));
        ui.show_file_dialog(
            "scan-upx-output",
            FileDialog::save_file()
                .title(title)
                .filter("EXE", &["exe"])
                .file_name(file_name),
        );
    }

    fn scan_rva_pane(&mut self, ui: &mut Ui<'_>) {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("Base:");
            ui.text_input(&mut self.scan_rva_base).mono().w_fill();
            ui.text("ReBase:");
            ui.text_input(&mut self.scan_rva_rebase).mono().w_fill();
        });
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("VA:");
            ui.text_input(&mut self.scan_rva_va).mono().w_fill();
            ui.text("ReVA:");
            ui.text_input(&mut self.scan_rva_reva).mono().w_fill();
        });
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("RVA:");
            ui.text_input(&mut self.scan_rva_rva).mono().w_fill();
            ui.text("Raw:");
            ui.text_input(&mut self.scan_rva_raw).mono().w_fill();
        });

        let parse = |value: &str| -> Option<u64> {
            let text = value.trim();
            if text.is_empty() {
                return None;
            }
            let hex = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            u64::from_str_radix(hex, 16).ok()
        };
        let current = vec![
            self.scan_rva_base.clone(),
            self.scan_rva_rebase.clone(),
            self.scan_rva_va.clone(),
            self.scan_rva_reva.clone(),
            self.scan_rva_rva.clone(),
            self.scan_rva_raw.clone(),
        ];
        let previous = ui.local_mut(
            ("scan_rva_prev", self.scan_rva_revision),
            Vec::<String>::new,
            |value| value.clone(),
        );
        if previous.len() == 6 && previous != current {
            if let Some(changed) = (0..6).find(|index| previous[*index] != current[*index]) {
                let base = parse(&self.scan_rva_base).unwrap_or(0);
                let rebase = parse(&self.scan_rva_rebase).unwrap_or(0);
                let rva = parse(&self.scan_rva_rva);
                match changed {
                    0 => {
                        if let Some(base) = parse(&self.scan_rva_base) {
                            let rva = parse(&self.scan_rva_rva).unwrap_or(0);
                            self.scan_rva_va = format!("0x{:X}", base.wrapping_add(rva));
                        }
                    }
                    1 => {
                        if let Some(rebase) = parse(&self.scan_rva_rebase) {
                            let rva = parse(&self.scan_rva_rva).unwrap_or(0);
                            self.scan_rva_reva = format!("0x{:X}", rebase.wrapping_add(rva));
                        }
                    }
                    2 => {
                        if let Some(va) = parse(&self.scan_rva_va) {
                            let rva = va.wrapping_sub(base);
                            self.scan_rva_rva = format!("0x{rva:X}");
                            self.scan_rva_reva = format!("0x{:X}", rebase.wrapping_add(rva));
                            if let Some(offset) = self.scan_rva_to_file_offset(rva) {
                                self.scan_rva_raw = format!("0x{offset:X}");
                            }
                        }
                    }
                    3 => {
                        if let Some(reva) = parse(&self.scan_rva_reva) {
                            let rva = reva.wrapping_sub(rebase);
                            self.scan_rva_rva = format!("0x{rva:X}");
                            self.scan_rva_va = format!("0x{:X}", base.wrapping_add(rva));
                            if let Some(offset) = self.scan_rva_to_file_offset(rva) {
                                self.scan_rva_raw = format!("0x{offset:X}");
                            }
                        }
                    }
                    4 => {
                        if let Some(rva) = rva {
                            self.scan_rva_va = format!("0x{:X}", base.wrapping_add(rva));
                            self.scan_rva_reva = format!("0x{:X}", rebase.wrapping_add(rva));
                            if let Some(offset) = self.scan_rva_to_file_offset(rva) {
                                self.scan_rva_raw = format!("0x{offset:X}");
                            }
                        }
                    }
                    5 => {
                        if let Some(raw) = parse(&self.scan_rva_raw)
                            && let Some(rva) = self.scan_file_offset_to_rva(raw)
                        {
                            self.scan_rva_rva = format!("0x{rva:X}");
                            self.scan_rva_va = format!("0x{:X}", base.wrapping_add(rva));
                            self.scan_rva_reva = format!("0x{:X}", rebase.wrapping_add(rva));
                        }
                    }
                    _ => {}
                }
            }
        }
        let updated = vec![
            self.scan_rva_base.clone(),
            self.scan_rva_rebase.clone(),
            self.scan_rva_va.clone(),
            self.scan_rva_reva.clone(),
            self.scan_rva_rva.clone(),
            self.scan_rva_raw.clone(),
        ];
        ui.local_mut(
            ("scan_rva_prev", self.scan_rva_revision),
            Vec::<String>::new,
            |value| {
                *value = updated;
            },
        );
    }
}

pub(crate) enum ScanEditPosition {
    Memory(u64),
    File(u64),
}

fn format_resource_dump(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        let _ = write!(&mut output, "{:08X}  ", row * 16);
        for index in 0..16 {
            if let Some(byte) = chunk.get(index) {
                let _ = write!(&mut output, "{byte:02X} ");
            } else {
                output.push_str("   ");
            }
        }
        output.push(' ');
        for byte in chunk {
            output.push(if (0x20..0x7F).contains(byte) {
                *byte as char
            } else {
                '.'
            });
        }
        output.push('\n');
    }
    output
}

fn build_ico_bytes(entries: &[(u8, u8, u8, u8, u16, u16, Vec<u8>)]) -> Vec<u8> {
    let count = entries.len() as u16;
    let mut output = Vec::new();
    output.extend_from_slice(&0u16.to_le_bytes());
    output.extend_from_slice(&1u16.to_le_bytes());
    output.extend_from_slice(&count.to_le_bytes());
    let mut offset = 6u32 + 16u32 * entries.len() as u32;
    for (width, height, color_count, reserved, planes, bit_count, data) in entries {
        output.push(*width);
        output.push(*height);
        output.push(*color_count);
        output.push(*reserved);
        output.extend_from_slice(&planes.to_le_bytes());
        output.extend_from_slice(&bit_count.to_le_bytes());
        output.extend_from_slice(&(data.len() as u32).to_le_bytes());
        output.extend_from_slice(&offset.to_le_bytes());
        offset = offset.wrapping_add(data.len().max(1) as u32);
    }
    for (_, _, _, _, _, _, data) in entries {
        output.extend_from_slice(data);
    }
    output
}

fn icon_entry_info(bytes: &[u8]) -> (u8, u8, u8, u8, u16, u16) {
    if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let dimension = |value: u32| if value >= 256 { 0 } else { value as u8 };
        return (dimension(width), dimension(height), 0, 0, 1, 32);
    }
    if bytes.len() >= 16 {
        let width = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]).unsigned_abs();
        let height =
            (i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]).unsigned_abs() / 2)
                .max(1);
        let planes = u16::from_le_bytes([bytes[12], bytes[13]]);
        let bit_count = u16::from_le_bytes([bytes[14], bytes[15]]);
        let dimension = |value: u32| if value >= 256 { 0 } else { value as u8 };
        return (dimension(width), dimension(height), 0, 0, planes, bit_count);
    }
    (0, 0, 0, 0, 1, 32)
}

fn textual_ratio(text: &str) -> f32 {
    let total = text.chars().count();
    if total == 0 {
        return 0.0;
    }
    let printable = text
        .chars()
        .filter(|ch| !ch.is_control() || matches!(ch, '\r' | '\n' | '\t'))
        .count();
    printable as f32 / total as f32
}

fn decode_utf16_le(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

fn decode_text_resource(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let text = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        decode_utf16_le(rest)?
    } else if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8(rest.to_vec()).ok()?
    } else {
        let text = String::from_utf8(bytes.to_vec()).ok()?;
        if text.contains('\0') {
            return None;
        }
        text
    };
    let text = text.trim_end_matches('\0').to_owned();
    if !text.trim().is_empty() && textual_ratio(&text) >= 0.9 {
        Some(text)
    } else {
        None
    }
}

fn parse_scan_cell_u64(cells: &[String], index: usize) -> Option<u64> {
    let text = cells.get(index)?.trim();
    if text.is_empty() || text == "-" {
        return None;
    }
    crate::domain::common::parse_u64_hex(text)
}

impl App {
    fn scan_file_offset_to_rva(&self, offset: u64) -> Option<u64> {
        if self.scan_size_of_headers > 0 && offset < self.scan_size_of_headers {
            return Some(offset);
        }
        for section in &self.scan_sections {
            if section.raw_size > 0
                && offset >= section.raw_pointer
                && offset < section.raw_pointer.saturating_add(section.raw_size)
            {
                return Some(
                    section
                        .virtual_address
                        .wrapping_add(offset - section.raw_pointer),
                );
            }
        }
        None
    }

    fn scan_rva_to_file_offset(&self, rva: u64) -> Option<u64> {
        if self.scan_size_of_headers > 0 && rva < self.scan_size_of_headers {
            return Some(rva);
        }
        for section in &self.scan_sections {
            let span = section.virtual_size.max(section.raw_size);
            if rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span)
            {
                let delta = rva - section.virtual_address;
                if delta < section.raw_size {
                    return Some(section.raw_pointer.wrapping_add(delta));
                }
            }
        }
        None
    }

    fn scan_rva_is_mapped(&self, rva: u64) -> bool {
        if self.scan_size_of_headers > 0 && rva < self.scan_size_of_headers {
            return true;
        }
        self.scan_sections.iter().any(|section| {
            let span = section.virtual_size.max(section.raw_size);
            rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span)
        })
    }

    pub(crate) fn resolve_scan_edit_position(
        &self,
        host: Option<&str>,
        cells: &[String],
    ) -> Option<ScanEditPosition> {
        let memory = crate::domain::scanner::parse_mem_target(&self.scan_path);
        let key = host
            .and_then(|host| self.data.table_key_for(host))
            .unwrap_or("");
        let from_rva = |rva: u64| -> Option<ScanEditPosition> {
            match memory {
                Some((_, base, _)) => {
                    if self.scan_rva_is_mapped(rva) {
                        base.checked_add(rva).map(ScanEditPosition::Memory)
                    } else {
                        None
                    }
                }
                None => self
                    .scan_rva_to_file_offset(rva)
                    .map(ScanEditPosition::File),
            }
        };
        let from_offset = |offset: u64| -> Option<ScanEditPosition> {
            match memory {
                Some((_, base, _)) => {
                    let rva = self.scan_file_offset_to_rva(offset)?;
                    base.checked_add(rva).map(ScanEditPosition::Memory)
                }
                None => Some(ScanEditPosition::File(offset)),
            }
        };
        let value = |index: usize| parse_scan_cell_u64(cells, index);
        let nonzero = |value: Option<u64>| value.filter(|value| *value != 0);
        match key {
            "headers" | "scanPeDataDir" | "scanElfHeader" | "scanMachOHeader" => {
                value(0).and_then(from_offset)
            }
            "sections" => {
                if memory.is_some() {
                    value(2).and_then(from_rva)
                } else if value(3).is_some_and(|raw_size| raw_size > 0) {
                    nonzero(value(4)).and_then(from_offset)
                } else {
                    None
                }
            }
            "importTable" => nonzero(value(1))
                .or_else(|| nonzero(value(4)))
                .and_then(from_rva),
            "importFuncs" => nonzero(value(0))
                .and_then(from_offset)
                .or_else(|| nonzero(value(4)).and_then(from_rva)),
            "exportTable" => {
                let name = cells.first().map(String::as_str).unwrap_or("");
                if matches!(
                    name,
                    "Name" | "AddressOfFunctions" | "AddressOfNames" | "AddressOfNameOrdinals"
                ) {
                    nonzero(value(1)).and_then(from_rva)
                } else {
                    None
                }
            }
            "exportFuncs" => nonzero(value(2)).and_then(from_rva),
            "scanDelayImport" => nonzero(value(3))
                .or_else(|| nonzero(value(4)))
                .and_then(from_rva),
            "resources" => nonzero(value(2)).and_then(from_rva),
            "reloc" | "relocItems" => nonzero(value(0)).and_then(from_rva),
            "scanLoadConfig" => value(1).and_then(from_offset),
            "debug" => match cells.first().map(String::as_str).unwrap_or("") {
                "PointerToRawData" => nonzero(value(1)).and_then(from_offset),
                "AddressOfRawData" => nonzero(value(1)).and_then(from_rva),
                _ => None,
            },
            "scanDotNetStreams" => {
                if memory.is_some() {
                    nonzero(value(2)).and_then(from_rva)
                } else {
                    nonzero(value(1)).and_then(from_offset)
                }
            }
            "scanStringsPE" | "scanStringsGeneral" | "scanStringsElf" | "scanStringsMachO" => {
                value(1).and_then(from_offset)
            }
            "scanElfPrograms" => {
                if cells.get(1).is_some_and(|kind| kind.trim() == "PT_NULL") {
                    None
                } else {
                    value(2).and_then(from_offset)
                }
            }
            "scanElfSections" => {
                if cells
                    .get(2)
                    .is_some_and(|kind| matches!(kind.trim(), "SHT_NULL" | "SHT_NOBITS"))
                {
                    None
                } else {
                    nonzero(value(5)).and_then(from_offset)
                }
            }
            "scanElfSymbols" => nonzero(value(2)).and_then(from_rva),
            "scanElfRelocs" | "scanMachORelocs" => value(1).and_then(from_offset),
            "scanMachOSegments" => {
                if value(5).is_some_and(|filesize| filesize > 0) {
                    value(4).and_then(from_offset)
                } else {
                    None
                }
            }
            "scanMachOSections" => {
                let zerofill = value(8).is_some_and(|flags| matches!(flags & 0xFF, 1 | 0xc | 0x12));
                if zerofill || value(4).is_none_or(|size| size == 0) {
                    None
                } else {
                    nonzero(value(5)).and_then(from_offset)
                }
            }
            // scanElfDynamic / scanElfNotes / scanElfSummary / scanMachOLoad /
            // scanMachOSummary / scanMachOSymbols 没有地址或偏移列，不响应双击。
            _ => None,
        }
    }

    pub(crate) fn scan_mem_target(&self) -> Option<(u32, u64, usize)> {
        crate::domain::scanner::parse_mem_target(&self.scan_path)
    }

    pub(crate) fn select_resource_row(
        &mut self,
        cells: &[String],
        root_cells: Option<&[String]>,
        root_meta: Option<&crate::domain::scanner::ResourceNodeMeta>,
        id_meta: Option<&crate::domain::scanner::ResourceNodeMeta>,
        leaf_meta: Option<&crate::domain::scanner::ResourceNodeMeta>,
    ) {
        let root_type = root_cells
            .and_then(|root| root.first())
            .cloned()
            .unwrap_or_default();
        let resource_key = root_meta
            .zip(id_meta)
            .zip(leaf_meta)
            .and_then(|((root, id), leaf)| {
                leaf.language.map(|language| {
                    let convert = |meta: &crate::domain::scanner::ResourceNodeMeta| match &meta.id {
                        crate::domain::scanner::ResourceNodeId::Id(id) => ResourceId::Id(*id),
                        crate::domain::scanner::ResourceNodeId::Name(name) => {
                            ResourceId::Name(name.clone())
                        }
                    };
                    ResourceKey {
                        kind: convert(root),
                        name: convert(id),
                        language,
                    }
                })
            });
        let rva = leaf_meta
            .and_then(|meta| meta.rva)
            .map(u64::from)
            .or_else(|| parse_scan_cell_u64(cells, 2));
        let size = leaf_meta
            .and_then(|meta| meta.size)
            .map(|value| value as usize)
            .unwrap_or_else(|| parse_scan_cell_u64(cells, 3).unwrap_or(0) as usize);
        let code_page = cells
            .get(4)
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let (Some(rva), true) = (rva, size > 0) else {
            if self.scan_res_selected_key.is_some() {
                self.scan_res_selected_key = None;
                self.scan_res_rva = None;
                self.scan_res_size = 0;
                self.scan_res_code_page = 0;
                self.scan_res_dump.clear();
                self.scan_res_error = None;
                self.scan_res_bytes.clear();
                self.scan_res_preview_icon = None;
                self.scan_res_preview_text = None;
                self.scan_res_ico_bytes = None;
                self.scan_res_key = None;
                self.scan_res_preview_job = None;
            }
            return;
        };
        let key = (rva, size, code_page);
        if self.scan_res_selected_key == Some(key) && self.scan_res_type == root_type {
            self.scan_res_key = resource_key;
            return;
        }
        self.scan_res_selected_key = Some(key);
        self.scan_res_type = root_type.clone();
        self.scan_res_key = resource_key;
        self.scan_res_rva = Some(rva);
        self.scan_res_size = size as u64;
        self.scan_res_code_page = code_page;
        self.scan_res_dump.clear();
        self.scan_res_error = None;
        self.scan_res_bytes.clear();
        self.scan_res_preview_icon = None;
        self.scan_res_preview_text = None;
        self.scan_res_ico_bytes = None;
        let request = crate::application::storage::ResourcePreviewRequest {
            path: self.scan_path.clone(),
            mem_target: self.scan_mem_target(),
            size_of_headers: self.scan_size_of_headers,
            sections: self.scan_sections.clone(),
            icons: self.resource_icon_map(),
            key,
            rva,
            size,
            root_type,
            origin: None,
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn load_resource_preview_job(
        &mut self,
        request: crate::application::storage::ResourcePreviewRequest,
    ) {
        let context = ResourceReadContext {
            path: request.path,
            mem_target: request.mem_target,
            size_of_headers: request.size_of_headers,
            sections: request.sections,
            icons: request.icons,
        };
        let context_root = request.root_type.clone();
        let wake = self.background_wake();
        let rva = request.rva;
        let size = request.size;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let bytes = context.read_bytes(rva, size)?;
                let dump = format_resource_dump(&bytes);
                let (preview_icon, preview_text, ico_bytes) =
                    if let Some((icon, ico)) = context.decode_icon(&context_root, &bytes) {
                        (Some(icon), None, ico)
                    } else {
                        (None, decode_text_resource(&bytes), None)
                    };
                Ok(ResourcePreviewData {
                    bytes,
                    dump,
                    preview_icon,
                    preview_text,
                    ico_bytes,
                })
            },
            wake,
        );
        self.scan_res_preview_job = Some(ScanResourcePreviewJob {
            key: request.key,
            root_type: request.root_type,
            job,
        });
    }

    pub(crate) fn poll_scan_resource_preview_job(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(mut pending) = self.scan_res_preview_job.take() else {
            return;
        };
        match pending.job.poll() {
            OneShotPoll::Pending => self.scan_res_preview_job = Some(pending),
            OneShotPoll::Ready(result)
                if self.scan_res_selected_key == Some(pending.key)
                    && self.scan_res_type == pending.root_type =>
            {
                match result {
                    Ok(data) => {
                        self.scan_res_error = None;
                        self.scan_res_bytes = data.bytes;
                        self.scan_res_dump = data.dump;
                        self.scan_res_preview_icon = data.preview_icon;
                        self.scan_res_preview_text = data.preview_text;
                        self.scan_res_ico_bytes = data.ico_bytes;
                    }
                    Err(error) => {
                        self.scan_res_error = Some(error.to_string());
                        self.scan_res_bytes.clear();
                        self.scan_res_dump.clear();
                    }
                }
            }
            OneShotPoll::Ready(_) => {}
            OneShotPoll::Failed => {
                if self.scan_res_selected_key == Some(pending.key) {
                    self.scan_res_error = Some("background task failed".to_owned());
                }
            }
        }
    }

    fn resource_icon_map(&self) -> std::collections::HashMap<u16, (u64, usize)> {
        let mut map = std::collections::HashMap::new();
        let Some(def) = self.data.tables.get("resources") else {
            return map;
        };
        let Some(nodes) = &def.tree_nodes else {
            return map;
        };
        for type_node in nodes {
            let is_icon_type = matches!(
                type_node.resource.as_ref().map(|meta| &meta.id),
                Some(crate::domain::scanner::ResourceNodeId::Id(3))
            );
            if !is_icon_type {
                continue;
            }
            let Some(ids) = &type_node.children else {
                continue;
            };
            for id_node in ids {
                let id = match id_node.resource.as_ref().map(|meta| &meta.id) {
                    Some(crate::domain::scanner::ResourceNodeId::Id(id)) => Some(*id),
                    _ => None,
                };
                let leaf = id_node
                    .children
                    .as_ref()
                    .and_then(|children| children.iter().find(|child| child.cells.len() >= 4));
                if let (Some(id), Some(leaf)) = (id, leaf)
                    && let Some(meta) = &leaf.resource
                    && let (Some(rva), Some(size)) = (meta.rva, meta.size)
                {
                    map.insert(id, (rva as u64, size as usize));
                }
            }
        }
        map
    }

    fn scan_resource_detail(&mut self, ui: &mut Ui<'_>) {
        if let Some(rva) = self.scan_res_rva {
            let info = format!(
                "类型: {}    RVA: 0x{:X}    大小: 0x{:X}    代码页: {}",
                self.scan_res_type, rva, self.scan_res_size, self.scan_res_code_page
            );
            ui.text(info).text_sm();
            let surface = ui.theme().surface;
            let border = ui.theme().border;
            ui.container(
                Style::column()
                    .w_fill()
                    .h_fill()
                    .p(6)
                    .bg(surface)
                    .border(1.0, border),
            )
            .children(|ui| {
                if let Some(icon) = self.scan_res_preview_icon.clone() {
                    ui.column()
                        .w_fill()
                        .h_fill()
                        .items_center()
                        .justify_center()
                        .children(|ui| {
                            let (width, height) = icon.size();
                            ui.image(&icon).size(width, height);
                        });
                } else {
                    let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
                        if let Some(error) = &self.scan_res_error {
                            ui.text(format!("[-] {error}")).muted();
                        } else if let Some(text) = &self.scan_res_preview_text {
                            ui.text(text).text_sm().selectable();
                        } else {
                            ui.text(&self.scan_res_dump).mono().text_sm().selectable();
                        }
                    });
                    self.sync_scroll_position(ui, "scroll:scan-res-preview", &scroll);
                }
            });
        } else {
            ui.column()
                .w_fill()
                .h_fill()
                .items_center()
                .justify_center()
                .children(|ui| {
                    ui.text("请选择资源数据项").muted();
                });
        }
    }

    fn resource_groups(&self, kind_id: u16) -> Vec<(ResourceId, u16)> {
        let mut groups = Vec::new();
        let Some(def) = self.data.tables.get("resources") else {
            return groups;
        };
        let Some(nodes) = &def.tree_nodes else {
            return groups;
        };
        let convert = |meta: &crate::domain::scanner::ResourceNodeMeta| match &meta.id {
            crate::domain::scanner::ResourceNodeId::Id(id) => ResourceId::Id(*id),
            crate::domain::scanner::ResourceNodeId::Name(name) => ResourceId::Name(name.clone()),
        };
        for type_node in nodes {
            let Some(type_meta) = &type_node.resource else {
                continue;
            };
            if type_meta.id != crate::domain::scanner::ResourceNodeId::Id(kind_id) {
                continue;
            }
            let Some(ids) = &type_node.children else {
                continue;
            };
            for id_node in ids {
                let Some(id_meta) = &id_node.resource else {
                    continue;
                };
                let name = convert(id_meta);
                let Some(languages) = &id_node.children else {
                    continue;
                };
                for leaf in languages {
                    if let Some(language) = leaf.resource.as_ref().and_then(|meta| meta.language) {
                        groups.push((name.clone(), language));
                    }
                }
            }
        }
        groups
    }

    fn resource_icon_entries(&self) -> Vec<(u16, u16)> {
        let mut entries = Vec::new();
        let mut seen = Vec::new();
        for (name, language) in self.resource_groups(3) {
            if let ResourceId::Id(id) = name
                && !seen.contains(&id)
            {
                seen.push(id);
                entries.push((id, language));
            }
        }
        entries
    }

    pub(crate) fn delete_selected_resource(&mut self, ui: &mut Ui<'_>) {
        if self.scan_mem_target().is_some() {
            return;
        }
        let Some(key) = self.scan_res_key.clone() else {
            log::warn!("No data available");
            self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
            return;
        };
        self.show_confirm_dialog(
            ui,
            "删除资源",
            "确认删除当前选中的资源吗？",
            PendingDialogAction::DeleteResource {
                path: self.scan_path.clone(),
                key,
            },
        );
    }

    pub(crate) fn delete_resource_confirmed(&mut self, path: String, key: ResourceKey) {
        let request = crate::application::storage::ResourceDeleteRequest::new(path.clone(), key)
            .with_origin(crate::application::operation::UiOrigin {
                page: "scanner",
                entry: "delete_resource_dialog",
            });
        if self.execute_user(Ok(request)).completed().is_some() {
            log::info!("Deleted resource");
            self.notify_toast(Some(ToastMessage::info(t!("resource_deleted").to_string())));
            if self.scan_path == path {
                self.request_scan();
            }
        }
    }

    pub(crate) fn modify_pe_icon(&mut self, ico_path: &str) {
        if self.scan_mem_target().is_some() {
            return;
        }
        let groups = self.resource_groups(14);
        let target = match &self.scan_res_key {
            Some(key) if key.kind == ResourceId::Id(14) => groups
                .iter()
                .find(|(name, language)| name == &key.name && *language == key.language)
                .or_else(|| groups.iter().find(|(name, _)| name == &key.name))
                .cloned(),
            _ => None,
        }
        .or_else(|| groups.first().cloned())
        .unwrap_or((ResourceId::Id(1), 1033));
        let icons = self.resource_icon_entries();
        let request = crate::application::files::ModifyPeIconRequest {
            scan_path: self.scan_path.clone(),
            ico_path: ico_path.to_owned(),
            group: target.0.clone(),
            language: target.1,
            icons,
            origin: Some(crate::application::operation::UiOrigin {
                page: "scanner",
                entry: "modify_icon_dialog",
            }),
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_reloc_items(&mut self) {
        let rows = self
            .reloc_selected
            .and_then(|index| self.reloc_groups.get(index).copied())
            .and_then(|(start, end)| {
                self.reloc_all_rows
                    .get(start..end)
                    .map(|slice| slice.to_vec())
            })
            .unwrap_or_default();
        if let Some(def) = self.data.table_mut("relocItems") {
            def.rows = rows;
        }
        self.table_cell_selection.remove("table-relocItems");
        self.table_row_selection.remove("table-relocItems");
        self.table_selected.remove("table-relocItems");
    }

    pub(crate) fn refresh_import_funcs(&mut self) {
        let rows = self
            .import_selected
            .and_then(|index| self.import_groups.get(index).copied())
            .and_then(|(start, end)| {
                self.import_all_rows
                    .get(start..end)
                    .map(|slice| slice.to_vec())
            })
            .unwrap_or_default();
        if let Some(def) = self.data.table_mut("importFuncs") {
            def.rows = rows;
        }
        self.table_cell_selection.remove("table-importFuncs");
        self.table_row_selection.remove("table-importFuncs");
        self.table_selected.remove("table-importFuncs");
    }
}

/// 流式转储扫描目标：文件走分块复制，进程内存分块读取，避免整文件常驻内存。
pub(crate) fn dump_scan_source(
    source: crate::app::ScanDumpSource,
    destination: std::path::PathBuf,
    cancel: crate::services::background::CancelToken,
) -> Result<std::path::PathBuf, AppError> {
    use std::io::{Read, Write};
    const CHUNK: usize = 1024 * 1024;
    let file = std::fs::File::create(&destination)
        .map_err(|error| AppError::io("create dump file", error))?;
    let mut output = std::io::BufWriter::new(file);
    match source {
        crate::app::ScanDumpSource::File(path) => {
            let mut input = std::fs::File::open(&path)
                .map_err(|error| AppError::io("open scan source", error))?;
            let mut buffer = vec![0u8; CHUNK];
            loop {
                if cancel.is_cancelled() {
                    return Err(AppError::Background(BackgroundError::Cancelled));
                }
                let read = input
                    .read(&mut buffer)
                    .map_err(|error| AppError::io("read scan source", error))?;
                if read == 0 {
                    break;
                }
                output
                    .write_all(&buffer[..read])
                    .map_err(|error| AppError::io("write dump file", error))?;
            }
        }
        crate::app::ScanDumpSource::Process { pid, base, size } => {
            let mut offset = 0usize;
            while offset < size {
                if cancel.is_cancelled() {
                    return Err(AppError::Background(BackgroundError::Cancelled));
                }
                let chunk = (size - offset).min(CHUNK);
                let bytes = crate::windows::kernel::sys_ops::read_process_memory(
                    pid,
                    base.saturating_add(offset as u64),
                    chunk,
                )
                .map_err(AppError::from)?;
                if bytes.is_empty() {
                    break;
                }
                output
                    .write_all(&bytes)
                    .map_err(|error| AppError::io("write dump file", error))?;
                offset = offset.saturating_add(bytes.len());
                if bytes.len() < chunk {
                    break;
                }
            }
        }
    }
    output
        .flush()
        .map_err(|error| AppError::io("flush dump file", error))?;
    Ok(destination)
}

fn find_header_value(nodes: &[crate::data::TreeNode], name: &str) -> Option<String> {
    for node in nodes {
        if node.cells.get(1).map(String::as_str) == Some(name) {
            if let Some(value) = node.cells.get(2) {
                let value = value.trim();
                if !value.is_empty() && value != "-" {
                    return Some(value.to_owned());
                }
            }
        }
        if let Some(children) = &node.children
            && let Some(value) = find_header_value(children, name)
        {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod scanner_headerless_menu_tests {
    use super::*;

    struct Harness {
        app: App,
        open: bool,
    }

    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            if let Some(def) = self.app.data.table_mut("summaryDown") {
                def.rows.clear();
            }
            self.app.scan_headerless_table(ui, "summaryDown");
            self.open = ui.context_menu_open();
        }
    }

    #[test]
    fn blank_headerless_table_opens_context_menu() {
        {
            let mut target = match cpui::Offscreen::new(800.0, 400.0, 1.0) {
                Ok(target) => target,
                Err(_) => return,
            };
            let mut ctx = cpui::Context::new(cpui::Theme::light());
            let mut app = Harness {
                app: App::default(),
                open: false,
            };
            ctx.input.pointer = None;
            ctx.frame(&mut target, &mut app);
            ctx.input.pointer = Some((100.0, 100.0));
            ctx.frame(&mut target, &mut app);
            ctx.input.pointer = Some((100.0, 100.0));
            ctx.input.secondary = true;
            ctx.frame(&mut target, &mut app);
            assert!(app.open, "headerless scanner table menu should open");
            ctx.input.secondary = false;
            ctx.frame(&mut target, &mut app);
        }
    }
}

#[cfg(test)]
mod scan_edit_position_tests {
    use super::*;
    use crate::domain::scanner::ScanSection;

    fn file_app() -> App {
        let mut app = App::default();
        app.scan_path = "C:\\sample.bin".to_owned();
        app.scan_size_of_headers = 0x400;
        app.scan_sections = vec![
            ScanSection {
                virtual_address: 0x1000,
                virtual_size: 0x1000,
                raw_pointer: 0x400,
                raw_size: 0x1000,
            },
            ScanSection {
                virtual_address: 0x2000,
                virtual_size: 0x1000,
                raw_pointer: 0x1400,
                raw_size: 0x1000,
            },
        ];
        app
    }

    fn cells(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn export_table_only_maps_address_rows() {
        let app = file_app();
        assert!(
            app.resolve_scan_edit_position(
                Some("table-export"),
                &cells(&["TimeDateStamp", "0x65000000"])
            )
            .is_none()
        );
        assert!(
            app.resolve_scan_edit_position(Some("table-export"), &cells(&["Base", "0x1"]))
                .is_none()
        );
        assert!(
            app.resolve_scan_edit_position(
                Some("table-export"),
                &cells(&["Characteristics", "0x4000"])
            )
            .is_none()
        );
        assert!(matches!(
            app.resolve_scan_edit_position(Some("table-export"), &cells(&["Name", "0x1234"])),
            Some(ScanEditPosition::File(0x634))
        ));
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-export"),
                &cells(&["AddressOfFunctions", "0x2000"])
            ),
            Some(ScanEditPosition::File(0x1400))
        ));
    }

    #[test]
    fn zero_and_unmapped_rvas_do_not_fall_back_to_file_offsets() {
        let app = file_app();
        assert!(
            app.resolve_scan_edit_position(
                Some("table-exportFuncs"),
                &cells(&["1", "0x1", "0x0", "Ordinal"])
            )
            .is_none()
        );
        assert!(
            app.resolve_scan_edit_position(
                Some("table-exportFuncs"),
                &cells(&["1", "0x1", "0x9000", "Name"])
            )
            .is_none()
        );
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-exportFuncs"),
                &cells(&["1", "0x1", "0x1200", "Name"])
            ),
            Some(ScanEditPosition::File(0x600))
        ));
        assert!(
            app.resolve_scan_edit_position(
                Some("table-scanElfSymbols"),
                &cells(&["0", "ext", "0x0", "0", "FUNC", "GLOBAL", "DEFAULT", "0", ""])
            )
            .is_none()
        );
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-scanElfSymbols"),
                &cells(&[
                    "1", "main", "0x1200", "0x10", "FUNC", "GLOBAL", "DEFAULT", "1", ".text"
                ])
            ),
            Some(ScanEditPosition::File(0x600))
        ));
    }

    #[test]
    fn debug_only_maps_explicit_pointer_rows() {
        let app = file_app();
        assert!(
            app.resolve_scan_edit_position(Some("table-debug"), &cells(&["GUID", "{00000000}"]))
                .is_none()
        );
        assert!(
            app.resolve_scan_edit_position(
                Some("table-debug"),
                &cells(&["TimeDateStamp", "0x65000000"])
            )
            .is_none()
        );
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-debug"),
                &cells(&["PointerToRawData", "0x500"])
            ),
            Some(ScanEditPosition::File(0x500))
        ));
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-debug"),
                &cells(&["AddressOfRawData", "0x1100"])
            ),
            Some(ScanEditPosition::File(0x500))
        ));
    }

    #[test]
    fn import_table_uses_nonzero_lookup_or_address_table_rva() {
        let app = file_app();
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-import"),
                &cells(&["KERNEL32.dll", "0x0", "0x0", "0x0", "0x2000"])
            ),
            Some(ScanEditPosition::File(0x1400))
        ));
        assert!(
            app.resolve_scan_edit_position(
                Some("table-import"),
                &cells(&["KERNEL32.dll", "0x0", "0x0", "0x0", "0x0"])
            )
            .is_none()
        );
    }

    #[test]
    fn sections_and_mach_o_skip_zero_raw_ranges() {
        let app = file_app();
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-sections"),
                &cells(&[
                    ".text",
                    "0x1000",
                    "0x1000",
                    "0x1000",
                    "0x400",
                    "0",
                    "0",
                    "0",
                    "0",
                    "5.0",
                    "0x60000020"
                ])
            ),
            Some(ScanEditPosition::File(0x400))
        ));
        assert!(
            app.resolve_scan_edit_position(
                Some("table-sections"),
                &cells(&[
                    ".bss",
                    "0x1000",
                    "0x3000",
                    "0x0",
                    "0x0",
                    "0",
                    "0",
                    "0",
                    "0",
                    "0",
                    "0xC0000080"
                ])
            )
            .is_none()
        );
        assert!(
            app.resolve_scan_edit_position(
                Some("table-scanMachOSegments"),
                &cells(&[
                    "0",
                    "__PAGEZERO",
                    "0x0",
                    "0x1000",
                    "0x0",
                    "0x0",
                    "0",
                    "0",
                    "0"
                ])
            )
            .is_none()
        );
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-scanMachOSegments"),
                &cells(&[
                    "1", "__TEXT", "0x1000", "0x1000", "0x0", "0x1000", "7", "5", "1"
                ])
            ),
            Some(ScanEditPosition::File(0x0))
        ));
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-scanMachOSections"),
                &cells(&[
                    "0",
                    "__text",
                    "__TEXT",
                    "0x1000",
                    "0x100",
                    "0x1000",
                    "4",
                    "0",
                    "0x80000400"
                ])
            ),
            Some(ScanEditPosition::File(0x1000))
        ));
        assert!(
            app.resolve_scan_edit_position(
                Some("table-scanMachOSections"),
                &cells(&[
                    "0", "__bss", "__DATA", "0x2000", "0x100", "0x0", "4", "0", "0x1"
                ])
            )
            .is_none()
        );
    }

    #[test]
    fn memory_target_positions_require_rva_or_offset_mapping() {
        let mut app = file_app();
        app.scan_path = "mem://1234:0x700000000:0x10000".to_owned();
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-exportFuncs"),
                &cells(&["1", "0x1", "0x1200", "Name"])
            ),
            Some(ScanEditPosition::Memory(0x700001200))
        ));
        assert!(
            app.resolve_scan_edit_position(
                Some("table-exportFuncs"),
                &cells(&["1", "0x1", "0x9000", "Name"])
            )
            .is_none()
        );
        assert!(matches!(
            app.resolve_scan_edit_position(
                Some("table-scanLoadConfig"),
                &cells(&["Size", "0x500", "0x100", ""])
            ),
            Some(ScanEditPosition::Memory(0x700001100))
        ));
        assert!(
            app.resolve_scan_edit_position(
                Some("table-scanLoadConfig"),
                &cells(&["Size", "0x5000", "0x100", ""])
            )
            .is_none()
        );
    }

    #[test]
    fn tables_without_address_columns_ignore_activation() {
        let app = file_app();
        assert!(
            app.resolve_scan_edit_position(
                Some("table-scanElfDynamic"),
                &cells(&["1", "", "0x10", ""])
            )
            .is_none()
        );
        assert!(
            app.resolve_scan_edit_position(
                Some("table-scanDotNetFields"),
                &cells(&["flag", "ILONLY", ""])
            )
            .is_none()
        );
    }
}
