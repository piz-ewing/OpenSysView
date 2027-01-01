use crate::app::App;
use crate::data::Col;
use crate::domain::common::WildcardMatcher;
use crate::messages::tr;
use crate::ui::controls::table::{sort_compare, sort_dir};
use crate::ui::toast::ToastMessage;
use crate::ui::{nav_sidebar, page_tabs};
use cpui::t;
use cpui::{Style, Ui};
use std::sync::Arc;

use crate::domain::coder::{
    ACCESS_TYPES, ALG_TYPES, CP_FMT, access_mask_update, compute_math, format_bytes, utf7_bytes,
    utf16_bytes, utf32_bytes,
};
pub(crate) use crate::domain::coder::{access_mask_type_index, access_mask_type_key};

pub fn alg_update(kind: usize, mode: usize, raw: &str, key: &str) -> String {
    let output = crate::domain::coder::alg_update(kind, mode, raw, key);
    if output == "key cannot be empty" {
        t!("key_cannot_be_empty").to_string()
    } else {
        output
    }
}

fn map_asm_error(error: String) -> String {
    if let Some(rest) = error.strip_prefix("compile error at line ")
        && let Ok(line) = rest.trim().parse::<usize>()
    {
        return t!("compile_error_at_line", line = line).to_string();
    }
    if error == "unsupported architecture" {
        return t!("asm_unsupported_arch").to_string();
    }
    error
}

fn assemble(input: &str, fmt: usize, arch: usize) -> Result<String, String> {
    crate::domain::coder::assemble(input, fmt, arch).map_err(map_asm_error)
}

fn disassemble(output: &str, arch: usize) -> Result<String, String> {
    crate::domain::coder::disassemble(output, arch).map_err(map_asm_error)
}

#[derive(Default)]
struct ConstOrderCache {
    valid: bool,
    filter: String,
    wildcard: bool,
    sort: Option<(usize, i8)>,
    rows_len: usize,
    order: Arc<Vec<usize>>,
}

impl App {
    pub fn coder_page(&mut self, ui: &mut Ui<'_>) {
        let tabs = self.data.layout.coderkit.west_tabs.clone();
        let labels: Vec<String> = tabs.iter().map(|t| t.label.clone()).collect();
        let surface = crate::ui::theme::page_surface(ui.theme());
        ui.row().w_fill().h_fill().gap(0).children(|ui| {
            let mut current = self.coder_tab.min(labels.len().saturating_sub(1));
            nav_sidebar(ui, &mut current, &labels);
            self.coder_tab = current;
            ui.column()
                .w_fill()
                .h_fill()
                .gap(8)
                .p(10)
                .bg(surface)
                .children(|ui| {
                    crate::ui::theme::paint_page_background(ui, &mut self.icons);
                    match self.coder_tab {
                        0 => self.codepoints_pane(ui),
                        1 => self.mathcalc_pane(ui),
                        2 => self.constants_pane(ui),
                        3 => self.algorithms_pane(ui),
                        _ => self.asm_pane(ui),
                    }
                });
        });
    }

    fn codepoints_pane(&mut self, ui: &mut Ui<'_>) {
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text(t!("format")).font_semibold();
            for (v, label) in CP_FMT {
                ui.radio(&mut self.cp_format, *v, tr(label));
            }
            ui.vertical_separator();
            ui.radio(&mut self.cp_width, 0, t!("m_1_byte").to_string());
            ui.radio(&mut self.cp_width, 1, t!("m_2_bytes").to_string());
            ui.radio(&mut self.cp_width, 2, t!("m_4_bytes").to_string());
            ui.vertical_separator();
            ui.radio(&mut self.cp_radix, 0, t!("hex").to_string());
            ui.radio(&mut self.cp_radix, 1, t!("decimal").to_string());
            ui.radio(&mut self.cp_radix, 2, t!("octal").to_string());
            ui.spacer();
            if ui
                .button(t!("code_page_identifiers").to_string())
                .small()
                .ghost()
                .clicked()
            {
                self.notify_toast(Some(ToastMessage::info(
                    t!("code_page_identifiers_hint").to_string(),
                )));
            }
        });
        ui.row().w_fill().gap(8).items_start().children(|ui| {
            ui.text(t!("text")).w(88).font_semibold();
            ui.text_input(&mut self.cp_input)
                .placeholder(t!("enter_text_to_encode"))
                .multiline(7)
                .w_fill();
        });
        let text = self.cp_input.clone();
        let fmt = self.cp_format;
        let width = self.cp_width + 1;
        let radix = self.cp_radix;
        let lang = self.lang;
        let rows = ui.local_mut(
            ("coder_codepoints_rows",),
            || {
                (
                    String::new(),
                    usize::MAX,
                    0usize,
                    0usize,
                    99u8,
                    Arc::new(Vec::<(String, String)>::new()),
                )
            },
            |state| {
                if state.0 != text
                    || state.1 != fmt
                    || state.2 != width
                    || state.3 != radix
                    || state.4 != lang
                {
                    let utf8 = text.as_bytes().to_vec();
                    let ascii: Vec<u8> = text
                        .chars()
                        .map(|c| {
                            let cp = c as u32;
                            if cp < 128 { cp as u8 } else { 0x3F }
                        })
                        .collect();
                    let utf16le = utf16_bytes(&text, true);
                    let utf16be = utf16_bytes(&text, false);
                    let utf32le = utf32_bytes(&text, true);
                    let utf32be = utf32_bytes(&text, false);
                    let utf7 = utf7_bytes(&text);
                    state.5 = Arc::new(vec![
                        (
                            t!("default_encoding").to_string(),
                            format_bytes(&utf8, fmt, width, radix),
                        ),
                        ("ASCII:".into(), format_bytes(&ascii, fmt, width, radix)),
                        ("UNICODE:".into(), format_bytes(&utf16le, fmt, width, radix)),
                        ("UTF-7:".into(), format_bytes(&utf7, fmt, width, radix)),
                        ("UTF-8:".into(), format_bytes(&utf8, fmt, width, radix)),
                        ("UTF-16:".into(), format_bytes(&utf16le, fmt, width, radix)),
                        (
                            "UTF-16BE:".into(),
                            format_bytes(&utf16be, fmt, width, radix),
                        ),
                        ("UTF-32:".into(), format_bytes(&utf32le, fmt, width, radix)),
                        (
                            "UTF-32BE:".into(),
                            format_bytes(&utf32be, fmt, width, radix),
                        ),
                        ("GBK:".into(), format_bytes(&utf8, fmt, width, radix)),
                        ("BIG5:".into(), format_bytes(&utf8, fmt, width, radix)),
                    ]);
                    state.0 = text;
                    state.1 = fmt;
                    state.2 = width;
                    state.3 = radix;
                    state.4 = lang;
                }
                Arc::clone(&state.5)
            },
        );
        for (label, value) in rows.iter() {
            let mut v = value.clone();
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.container(
                    Style::row()
                        .w(96.0)
                        .h(24.0)
                        .items_center()
                        .justify_center()
                        .bg(ui.theme().muted)
                        .border(1.0, ui.theme().border),
                )
                .children(|ui| {
                    ui.text(label).text_sm().muted();
                });
                ui.text_input(&mut v).mono().small().w_fill();
            });
        }
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(
                Style::row()
                    .w(96.0)
                    .h(24.0)
                    .items_center()
                    .justify_center()
                    .bg(ui.theme().muted)
                    .border(1.0, ui.theme().border),
            )
            .children(|ui| {
                ui.text(t!("code_page")).text_sm().muted();
            });
            if ui
                .text_input(&mut self.cp_codepage)
                .placeholder("65001")
                .mono()
                .small()
                .w(120)
                .submitted()
            {
                let map = |v: &str| match v {
                    "65001" => Some("UTF-8"),
                    "936" => Some("GBK"),
                    "950" => Some("BIG5"),
                    "1252" => Some("Windows-1252"),
                    "437" => Some("IBM437"),
                    "866" => Some("CP866"),
                    "1200" => Some("UTF-16LE"),
                    "1201" => Some("UTF-16BE"),
                    "12000" => Some("UTF-32LE"),
                    "12001" => Some("UTF-32BE"),
                    _ => None,
                };
                let v = self.cp_codepage.trim().to_owned();
                if let Some(name) = map(&v) {
                    self.notify_toast(Some(ToastMessage::info(
                        t!("code_page_result", value = v, name = name).to_string(),
                    )));
                }
            }
        });
    }

    fn mathcalc_pane(&mut self, ui: &mut Ui<'_>) {
        ui.row().w_fill().gap(12).items_center().children(|ui| {
            ui.text(t!("format")).font_semibold();
            ui.radio(&mut self.mc_endian, 0, t!("little_endian").to_string());
            ui.radio(&mut self.mc_endian, 1, t!("big_endian").to_string());
            ui.vertical_separator();
            ui.radio(&mut self.mc_size, 0, "BYTE");
            ui.radio(&mut self.mc_size, 1, "WORD");
            ui.radio(&mut self.mc_size, 2, "DWORD");
            ui.radio(&mut self.mc_size, 3, "QWORD");
            ui.radio(&mut self.mc_size, 4, "BigNumber");
            ui.vertical_separator();
            ui.checkbox(&mut self.mc_pad, t!("zero_pad"));
            ui.checkbox(&mut self.mc_signed, t!("signed"));
            ui.checkbox(&mut self.mc_opt, t!("pretty_display"));
        });
        ui.row().w_fill().gap(8).items_start().children(|ui| {
            ui.text(t!("expression")).w(78).font_semibold();
            ui.text_input(&mut self.mc_expr)
                .placeholder(t!("enter_expression"))
                .multiline(3)
                .mono()
                .w_fill();
        });
        let result = compute_math(
            &self.mc_expr,
            self.mc_size,
            self.mc_signed,
            self.mc_endian == 1,
            self.mc_opt,
            self.mc_pad,
        );
        let rows: Vec<(String, String)> = match result {
            Some(rows) => rows,
            None => [
                "结果", "HEX", "DEC", "OCT", "BIN", "FLOAT", "DOUBLE", "CHAR", "MISC",
            ]
            .iter()
            .map(|s| (tr(s).into_owned(), String::new()))
            .collect(),
        };
        for (label, value) in rows {
            let mut v = value;
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("{}:", tr(&label))).w(78).font_semibold();
                ui.text_input(&mut v).mono().small().w_fill();
            });
        }
        ui.separator();
        ui.row().gap(8).children(|ui| {
            ui.text(tr("操作符:")).w(74).font_semibold();
            ui.text("+ - * / % & | ~ ^ >> << ( )").text_sm();
        });
        ui.row().gap(8).children(|ui| {
            ui.text(tr("操作数:")).w(74).font_semibold();
            ui.text(t!("operands_hint")).text_sm();
        });
        for (k, v) in [
            ("示例1:", "1 + 0xA + Ch + 0n100 + 0t17 + 0y11"),
            ("示例2:", "(0x100+(0xaaa+0x3)>>2)^0xff"),
            ("示例3:", "1.2*5+1.0*9"),
        ] {
            ui.row().gap(8).children(|ui| {
                ui.text(tr(k)).w(74).font_semibold();
                if ui.button(v).small().ghost().clicked() {
                    self.mc_expr = v.to_owned();
                }
            });
        }
    }

    fn constants_pane(&mut self, ui: &mut Ui<'_>) {
        let subtabs: &[(usize, &str)] = &[
            (0, "常量工具"),
            (1, "NTSTATUS"),
            (2, "AccessMask"),
            (3, "消息ID"),
        ];
        let labels: Vec<String> = subtabs.iter().map(|(_, label)| label.to_string()).collect();
        let mut current = self.const_tab.min(labels.len().saturating_sub(1));
        page_tabs(ui, &mut current, &labels);
        self.const_tab = current;
        ui.separator();
        match self.const_tab {
            0 => self.constant_utils(ui),
            1 => self.ntstatus_table(ui),
            2 => self.access_mask_pane(ui),
            _ => self.msgid_table(ui),
        }
    }

    fn constant_utils(&mut self, ui: &mut Ui<'_>) {
        let read_hex = |s: &str| -> i128 {
            let t = s.trim();
            if t.is_empty() {
                return 0;
            }
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                i128::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                t.parse::<i128>().unwrap_or(0)
            }
        };
        let mut dos = self.cu_dos.clone();
        let mut nt = self.cu_nt.clone();
        let mut hr = self.cu_hr.clone();
        ui.column().w_fill().gap(6).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("dos_error")).w(90);
                if ui
                    .text_input(&mut dos)
                    .placeholder(t!("enter_dos_error"))
                    .mono()
                    .w_fill()
                    .changed()
                {
                    if dos.trim().is_empty() {
                        nt.clear();
                        hr.clear();
                    } else {
                        let code = read_hex(&dos);
                        nt = format!("0x{:08X}", code);
                        hr = format!("0x{:08X}", 0x80070000u64 | (code as u64 & 0xFFFF));
                    }
                }
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("NTSTATUS:").w(90);
                if ui
                    .text_input(&mut nt)
                    .placeholder(t!("enter_ntstatus"))
                    .mono()
                    .w_fill()
                    .changed()
                {
                    if nt.trim().is_empty() {
                        dos.clear();
                        hr.clear();
                    } else {
                        let code = read_hex(&nt);
                        dos = (code & 0xFFFF).to_string();
                        hr = format!("0x{:08X}", 0x80070000u64 | (code as u64 & 0xFFFF));
                    }
                }
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("HRESULT:").w(90);
                if ui
                    .text_input(&mut hr)
                    .placeholder(t!("enter_hresult"))
                    .mono()
                    .w_fill()
                    .changed()
                {
                    if hr.trim().is_empty() {
                        dos.clear();
                        nt.clear();
                    } else {
                        let code = read_hex(&hr) & 0xFFFF;
                        dos = code.to_string();
                        nt = format!("0x{:08X}", code);
                    }
                }
            });
        });
        self.cu_dos = dos;
        self.cu_nt = nt;
        self.cu_hr = hr;
        self.cu_msg = if self.cu_dos.trim().is_empty()
            && self.cu_nt.trim().is_empty()
            && self.cu_hr.trim().is_empty()
        {
            String::new()
        } else {
            let nt_value = read_hex(&self.cu_nt) as u64 as u32;
            let key = if nt_value >= 0xC000_0000 {
                format!("0x{nt_value:x}")
            } else {
                format!("0x{:x}", read_hex(&self.cu_dos))
            };
            match key.as_str() {
                "0x5" => t!("error_access_denied").to_string(),
                "0x0" => t!("error_success").to_string(),
                "0x2" => t!("error_file_not_found").to_string(),
                "0x3" => t!("error_path_not_found").to_string(),
                "0x57" => t!("error_invalid_parameter").to_string(),
                "0xc0000005" => t!("status_access_violation").to_string(),
                _ => t!("unknown_error_code").to_string(),
            }
        };
        let mut m = self.cu_msg.clone();
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("error_message")).w(90);
            ui.text_input(&mut m).w_fill().read_only();
        });
    }

    fn ntstatus_table(&mut self, ui: &mut Ui<'_>) {
        let rows = Arc::clone(&self.data.extras.ck_ntstatus);
        self.begin_filter_input(ui, "const-ntstatus");
        let mut filter_response = None;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("filter")).w(50);
            filter_response = Some(
                ui.text_input(&mut self.const_nt_filter)
                    .placeholder(t!("enter_filter_text"))
                    .w(260)
                    .response(),
            );
            ui.checkbox(&mut self.const_nt_regex, t!("regex"));
            ui.spacer();
            ui.text(format!("{}: {}", t!("count"), rows.len())).muted();
        });
        if let Some(response) = filter_response.as_ref() {
            let filter_value = self.const_nt_filter.clone();
            self.register_filter_input(ui, "const-ntstatus", response, &filter_value);
        }
        let filter = self.const_nt_filter.clone();
        let wildcard = self.const_nt_regex;
        let sort_for_key = self.const_nt_sort.map(|s| (s.column, sort_dir(s)));
        let order = ui.local_mut(
            ("const-ntstatus-order",),
            ConstOrderCache::default,
            |cache| {
                if !cache.valid
                    || cache.filter != filter
                    || cache.wildcard != wildcard
                    || cache.sort != sort_for_key
                    || cache.rows_len != rows.len()
                {
                    let matcher = WildcardMatcher::new(&filter, wildcard);
                    cache.order = Arc::new(
                        (0..rows.len())
                            .filter(|i| matcher.is_match(&rows[*i].join(" ")))
                            .collect(),
                    );
                    if let Some(sort) = self.const_nt_sort {
                        let dir = sort_dir(sort);
                        Arc::make_mut(&mut cache.order).sort_by(|a, b| {
                            let sa = rows[*a].get(sort.column).map(String::as_str).unwrap_or("");
                            let sb = rows[*b].get(sort.column).map(String::as_str).unwrap_or("");
                            sort_compare(sa, sb, dir)
                        });
                    }
                    cache.filter = filter.clone();
                    cache.wildcard = wildcard;
                    cache.sort = sort_for_key;
                    cache.rows_len = rows.len();
                    cache.valid = true;
                }
                cache.order.clone()
            },
        );
        let mut selected = self.const_nt_sel;
        let mut sort = self.const_nt_sort;
        let cols = [
            Col {
                t: "代码".into(),
                w: 110.0,
            },
            Col {
                t: "名称".into(),
                w: 250.0,
            },
            Col {
                t: "描述".into(),
                w: 30.0,
            },
        ];
        let result = self.render_flat_table(
            ui,
            "const-ntstatus",
            &cols,
            rows.as_slice(),
            Some(order.as_slice()),
            true,
            23.0,
            &mut selected,
            Some(&mut sort),
        );
        self.const_nt_sort = sort;
        if result.sort_changed {
            self.const_nt_sel = None;
        } else {
            self.const_nt_sel = selected;
        }
    }

    fn msgid_table(&mut self, ui: &mut Ui<'_>) {
        let rows = Arc::clone(&self.data.extras.ck_msgid);
        self.begin_filter_input(ui, "const-msgid");
        let mut filter_response = None;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("filter")).w(50);
            filter_response = Some(
                ui.text_input(&mut self.const_msg_filter)
                    .placeholder(t!("enter_filter_text"))
                    .w(260)
                    .response(),
            );
            ui.checkbox(&mut self.const_msg_regex, t!("regex"));
            ui.spacer();
            ui.text(format!("{}: {}", t!("count"), rows.len())).muted();
        });
        if let Some(response) = filter_response.as_ref() {
            let filter_value = self.const_msg_filter.clone();
            self.register_filter_input(ui, "const-msgid", response, &filter_value);
        }
        let filter = self.const_msg_filter.clone();
        let wildcard = self.const_msg_regex;
        let sort_for_key = self.const_msg_sort.map(|s| (s.column, sort_dir(s)));
        let order = ui.local_mut(("const-msgid-order",), ConstOrderCache::default, |cache| {
            if !cache.valid
                || cache.filter != filter
                || cache.wildcard != wildcard
                || cache.sort != sort_for_key
                || cache.rows_len != rows.len()
            {
                let matcher = WildcardMatcher::new(&filter, wildcard);
                cache.order = Arc::new(
                    (0..rows.len())
                        .filter(|i| matcher.is_match(&rows[*i].join(" ")))
                        .collect(),
                );
                if let Some(sort) = self.const_msg_sort {
                    let dir = sort_dir(sort);
                    Arc::make_mut(&mut cache.order).sort_by(|a, b| {
                        let sa = rows[*a].get(sort.column).map(String::as_str).unwrap_or("");
                        let sb = rows[*b].get(sort.column).map(String::as_str).unwrap_or("");
                        sort_compare(sa, sb, dir)
                    });
                }
                cache.filter = filter.clone();
                cache.wildcard = wildcard;
                cache.sort = sort_for_key;
                cache.rows_len = rows.len();
                cache.valid = true;
            }
            cache.order.clone()
        });
        let mut selected = self.const_msg_sel;
        let mut sort = self.const_msg_sort;
        let cols = [
            Col {
                t: "消息ID".into(),
                w: 110.0,
            },
            Col {
                t: "名称".into(),
                w: 250.0,
            },
            Col {
                t: "描述".into(),
                w: 30.0,
            },
        ];
        let result = self.render_flat_table(
            ui,
            "const-msgid",
            &cols,
            rows.as_slice(),
            Some(order.as_slice()),
            true,
            23.0,
            &mut selected,
            Some(&mut sort),
        );
        self.const_msg_sort = sort;
        if result.sort_changed {
            self.const_msg_sel = None;
        } else {
            self.const_msg_sel = selected;
        }
    }

    fn access_mask_pane(&mut self, ui: &mut Ui<'_>) {
        let key = ACCESS_TYPES
            .get(self.const_access_type)
            .map(|x| x.0)
            .unwrap_or("process");
        let flags = self
            .data
            .extras
            .ck_access_flags
            .get(key)
            .cloned()
            .unwrap_or_default();
        let view = access_mask_update(&self.const_access_mask, &flags);
        self.const_access_view = view;
        ui.row().w_fill().h_fill().gap(16).children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text("AccessMask:").font_semibold();
                    ui.text_input(&mut self.const_access_mask)
                        .placeholder(t!("enter_access_mask"))
                        .mono()
                        .w_fill();
                });
                ui.row().w_fill().gap(16).items_start().children(|ui| {
                    ui.column().gap(6).children(|ui| {
                        for (i, (_, label)) in ACCESS_TYPES.iter().enumerate().take(7) {
                            ui.radio(&mut self.const_access_type, i, *label);
                        }
                    });
                    ui.column().gap(6).children(|ui| {
                        for (i, (_, label)) in ACCESS_TYPES.iter().enumerate().skip(7) {
                            ui.radio(&mut self.const_access_type, i, *label);
                        }
                    });
                });
            });
            ui.column().w_fill().h_fill().gap(4).children(|ui| {
                ui.text(t!("parsed_result")).font_semibold();
                let result_bg = ui.theme().surface;
                let (_, scroll) = ui
                    .scroll()
                    .w_fill()
                    .h_fill()
                    .p(6)
                    .bordered()
                    .bg(result_bg)
                    .children_with_response(|ui| {
                        ui.text(&self.const_access_view)
                            .mono()
                            .text_sm()
                            .selectable();
                    });
                self.sync_scroll_position(ui, "scroll:coder-access-view", &scroll);
            });
        });
    }

    fn algorithms_pane(&mut self, ui: &mut Ui<'_>) {
        ui.text(t!("type_2")).font_semibold();
        for indices in [(0usize, 7usize), (7, 14), (14, 21)] {
            ui.row().w_fill().gap(14).items_center().children(|ui| {
                for i in indices.0..indices.1 {
                    let label = ALG_TYPES[i].0;
                    ui.radio(&mut self.alg_type, i, label);
                }
            });
        }
        ui.separator();
        if self.alg_type >= 14 {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(t!("key")).font_semibold();
                ui.text_input(&mut self.alg_key)
                    .placeholder(t!("enter_key"))
                    .mono()
                    .w(260);
                ui.text(t!("aes_uses_16_24_32_bytes_des_8_3des_24_rc_43bf6699"))
                    .muted()
                    .text_sm();
            });
        }
        ui.row().w_fill().h_fill().gap(8).children(|ui| {
            ui.column().w_fill().h_fill().gap(4).children(|ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("plaintext")).font_semibold();
                    ui.radio(&mut self.alg_mode, 0, t!("text_2"));
                    ui.radio(&mut self.alg_mode, 1, t!("hex"));
                });
                let hex_mode = self.alg_mode == 1;
                let placeholder = if hex_mode {
                    t!("enter_plaintext_hex").to_string()
                } else {
                    t!("enter_plaintext_text").to_string()
                };
                ui.text_input(&mut self.alg_input)
                    .placeholder(placeholder)
                    .multiline(14)
                    .mono()
                    .w_fill()
                    .h_fill();
                ui.text(
                    t!(if hex_mode {
                        "algo_mode_hint_hex"
                    } else {
                        "algo_mode_hint_text"
                    })
                    .to_string(),
                )
                .text_sm()
                .muted()
                .w_fill();
            });
            self.alg_output =
                alg_update(self.alg_type, self.alg_mode, &self.alg_input, &self.alg_key);
            ui.column().w_fill().h_fill().gap(4).children(|ui| {
                ui.text(t!("ciphertext")).font_semibold();
                ui.text_input(&mut self.alg_output)
                    .placeholder(t!("algo_result_placeholder"))
                    .multiline(14)
                    .mono()
                    .w_fill()
                    .h_fill();
            });
        });
    }

    fn asm_pane(&mut self, ui: &mut Ui<'_>) {
        let mut settings_changed = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("platform")).font_semibold();
            if ui
                .select(
                    &mut self.asm_arch,
                    &[
                        (0, "x64"),
                        (1, "x86"),
                        (2, "x86_16"),
                        (3, "ARM64"),
                        (4, "ARM32"),
                        (5, "ARM16"),
                        (6, "MIPS64"),
                        (7, "MIPS32"),
                        (8, "MIPS16"),
                    ],
                )
                .small()
                .w(100)
                .changed()
            {
                settings_changed = true;
            }
            if self.asm_arch <= 2 && self.asm_endian != 0 {
                self.asm_endian = 0;
                settings_changed = true;
            }
            ui.text(t!("byte_order")).font_semibold();
            let little = t!("little_endian").to_string();
            let big = t!("big_endian").to_string();
            let disabled_endian: &[usize] = if self.asm_arch <= 2 { &[1] } else { &[] };
            if ui
                .select(&mut self.asm_endian, &[(0, little), (1, big)])
                .disabled_options(disabled_endian)
                .small()
                .w(130)
                .changed()
            {
                settings_changed = true;
            }
            ui.text(t!("format")).font_semibold();
            if ui
                .radio(&mut self.asm_fmt, 0, t!("none").to_string())
                .changed()
            {
                settings_changed = true;
            }
            if ui
                .radio(&mut self.asm_fmt, 1, t!("space").to_string())
                .changed()
            {
                settings_changed = true;
            }
            if ui.radio(&mut self.asm_fmt, 2, "\\x").changed() {
                settings_changed = true;
            }
        });
        ui.separator();
        let danger = ui.theme().danger;
        ui.row().w_fill().h(18.0).items_center().children(|ui| {
            if !self.asm_error.is_empty() {
                ui.text(&self.asm_error).text_sm().text_color(danger);
            }
        });
        let mut src_changed = false;
        let mut dst_changed = false;
        ui.row().w_fill().h_fill().gap(8).children(|ui| {
            if ui
                .text_input(&mut self.asm_src)
                .placeholder(t!("enter_assembly_instructions_e_g_mov_rax_f7d59408"))
                .multiline(18)
                .mono()
                .w_fill()
                .h_fill()
                .changed()
            {
                src_changed = true;
            }
            if ui
                .text_input(&mut self.asm_dst)
                .placeholder(t!("enter_machine_code_bytes"))
                .multiline(18)
                .mono()
                .w_fill()
                .h_fill()
                .changed()
            {
                dst_changed = true;
            }
        });
        if settings_changed {
            if self.asm_source_is_bytes {
                self.update_asm_from_bytes();
            } else {
                self.update_asm_from_source();
            }
            ui.request_repaint();
        } else if src_changed && !dst_changed {
            self.asm_source_is_bytes = false;
            self.update_asm_from_source();
            ui.request_repaint();
        } else if dst_changed && !src_changed {
            self.asm_source_is_bytes = true;
            self.update_asm_from_bytes();
            ui.request_repaint();
        }
    }

    fn update_asm_from_source(&mut self) {
        match assemble(&self.asm_src, self.asm_fmt, self.asm_arch) {
            Ok(output) => {
                self.asm_dst = output;
                self.asm_error.clear();
            }
            Err(error) => {
                self.asm_dst.clear();
                self.asm_error = error;
            }
        }
    }

    fn update_asm_from_bytes(&mut self) {
        match disassemble(&self.asm_dst, self.asm_arch) {
            Ok(source) => {
                self.asm_src = source;
                self.asm_error.clear();
            }
            Err(error) => {
                self.asm_src.clear();
                self.asm_error = error;
            }
        }
    }
}

#[cfg(test)]
mod asm_tool_tests {
    use super::*;

    #[test]
    fn mov_eax_immediate_roundtrips_in_little_endian() {
        let encoded = assemble("mov eax, 1", 0, 0).unwrap();
        assert_eq!(encoded, "B801000000");
        assert_eq!(disassemble(&encoded, 0).unwrap(), "mov eax, 0x1");
    }

    #[test]
    fn asm_format_matches_ui_radio_order() {
        assert_eq!(crate::domain::coder::asm_format(&[0x90, 0xCC], 0), "90CC");
        assert_eq!(crate::domain::coder::asm_format(&[0x90, 0xCC], 1), "90 CC");
        assert_eq!(
            crate::domain::coder::asm_format(&[0x90, 0xCC], 2),
            "\\x90\\xCC"
        );
    }

    #[test]
    fn assemble_rejects_invalid_instruction() {
        let error = assemble("nop\npush eax, 1", 0, 0).unwrap_err();
        assert_eq!(error, t!("compile_error_at_line", line = 2).to_string());
    }

    #[test]
    fn assemble_resolves_labels_and_rejects_unsupported_arch() {
        let encoded = assemble("start:\n  add rax, 1\n  jmp start", 0, 0).unwrap();
        let text = disassemble(&encoded, 0).unwrap();
        assert!(text.contains("add rax, 0x1"));
        assert!(text.contains("jmp"));
        assert_eq!(
            assemble("nop", 0, 3),
            Err(t!("asm_unsupported_arch").to_string())
        );
    }
}
