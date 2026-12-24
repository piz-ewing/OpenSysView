use crate::messages::tr;
use cpui::t;
use cpui::{Style, TableColumn, Ui};

use super::WindowKind;
use crate::app::App;
use crate::ui::controls::table::system_palette_color;

#[derive(Clone, Copy, Debug)]
enum PageTarget {
    Processes,
    Kernel { section: usize, tab: usize },
    Coder { section: usize, subtab: usize },
    Scanner { format: usize, tab: usize },
    Utilities { section: usize, tab: usize },
    Toolbox { section: usize },
}

#[derive(Clone, Copy, Debug)]
enum WindowLink {
    Settings,
    About,
    Properties,
    Modules,
    Handles,
    Memory,
    Search,
    Ioctl,
    ProcessTab(usize),
}

impl WindowLink {
    fn needs_process(self) -> bool {
        matches!(
            self,
            Self::Properties | Self::Modules | Self::Handles | Self::Memory | Self::ProcessTab(_)
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum Destination {
    Page(PageTarget),
    Window(WindowLink),
}

struct Entry {
    group: usize,
    label: &'static str,
    heading: bool,
    destination: Destination,
    search: String,
}

pub struct FeatureMapState {
    pub query: String,
    pub process: Option<(u32, String)>,
    pub error: Option<String>,
    pub close_requested: bool,
    entries: Vec<Entry>,
}

impl FeatureMapState {
    pub fn new(process: Option<(u32, String)>) -> Self {
        Self {
            query: String::new(),
            process,
            error: None,
            close_requested: false,
            entries: build_entries(),
        }
    }
}

const GROUP_LABELS: [&str; 7] = [
    "进程",
    "内核",
    "编程助手",
    "文件扫描",
    "系统检测",
    "工具库",
    "常用窗口",
];

const GROUP_PAGES: [Option<PageTarget>; 7] = [
    Some(PageTarget::Processes),
    Some(PageTarget::Kernel { section: 0, tab: 0 }),
    Some(PageTarget::Coder {
        section: 0,
        subtab: 0,
    }),
    Some(PageTarget::Scanner { format: 0, tab: 0 }),
    Some(PageTarget::Utilities { section: 0, tab: 0 }),
    Some(PageTarget::Toolbox { section: 0 }),
    None,
];

fn add(
    entries: &mut Vec<Entry>,
    group: usize,
    label: &'static str,
    heading: bool,
    destination: Destination,
) {
    let search = format!(
        "{} {} {} {}",
        label,
        tr(label),
        GROUP_LABELS[group],
        tr(GROUP_LABELS[group])
    )
    .to_lowercase();
    entries.push(Entry {
        group,
        label,
        heading,
        destination,
        search,
    });
}

const PROCESS_LABELS: [&str; 13] = [
    "基本信息",
    "线程",
    "模块",
    "句柄",
    "内存",
    "网络",
    "窗口",
    "安全",
    "环境变量",
    "内核回调表",
    "PEB",
    "内存扫描",
    "进程保护",
];

const KERNEL_WEST: [&str; 14] = [
    "内核入口",
    "驱动管理",
    "系统回调",
    "系统热键",
    "I/O管理",
    "对象管理",
    "GUI管理",
    "内存管理",
    "存储管理",
    "网络管理",
    "安全管理",
    "调试组件",
    "启动管理",
    "动态监控",
];

const KERNEL_NORTH: [&[&str]; 14] = [
    &["系统信息", "硬件信息"],
    &["驱动列表", "已卸载驱动", "驱动工具箱"],
    &[
        "Callbacks",
        "Filters",
        "Minifilters",
        "Timers",
        "工作线程",
        "系统线程",
    ],
    &[],
    &["SSDT", "ShadowSSDT", "IDT", "GDT", "IOCTLS"],
    &["对象类型表", "内存区对象"],
    &[
        "消息钩子",
        "事件钩子",
        "窗口定时器",
        "窗口列表",
        "GUI句柄",
        "Atom原子表",
    ],
    &["内存统计", "内存布局", "地址转换", "内存搜索", "内存读写"],
    &["文件管理", "注册表管理", "文件解锁", "文件挂起"],
    &[
        "端口",
        "路由表",
        "WfpFilters",
        "WfpCallouts",
        "Afd",
        "Tdx",
        "NsiProxy",
        "Tcpip",
        "NDIS",
        "SPI",
        "Hosts文件",
        "防火墙",
    ],
    &["杀软管理", "系统更新", "Defender控制", "Hyper-V"],
    &["符号管理", "调试回调", "异常回调", "插件管理"],
    &["启动项", "计划任务", "服务", "镜像劫持"],
    &["ETW监控", "回调监控", "系统拦截"],
];

const CODER_WEST: [&str; 5] = ["文字编码", "数学计算", "常量信息", "加密算法", "汇编工具"];

const SCAN_TOP: [&str; 4] = ["常规扫描", "PE扫描", "ELF扫描器", "Mach-O扫描器"];

const SCAN_TABS: [&[&str]; 4] = [
    &["基本信息", "字符搜索"],
    &["基本信息", "区段", "导入表", "Exports", "字符搜索"],
    &[
        "基本信息",
        "PHeaders",
        "区段",
        "符号管理",
        "依赖库",
        "字符搜索",
    ],
    &["基本信息", "段", "区段", "符号管理", "依赖库", "字符搜索"],
];

const UTIL_WEST: [&str; 2] = ["日志分析", "数据收集"];
const UTIL_NORTH: [&str; 4] = ["蓝屏日志", "系统日志", "安全日志", "程序日志"];

const REVERSE_WEST: [&str; 8] = [
    "工具搜索",
    "Windows",
    "Linux",
    "Android",
    "开发依赖",
    "系统工具",
    "其它工具",
    "垃圾清理",
];

fn build_entries() -> Vec<Entry> {
    let mut entries = Vec::new();
    for (tab, label) in PROCESS_LABELS.iter().enumerate() {
        add(
            &mut entries,
            0,
            label,
            false,
            Destination::Window(WindowLink::ProcessTab(tab)),
        );
    }
    for (section, label) in KERNEL_WEST.iter().enumerate() {
        add(
            &mut entries,
            1,
            label,
            true,
            Destination::Page(PageTarget::Kernel { section, tab: 0 }),
        );
        for (tab, label) in KERNEL_NORTH[section].iter().enumerate() {
            add(
                &mut entries,
                1,
                label,
                false,
                Destination::Page(PageTarget::Kernel { section, tab }),
            );
        }
    }
    for (section, label) in CODER_WEST.iter().enumerate() {
        add(
            &mut entries,
            2,
            label,
            true,
            Destination::Page(PageTarget::Coder { section, subtab: 0 }),
        );
        if section == 2 {
            for (subtab, label) in [
                (0, "ConstantUtils"),
                (1, "NTSTATUS"),
                (2, "AccessMask"),
                (3, "MessageID"),
            ] {
                add(
                    &mut entries,
                    2,
                    label,
                    false,
                    Destination::Page(PageTarget::Coder { section, subtab }),
                );
            }
        }
    }
    for (format, label) in SCAN_TOP.iter().enumerate() {
        add(
            &mut entries,
            3,
            label,
            true,
            Destination::Page(PageTarget::Scanner { format, tab: 0 }),
        );
        for (tab, label) in SCAN_TABS[format].iter().enumerate() {
            add(
                &mut entries,
                3,
                label,
                false,
                Destination::Page(PageTarget::Scanner { format, tab }),
            );
        }
    }
    for (section, label) in UTIL_WEST.iter().enumerate() {
        add(
            &mut entries,
            4,
            label,
            true,
            Destination::Page(PageTarget::Utilities { section, tab: 0 }),
        );
        if section == 0 {
            for (tab, label) in UTIL_NORTH.iter().enumerate() {
                add(
                    &mut entries,
                    4,
                    label,
                    false,
                    Destination::Page(PageTarget::Utilities { section, tab }),
                );
            }
        }
    }
    for (section, label) in REVERSE_WEST.iter().enumerate() {
        add(
            &mut entries,
            5,
            label,
            true,
            Destination::Page(PageTarget::Toolbox { section }),
        );
    }
    for (label, link) in [
        ("进程属性", WindowLink::Properties),
        ("模块", WindowLink::Modules),
        ("句柄", WindowLink::Handles),
        ("内存读写", WindowLink::Memory),
        ("搜索模块/句柄", WindowLink::Search),
        ("IOCTL 测试", WindowLink::Ioctl),
        ("设置", WindowLink::Settings),
        ("关于...", WindowLink::About),
    ] {
        add(&mut entries, 6, label, false, Destination::Window(link));
    }
    entries
}

fn scanner_tab_index(format: usize, old_tab: usize) -> usize {
    let table: &[usize] = match format {
        0 => &[0, 1],
        1 => &[0, 3, 4, 6, 13],
        2 => &[0, 2, 3, 5, 5, 8],
        _ => &[0, 3, 4, 5, 5, 7],
    };
    table.get(old_tab).copied().unwrap_or(0)
}

fn remember_history(history: &mut Vec<String>, query: &str) {
    let q = query.trim();
    if q.is_empty() {
        return;
    }
    history.retain(|item| item != q);
    history.insert(0, q.to_owned());
    history.truncate(12);
}

#[derive(Clone)]
struct MapCell {
    label: &'static str,
    heading: bool,
    enabled: bool,
    tip: Option<String>,
    destination: Destination,
}

impl App {
    pub fn open_feature_map(&mut self, ui: &mut Ui<'_>) {
        if let Some(id) = self
            .windows
            .values()
            .find(|w| matches!(w.kind, WindowKind::FeatureMap(_)))
            .map(|w| w.id)
        {
            if let Some(w) = self.windows.get_mut(&id) {
                if let WindowKind::FeatureMap(s) = &mut w.kind {
                    s.close_requested = true;
                }
            }
            return;
        }
        let title = t!("feature_map").to_string();
        self.open_window_kind(
            ui,
            &title,
            1440.0,
            760.0,
            WindowKind::FeatureMap(FeatureMapState::new(self.proc_selected_info.clone())),
        );
    }

    fn activate_map(&mut self, ui: &mut Ui<'_>, dest: Destination, s: &FeatureMapState) -> bool {
        match dest {
            Destination::Page(page) => {
                match page {
                    PageTarget::Processes => self.navigate_to_page(0),
                    PageTarget::Kernel { section, tab } => {
                        self.navigate_to_page(1);
                        self.kernel_tab = section.min(13);
                        if section < self.kernel_north.len() {
                            self.kernel_north[section] = tab;
                        }
                    }
                    PageTarget::Coder { section, subtab } => {
                        self.navigate_to_page(2);
                        self.coder_tab = section.min(4);
                        if section == 2 {
                            self.const_tab = subtab.min(3);
                        }
                    }
                    PageTarget::Scanner { format, tab } => {
                        self.navigate_to_page(3);
                        let f = format.min(3);
                        self.scan_type = f;
                        self.scan_left[f] = scanner_tab_index(f, tab);
                    }
                    PageTarget::Utilities { section, tab } => {
                        self.navigate_to_page(4);
                        self.util_tab = section.min(1);
                        if section == 0 {
                            self.util_log_tab = tab.min(3);
                        }
                    }
                    PageTarget::Toolbox { section } => {
                        self.navigate_to_page(5);
                        self.rev_tab = section.min(7);
                    }
                }
                true
            }
            Destination::Window(link) => match link {
                WindowLink::ProcessTab(tab) => {
                    let Some((pid, name)) = s.process.clone() else {
                        return false;
                    };
                    self.open_properties(ui, pid, &name, tab.min(12));
                    true
                }
                WindowLink::Properties | WindowLink::Modules | WindowLink::Handles => {
                    let Some((pid, name)) = s.process.clone() else {
                        return false;
                    };
                    let tab = match link {
                        WindowLink::Modules => 2,
                        WindowLink::Handles => 3,
                        _ => 0,
                    };
                    self.open_properties(ui, pid, &name, tab);
                    true
                }
                WindowLink::Memory => {
                    let Some((pid, _)) = s.process.clone() else {
                        return false;
                    };
                    self.open_memrw(ui, Some(pid));
                    true
                }
                WindowLink::Search => {
                    self.open_mod_search(ui);
                    true
                }
                WindowLink::Ioctl => {
                    let title = t!("ioctl_test").to_string();
                    self.open_window_kind(
                        ui,
                        &title,
                        960.0,
                        486.0,
                        WindowKind::IoctlTest(Default::default()),
                    );
                    true
                }
                WindowLink::Settings => {
                    self.open_settings(ui);
                    true
                }
                WindowLink::About => {
                    ui.open_dialog("about");
                    true
                }
            },
        }
    }

    pub fn feature_map_window(&mut self, ui: &mut Ui<'_>, s: &mut FeatureMapState) {
        if s.close_requested {
            ui.close_window();
            return;
        }
        let mut activation: Option<Destination> = None;
        let mut remember: Option<String> = None;
        let mut remove_history: Option<String> = None;
        let mut set_query: Option<String> = None;
        let mut close = false;
        let map_history = self.map_history.clone();
        let dark = ui.theme().is_dark();
        let background = system_palette_color(&self.settings, dark, 9);
        let alt_background = system_palette_color(&self.settings, dark, 7);
        let group_background = system_palette_color(&self.settings, dark, 2);
        let group_text = ui.theme().foreground;
        let error_color = system_palette_color(&self.settings, dark, 0);

        ui.column().fill().gap(0).bg(background).children(|ui| {
            ui.row()
                .w_fill()
                .gap(8)
                .items_center()
                .px(12)
                .pt(10)
                .pb(4)
                .children(|ui| {
                    ui.text(t!("search_features")).text_sm();
                    let input = ui
                        .text_input(&mut s.query)
                        .placeholder(t!("enter_chinese_english_or_feature_name"))
                        .small()
                        .w_fill()
                        .response();
                    let submitted = input.submitted();
                    let mut history_open = false;
                    if crate::ui::controls::completion::history_completion(
                        ui,
                        "feature-map-search",
                        &input,
                        None,
                        &mut s.query,
                        &map_history,
                        &mut history_open,
                    ) {
                        remember = None;
                    } else if submitted {
                        remember = Some(s.query.clone());
                    }
                });

            let history = map_history;
            ui.flow()
                .w_fill()
                .gap(4)
                .items_center()
                .px(12)
                .pb(6)
                .children(|ui| {
                    ui.text(t!("search_history_2")).text_sm();
                    if history.is_empty() {
                        ui.text(t!("no_history")).muted().text_sm();
                    }
                    for q in history {
                        if ui
                            .button(&q)
                            .small()
                            .ghost()
                            .tooltip(t!("click_to_fill_search_box"))
                            .clicked()
                        {
                            set_query = Some(q.clone());
                        }
                        if ui
                            .button("×")
                            .small()
                            .ghost()
                            .tooltip(t!("remove_this_history_item"))
                            .clicked()
                        {
                            remove_history = Some(q.clone());
                        }
                    }
                });

            let query = s.query.trim().to_lowercase();
            let process_ready = s.process.is_some();
            let mut groups: Vec<(usize, Vec<MapCell>)> = Vec::new();
            for group in 0..GROUP_LABELS.len() {
                let matches_group =
                    query.is_empty() || GROUP_LABELS[group].to_lowercase().contains(&query);
                let cells: Vec<MapCell> = s
                    .entries
                    .iter()
                    .filter(|entry| {
                        entry.group == group && (matches_group || entry.search.contains(&query))
                    })
                    .map(|entry| {
                        let (enabled, tip) = match entry.destination {
                            Destination::Window(link) if link.needs_process() && !process_ready => {
                                (
                                    false,
                                    Some(
                                        t!("select_a_process_in_the_process_list_bef_81faf68c")
                                            .to_string(),
                                    ),
                                )
                            }
                            _ => (true, None),
                        };
                        MapCell {
                            label: entry.label,
                            heading: entry.heading,
                            enabled,
                            tip,
                            destination: entry.destination,
                        }
                    })
                    .collect();
                if !cells.is_empty() || matches_group {
                    groups.push((group, cells));
                }
            }

            let avail = ui.available_width().max(480.0);
            let columns = (((avail - 150.0 - 16.0) / 110.0).floor() as usize).clamp(3, 10);
            let cell_w = ((avail - 150.0 - 16.0) / columns as f32).max(92.0);

            if groups.iter().all(|(_, cells)| cells.is_empty()) {
                ui.column()
                    .w_fill()
                    .h_fill()
                    .items_center()
                    .justify_center()
                    .children(|ui| {
                        ui.text(t!("no_matching_features")).muted();
                    });
            } else {
                let mut map_rows: Vec<(usize, bool, Vec<MapCell>)> = Vec::new();
                for (group, cells) in &groups {
                    if cells.is_empty() {
                        map_rows.push((*group, true, Vec::new()));
                    } else {
                        for (row_index, chunk) in cells.chunks(columns).enumerate() {
                            map_rows.push((*group, row_index == 0, chunk.to_vec()));
                        }
                    }
                }
                let table_columns: Vec<TableColumn> =
                    std::iter::once(TableColumn::new("分组").w(150.0))
                        .chain((0..columns).map(|_| TableColumn::new("").w(cell_w)))
                        .collect();
                let mut selected: Option<usize> = None;
                let table = ui
                    .table(&table_columns, map_rows.len())
                    .h_fill()
                    .row_height(25)
                    .selected(&mut selected)
                    .show(|row, row_index| {
                        let (group, first, cells) = &map_rows[row_index];
                        let row_bg = if row_index % 2 == 0 {
                            background
                        } else {
                            alt_background
                        };
                        row.cell(|ui| {
                            ui.container(
                                Style::row()
                                    .w_fill()
                                    .h_fill()
                                    .px(4.0)
                                    .bg(group_background)
                                    .items_center(),
                            )
                            .children(|ui| {
                                if *first {
                                    if let Some(page) = GROUP_PAGES[*group] {
                                        if ui
                                            .button(tr(GROUP_LABELS[*group]))
                                            .small()
                                            .link()
                                            .w_fill()
                                            .clicked()
                                        {
                                            activation = Some(Destination::Page(page));
                                        }
                                    } else {
                                        ui.text(tr(GROUP_LABELS[*group]))
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(group_text);
                                    }
                                }
                            });
                        });
                        for col in 0..columns {
                            let cell = cells.get(col).cloned();
                            row.cell(|ui| {
                                let mut style =
                                    Style::row().w_fill().h_fill().items_center().bg(row_bg);
                                if let Some(cell) = cell {
                                    if !cell.enabled {
                                        style = style.opacity(0.45);
                                    }
                                    ui.container(style).children(|ui| {
                                        let mut button = ui.button(tr(cell.label)).small().w_fill();
                                        button = if cell.heading {
                                            button.link()
                                        } else {
                                            button.ghost()
                                        };
                                        if let Some(tip) = &cell.tip {
                                            button = button.tooltip(&tr(tip));
                                        }
                                        if cell.enabled && button.clicked() {
                                            activation = Some(cell.destination);
                                        }
                                    });
                                } else {
                                    ui.container(style).children(|_| {});
                                }
                            });
                        }
                    });
                self.sync_scroll_position(ui, "table:feature-map", &table.response());
            }

            let (status, is_error) = match &s.error {
                Some(err) => (err.clone(), true),
                None => match &s.process {
                    Some((pid, name)) => {
                        (format!("{}: {name} ({pid})", t!("process_context")), false)
                    }
                    None => (
                        t!("click_a_feature_to_jump_ctrl_f_to_search_3f105248").to_string(),
                        false,
                    ),
                },
            };
            ui.row()
                .w_fill()
                .gap(8)
                .items_center()
                .px(12)
                .py(6)
                .children(|ui| {
                    if is_error {
                        ui.text(&status).text_sm().text_color(error_color);
                    } else {
                        ui.text(&status).text_sm();
                    }
                    ui.spacer();
                    if ui.button(t!("close")).small().clicked() {
                        close = true;
                    }
                });
        });

        if let Some(q) = set_query {
            s.query = q;
            s.error = None;
        }
        if let Some(q) = remove_history {
            self.map_history.retain(|item| item != &q);
        }
        if let Some(q) = remember {
            remember_history(&mut self.map_history, &q);
        }
        if let Some(dest) = activation {
            if !s.query.trim().is_empty() {
                remember_history(&mut self.map_history, &s.query);
            }
            if self.activate_map(ui, dest, s) {
                ui.close_window();
            }
        } else if close {
            ui.close_window();
        }
    }
}
