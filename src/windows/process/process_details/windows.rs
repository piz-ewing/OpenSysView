//! 进程窗口枚举与 PEB 信息采集。

use super::*;

pub(super) struct WindowEnum {
    pid: u32,
    path: String,
    rows: Vec<Vec<String>>,
    records: Vec<WindowInfo>,
}

unsafe extern "system" fn enum_window_proc(hwnd: HWND, lparam: LPARAM) -> windows_sys::core::BOOL {
    let context = unsafe { &mut *(lparam as *mut WindowEnum) };
    let (title, class, visible_flag, wndproc, parent_value, pid, tid, style, exstyle) =
        crate::windows::system::gui::query_window_fields(hwnd);
    if pid == context.pid {
        let visible = if visible_flag { "+" } else { "-" };
        let hwnd_value = hwnd as usize as u64;
        context.rows.push(vec![
            format!("{hwnd_value:08X}"),
            title.clone(),
            class.clone(),
            visible.into(),
            if wndproc == 0 {
                "-".into()
            } else {
                format!("0x{wndproc:X}")
            },
            format!("{parent_value:08X}"),
            context.pid.to_string(),
            tid.to_string(),
            context.path.clone(),
        ]);
        context.records.push(WindowInfo {
            hwnd: hwnd_value,
            pid: context.pid,
            title,
            class,
            wndproc,
            path: context.path.clone(),
            style,
            exstyle,
        });
    }
    1
}

pub(super) fn collect_windows(pid: u32, path: &str) -> (DetailTable, Vec<WindowInfo>) {
    let mut table = windows_table();
    let mut context = WindowEnum {
        pid,
        path: if path.is_empty() {
            "-".into()
        } else {
            path.to_owned()
        },
        rows: Vec::new(),
        records: Vec::new(),
    };
    unsafe {
        if EnumWindows(
            Some(enum_window_proc),
            (&mut context as *mut WindowEnum) as LPARAM,
        ) == 0
        {
            log::warn!("EnumWindows 枚举进程窗口失败；窗口列表可能不完整");
        }
    }
    // EnumWindows 按 Z 序返回，窗口激活会改变顺序；按 HWND 排序保证默认列表稳定。
    let mut order: Vec<usize> = (0..context.rows.len()).collect();
    order.sort_by_key(|&index| context.records[index].hwnd);
    let sorted_rows: Vec<Vec<String>> = order
        .iter()
        .map(|&index| context.rows[index].clone())
        .collect();
    let sorted_records: Vec<WindowInfo> = order
        .iter()
        .map(|&index| context.records[index].clone())
        .collect();
    for (index, row) in sorted_rows.into_iter().enumerate() {
        table.row_keys.push(index.to_string());
        table.push(row);
    }
    (table, sorted_records)
}

pub(super) fn peb_row(
    table: &mut DetailTable,
    offset: &str,
    name: &str,
    value: String,
    extra: String,
    address: u64,
) {
    table.row_keys.push(format!("{address:X}"));
    table.push(vec![offset.to_owned(), name.to_owned(), value, extra]);
}

pub(super) fn hex_option(value: Option<u64>) -> String {
    value
        .map(|v| format!("0x{v:X}"))
        .unwrap_or_else(|| "-".into())
}

pub(super) fn unicode_field(handle: HANDLE, address: usize) -> (String, String) {
    match read_mem::<UnicodeString>(handle, address) {
        Some(us) => (
            format!("0x{:X}", us.buffer),
            read_unicode_string(handle, address).unwrap_or_default(),
        ),
        None => ("-".into(), String::new()),
    }
}

pub(super) fn collect_peb(
    process: Option<&Handle>,
    peb_address: usize,
    params: usize,
) -> DetailTable {
    let mut table = peb_table();
    if peb_address == 0 {
        return table;
    }
    let Some(handle) = process else {
        return table;
    };
    let h = handle.0;
    let peb_base = peb_address as u64;
    peb_row(
        &mut table,
        "PEB64",
        "",
        format!("0x{peb_address:X}"),
        String::new(),
        peb_base,
    );
    let being_debugged = read_mem::<u8>(h, peb_address + 0x2)
        .map(|v| format!("0x{v:X}"))
        .unwrap_or_else(|| "-".into());
    peb_row(
        &mut table,
        "  0x2",
        "BeingDebugged",
        being_debugged,
        String::new(),
        peb_base + 0x2,
    );
    peb_row(
        &mut table,
        "  0x10",
        "ImageBaseAddress",
        hex_option(read_mem::<u64>(h, peb_address + 0x10)),
        String::new(),
        peb_base + 0x10,
    );
    peb_row(
        &mut table,
        "  0x18",
        "Ldr",
        hex_option(read_mem::<u64>(h, peb_address + 0x18)),
        String::new(),
        peb_base + 0x18,
    );
    let params = if params != 0 {
        params
    } else {
        read_mem::<usize>(h, peb_address + 0x20).unwrap_or(0)
    };
    peb_row(
        &mut table,
        "  0x20",
        "ProcessParameters",
        if params != 0 {
            format!("0x{params:X}")
        } else {
            "-".into()
        },
        String::new(),
        peb_base + 0x20,
    );
    if params != 0 {
        let params_base = params as u64;
        let read_u32 =
            |offset: usize| hex_option(read_mem::<u32>(h, params + offset).map(u64::from));
        let read_u64 = |offset: usize| hex_option(read_mem::<u64>(h, params + offset));
        peb_row(
            &mut table,
            "    0x0",
            "MaximumLength",
            read_u32(0x0),
            String::new(),
            params_base,
        );
        peb_row(
            &mut table,
            "    0x4",
            "Length",
            read_u32(0x4),
            String::new(),
            params_base + 0x4,
        );
        peb_row(
            &mut table,
            "    0x8",
            "Flags",
            read_u32(0x8),
            String::new(),
            params_base + 0x8,
        );
        peb_row(
            &mut table,
            "    0xC",
            "DebugFlags",
            read_u32(0xC),
            String::new(),
            params_base + 0xC,
        );
        peb_row(
            &mut table,
            "    0x10",
            "ConsoleHandle",
            read_u64(0x10),
            String::new(),
            params_base + 0x10,
        );
        peb_row(
            &mut table,
            "    0x18",
            "ConsoleFlags",
            read_u32(0x18),
            String::new(),
            params_base + 0x18,
        );
        peb_row(
            &mut table,
            "    0x20",
            "StandardInput",
            read_u64(0x20),
            String::new(),
            params_base + 0x20,
        );
        peb_row(
            &mut table,
            "    0x28",
            "StandardOutput",
            read_u64(0x28),
            String::new(),
            params_base + 0x28,
        );
        peb_row(
            &mut table,
            "    0x30",
            "StandardError",
            read_u64(0x30),
            String::new(),
            params_base + 0x30,
        );
        let (value, extra) = unicode_field(h, params + 0x38);
        peb_row(
            &mut table,
            "    0x38",
            "CurrentDirectory",
            value,
            extra,
            params_base + 0x38,
        );
        let (value, extra) = unicode_field(h, params + 0x50);
        peb_row(
            &mut table,
            "    0x50",
            "DllPath",
            value,
            extra,
            params_base + 0x50,
        );
        let (value, extra) = unicode_field(h, params + 0x60);
        peb_row(
            &mut table,
            "    0x60",
            "ImagePathName",
            value,
            extra,
            params_base + 0x60,
        );
        let (value, extra) = unicode_field(h, params + 0x70);
        peb_row(
            &mut table,
            "    0x70",
            "CommandLine",
            value,
            extra,
            params_base + 0x70,
        );
        peb_row(
            &mut table,
            "    0x80",
            "Environment",
            read_u64(0x80),
            String::new(),
            params_base + 0x80,
        );
        peb_row(
            &mut table,
            "    0xA4",
            "WindowFlags",
            read_u32(0xA4),
            String::new(),
            params_base + 0xA4,
        );
        peb_row(
            &mut table,
            "    0xA8",
            "ShowWindowFlags",
            read_u32(0xA8),
            String::new(),
            params_base + 0xA8,
        );
        let (value, extra) = unicode_field(h, params + 0xB0);
        peb_row(
            &mut table,
            "    0xB0",
            "WindowTitle",
            value,
            extra,
            params_base + 0xB0,
        );
    }
    table
}
