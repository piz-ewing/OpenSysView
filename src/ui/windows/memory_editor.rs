//! 内存编辑器：hex/反汇编/文本/命令视图、内存读写任务与选区状态。

use super::*;
use crate::application::error::{AppError, BackgroundError};

/// 以合并区间表示的字节选区，全选 1 MiB 时只保存一个区间而非百万个 BTreeSet 节点。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ByteSelection {
    ranges: Vec<(usize, usize)>,
}

impl ByteSelection {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_range(start: usize, end: usize) -> Self {
        if start >= end {
            Self::default()
        } else {
            Self {
                ranges: vec![(start, end - 1)],
            }
        }
    }

    pub fn from_ranges(ranges: Vec<(usize, usize)>) -> Self {
        Self { ranges }
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn clear(&mut self) {
        self.ranges.clear();
    }

    fn add_range(&mut self, start: usize, end: usize) {
        if start > end {
            return;
        }
        let mut merged_start = start;
        let mut merged_end = end;
        let mut result = Vec::with_capacity(self.ranges.len() + 1);
        let mut inserted = false;
        for &(range_start, range_end) in &self.ranges {
            if range_end.saturating_add(1) < merged_start {
                result.push((range_start, range_end));
            } else if merged_end.saturating_add(1) < range_start {
                if !inserted {
                    result.push((merged_start, merged_end));
                    inserted = true;
                }
                result.push((range_start, range_end));
            } else {
                merged_start = merged_start.min(range_start);
                merged_end = merged_end.max(range_end);
            }
        }
        if !inserted {
            result.push((merged_start, merged_end));
        }
        self.ranges = result;
    }

    pub fn insert(&mut self, index: usize) -> bool {
        if self.contains(&index) {
            return false;
        }
        self.add_range(index, index);
        true
    }

    pub fn remove(&mut self, index: &usize) -> bool {
        let index = *index;
        let Some(position) = self
            .ranges
            .iter()
            .position(|&(start, end)| index >= start && index <= end)
        else {
            return false;
        };
        let (start, end) = self.ranges.remove(position);
        if index > start {
            self.ranges.insert(position, (start, index - 1));
        }
        if index < end {
            self.ranges
                .insert(position + usize::from(index > start), (index + 1, end));
        }
        true
    }

    pub fn contains(&self, index: &usize) -> bool {
        let index = *index;
        self.ranges
            .binary_search_by(|&(start, end)| {
                if index < start {
                    std::cmp::Ordering::Greater
                } else if index > end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.ranges.iter().flat_map(|&(start, end)| start..=end)
    }
}

impl Extend<usize> for ByteSelection {
    fn extend<I: IntoIterator<Item = usize>>(&mut self, iter: I) {
        let mut iter = iter.into_iter().peekable();
        while let Some(start) = iter.next() {
            let mut end = start;
            while let Some(&next) = iter.peek() {
                if next == end.saturating_add(1) {
                    end = next;
                    iter.next();
                } else {
                    break;
                }
            }
            self.add_range(start, end);
        }
    }
}

impl FromIterator<usize> for ByteSelection {
    fn from_iter<I: IntoIterator<Item = usize>>(iter: I) -> Self {
        let mut selection = Self::default();
        selection.extend(iter);
        selection
    }
}

pub struct MemCommandJob {
    job: OneShot<Result<Vec<u8>, AppError>>,
    addr: u64,
    width: usize,
    line_width: usize,
}

pub struct MemDumpJob {
    pub(super) job: OneShot<Result<Vec<u8>, AppError>>,
    pub(super) title: String,
    pub(super) file_name: String,
}

pub struct MemWriteJob {
    job: OneShot<MemWriteOutcome>,
    addr: u64,
    read_size: usize,
    data_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemRwWriteConfirm {
    WriteData,
    WriteString,
    CommitEdits,
}

pub struct MemRwState {
    pub dialog_key: String,
    pub file_mode: bool,
    pub section_mode: bool,
    pub kernel_address: bool,
    pub physical_mode: bool,
    pub last_virtual_translation: Option<(String, u64)>,
    pub path: String,
    pub addr: String,
    pub size: String,
    pub region: String,
    pub data: String,
    pub pid: String,
    pub view: usize,
    pub cmd: String,
    pub cmd_history: Vec<String>,
    pub cmd_hist_idx: Option<usize>,
    pub output: String,
    pub output_jump_pending: bool,
    pub status: String,
    pub status_ok: bool,
    pub status_warn: bool,
    pub bytes: Vec<u8>,
    pub loaded_addr: u64,
    pub loaded_size: usize,
    pub has_data: bool,
    pub initial_read: bool,
    pub auto_read: bool,
    pub dump_bytes: Option<Vec<u8>>,
    pub shown_pid: Option<u32>,
    pub proc_name: String,
    pub proc_icon: Option<Bitmap>,
    pub bits: usize,
    pub last_view: Option<usize>,
    pub edits: HashMap<usize, u8>,
    pub hex_cursor: Option<usize>,
    pub hex_low_nibble: bool,
    pub hex_view_rect: Option<Rect>,
    pub hex_selection: ByteSelection,
    pub hex_anchor: Option<usize>,
    pub disasm_selection: BTreeSet<usize>,
    pub disasm_anchor: Option<usize>,
    pub disasm_view_rect: Option<Rect>,
    pub disasm_viewport: Option<(f32, f32)>,
    pub disasm_focused: bool,
    pub mem_encoding: usize,
    pub unit_width: usize,
    pub line_width: usize,
    pub decimal: bool,
    pub big_endian: bool,
    pub signed: bool,
    pub only_data: bool,
    pub show_offset: bool,
    pub symbols: HashMap<u64, String>,
    pub symbols_auto_attempted: bool,
    pub symbols_loading: bool,
    pub text_mode: bool,
    pub undo_stack: Vec<Vec<(usize, Option<u8>)>>,
    pub disasm_cursor: Option<usize>,
    pub inspector_open: bool,
    pub hex_focused: bool,
    pub read_job: Option<(OneShot<Result<MemReadData, AppError>>, u64, usize)>,
    pub wake: Option<crate::services::background::Wake>,
    pub command_job: Option<MemCommandJob>,
    pub dump_job: Option<MemDumpJob>,
    pub write_job: Option<MemWriteJob>,
    pub write_confirm: Option<(MemRwWriteConfirm, std::time::Instant)>,
    pub translation_job: Option<OneShot<Result<u64, String>>>,
    pub translation_virtual: Option<u64>,
    pub dump_save_job: Option<OneShot<Result<(), AppError>>>,
    pub notepad_job: Option<OneShot<Result<String, AppError>>>,
    pub disasm_cache: Option<(u64, usize, Vec<MemDisasmLine>)>,
    pub text_cache: Option<(u64, usize, String)>,
    pub data_generation: u64,
}

impl Default for MemRwState {
    fn default() -> Self {
        Self {
            dialog_key: String::new(),
            file_mode: false,
            section_mode: false,
            kernel_address: false,
            physical_mode: false,
            last_virtual_translation: None,
            path: String::new(),
            addr: "0xFFFFF78000000000".into(),
            size: "0x200".into(),
            region: String::new(),
            data: String::new(),
            pid: "4".into(),
            view: 0,
            cmd: String::new(),
            cmd_history: Vec::new(),
            cmd_hist_idx: None,
            output: String::new(),
            output_jump_pending: false,
            status: String::new(),
            status_ok: true,
            status_warn: false,
            bytes: Vec::new(),
            loaded_addr: 0,
            loaded_size: 0,
            has_data: false,
            initial_read: false,
            auto_read: false,
            dump_bytes: None,
            shown_pid: None,
            proc_name: String::new(),
            proc_icon: None,
            bits: usize::BITS as usize,
            last_view: None,
            edits: HashMap::new(),
            hex_cursor: None,
            hex_low_nibble: false,
            hex_view_rect: None,
            hex_selection: ByteSelection::new(),
            hex_anchor: None,
            disasm_selection: BTreeSet::new(),
            disasm_anchor: None,
            disasm_view_rect: None,
            disasm_viewport: None,
            disasm_focused: false,
            mem_encoding: 0,
            unit_width: 1,
            line_width: 16,
            decimal: false,
            big_endian: false,
            signed: false,
            only_data: false,
            show_offset: true,
            symbols: HashMap::new(),
            symbols_auto_attempted: false,
            symbols_loading: false,
            text_mode: false,
            undo_stack: Vec::new(),
            disasm_cursor: None,
            inspector_open: true,
            hex_focused: false,
            read_job: None,
            wake: None,
            command_job: None,
            dump_job: None,
            write_job: None,
            write_confirm: None,
            translation_job: None,
            translation_virtual: None,
            dump_save_job: None,
            notepad_job: None,
            disasm_cache: None,
            text_cache: None,
            data_generation: 0,
        }
    }
}

mod codec;
mod input;
mod jobs;
mod panels;
mod views;

pub(super) use codec::*;
pub(super) use input::*;
pub use jobs::MemDisasmLine;
pub(super) use jobs::*;
pub(super) use panels::*;
pub(super) use views::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_command_echoes_command_records_history_and_jumps_to_end() {
        let mut app = crate::app::App::default();
        let mut state = MemRwState::default();
        state.cmd = ".help".into();
        mem_execute_command(&mut app, &mut state, 4);
        assert_eq!(state.view, 3);
        assert!(state.output.starts_with("> .help\n"));
        assert_eq!(state.cmd_history, vec![".help"]);
        assert!(state.cmd.is_empty());
        assert!(state.cmd_hist_idx.is_none());
        assert!(state.output_jump_pending);

        state.output_jump_pending = false;
        state.cmd = ".cls".into();
        mem_execute_command(&mut app, &mut state, 4);
        assert_eq!(state.output, "> .cls\n");
        assert_eq!(state.cmd_history, vec![".help", ".cls"]);
        assert!(state.output_jump_pending);
    }
}
