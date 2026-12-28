//! 进程控制：结束、挂起/恢复、重启、转储以及进程内存读写。
use core::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::mem::{self, size_of};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use crate::domain::signature;
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Cryptography::{CERT_CHAIN_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW},
        WinTrust::{
            CRYPT_PROVIDER_DATA, CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2,
            WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
            WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
            WTHelperProvDataFromStateData, WinVerifyTrust,
        },
    },
    System::{
        Diagnostics::Debug::{
            FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS, FormatMessageW,
            MiniDumpNormal, MiniDumpWithFullMemory, MiniDumpWriteDump, ReadProcessMemory,
            UNDNAME_COMPLETE, UnDecorateSymbolNameW, WriteProcessMemory,
        },
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Memory::{
            MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION,
            PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx, VirtualQueryEx,
        },
        ProcessStatus::GetMappedFileNameW,
        SystemInformation::{
            IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
            IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_IA64, IMAGE_FILE_MACHINE_UNKNOWN,
        },
        Threading::*,
    },
};

use super::super::{Handle, wide};

fn system_process_error(pid: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("process {pid} cannot be controlled"),
    )
}

pub fn terminate_process(pid: u32) -> io::Result<()> {
    if pid <= 4 {
        return Err(system_process_error(pid));
    }
    unsafe {
        let raw = OpenProcess(PROCESS_TERMINATE, 0, pid);
        let handle = Handle::new(raw)?;
        if TerminateProcess(handle.0, 1) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_threads_suspended(pid: u32, suspend: bool) -> io::Result<usize> {
    if pid <= 4 {
        return Err(system_process_error(pid));
    }
    let (_, tids) = crate::windows::process::snapshot::snapshot_threads(pid);
    let mut count = 0usize;
    let mut last_error = None;
    for (tid, _) in tids {
        unsafe {
            let raw = OpenThread(THREAD_SUSPEND_RESUME, 0, tid);
            match Handle::new(raw) {
                Ok(thread) => {
                    let result = if suspend {
                        SuspendThread(thread.0)
                    } else {
                        ResumeThread(thread.0)
                    };
                    if result == u32::MAX {
                        last_error = Some(io::Error::last_os_error());
                    } else {
                        count += 1;
                    }
                }
                Err(error) => last_error = Some(error),
            }
        }
    }
    if count == 0 {
        return Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "no accessible threads")
        }));
    }
    Ok(count)
}

pub fn suspend_process(pid: u32) -> io::Result<usize> {
    set_threads_suspended(pid, true)
}

pub fn resume_process(pid: u32) -> io::Result<usize> {
    set_threads_suspended(pid, false)
}

pub fn suspend_thread(tid: u32) -> io::Result<()> {
    if tid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "thread 0 cannot be controlled",
        ));
    }
    unsafe {
        let handle = Handle::new(OpenThread(THREAD_SUSPEND_RESUME, 0, tid))?;
        if SuspendThread(handle.0) == u32::MAX {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn resume_thread(tid: u32) -> io::Result<()> {
    if tid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "thread 0 cannot be controlled",
        ));
    }
    unsafe {
        let handle = Handle::new(OpenThread(THREAD_SUSPEND_RESUME, 0, tid))?;
        if ResumeThread(handle.0) == u32::MAX {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn terminate_thread(tid: u32) -> io::Result<()> {
    if tid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "thread 0 cannot be controlled",
        ));
    }
    unsafe {
        let handle = Handle::new(OpenThread(THREAD_TERMINATE, 0, tid))?;
        if TerminateThread(handle.0, 1) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn process_path(pid: u32) -> io::Result<String> {
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        let handle = Handle::new(raw)?;
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        if QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(String::from_utf16_lossy(&buffer[..size as usize]))
    }
}

pub(crate) fn process_command_line(pid: u32) -> Option<String> {
    use crate::windows::kernel::nt::NtQueryInformationProcess;
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        let handle = Handle::new(raw).ok()?;
        let mut size = 0u32;
        let status = NtQueryInformationProcess(
            handle.0,
            PROCESS_COMMAND_LINE_INFORMATION,
            ptr::null_mut(),
            0,
            &mut size,
        );
        if status != STATUS_INFO_LENGTH_MISMATCH || size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        let mut returned = 0u32;
        let status = NtQueryInformationProcess(
            handle.0,
            PROCESS_COMMAND_LINE_INFORMATION,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut returned,
        );
        if status < 0 || returned < size_of::<UNICODE_STRING>() as u32 {
            return None;
        }
        let raw_string = &*(buffer.as_ptr() as *const UNICODE_STRING);
        let length = raw_string.Length as usize;
        let text_ptr = raw_string.Buffer as *const u16;
        if length == 0 || text_ptr.is_null() {
            return None;
        }
        let units = std::slice::from_raw_parts(text_ptr, length / 2);
        Some(String::from_utf16_lossy(units))
    }
}

pub fn restart_process(pid: u32) -> io::Result<()> {
    let path = process_path(pid)?;
    // 保留原命令行参数；拿不到时退回带引号的可执行文件路径。
    let command_line = process_command_line(pid)
        .filter(|line| !line.trim().is_empty())
        .unwrap_or_else(|| format!("\"{path}\""));
    let mut command_wide = wide(&command_line);
    let (cwd, environment) = crate::windows::process::process_details::process_cwd_and_env(pid);
    let cwd_wide = cwd.as_deref().map(wide);
    let environment_wide: Option<Vec<u16>> = environment.map(|mut entries| {
        // CreateProcessW 要求 Unicode 环境块按变量名不区分大小写排序。
        entries.sort_by_key(|entry| {
            entry
                .split_once('=')
                .map(|(name, _)| name.to_ascii_uppercase())
                .unwrap_or_default()
        });
        let mut block = Vec::new();
        for entry in entries {
            block.extend(entry.encode_utf16());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    });
    let creation_flags = if environment_wide.is_some() {
        CREATE_UNICODE_ENVIRONMENT
    } else {
        0
    };
    let mut startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            command_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            creation_flags,
            environment_wide
                .as_ref()
                .map_or(ptr::null(), |block| block.as_ptr().cast()),
            cwd_wide
                .as_ref()
                .map_or(ptr::null(), |directory| directory.as_ptr()),
            &mut startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if !info.hThread.is_null() {
        drop(Handle(info.hThread));
    }
    if !info.hProcess.is_null() {
        drop(Handle(info.hProcess));
    }
    terminate_process(pid)?;
    Ok(())
}

pub(crate) fn sanitize_file_stem(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "process".into()
    } else {
        cleaned
    }
}

pub fn create_dump(pid: u32, full: bool, path: &Path) -> io::Result<()> {
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        let handle = Handle::new(raw)?;
        let file = File::create(path)?;
        let dump_type = if full {
            MiniDumpWithFullMemory
        } else {
            MiniDumpNormal
        };
        let ok = MiniDumpWriteDump(
            handle.0,
            pid,
            file.as_raw_handle() as HANDLE,
            dump_type,
            ptr::null(),
            ptr::null(),
            ptr::null(),
        );
        if ok == 0 {
            let error = io::Error::last_os_error();
            drop(file);
            let _ = fs::remove_file(path);
            return Err(error);
        }
    }
    Ok(())
}

/// 向目标进程注入 DLL；同位数走远程线程 `LoadLibraryW`，64→32 位走 dll-syringe。
pub fn inject_dll(pid: u32, dll: &Path) -> io::Result<()> {
    if pid <= 4 {
        return Err(system_process_error(pid));
    }
    let target_bits = process_bitness(pid);
    if target_bits != usize::BITS {
        return inject_dll_cross_arch(pid, dll, target_bits);
    }
    let dll_wide = wide(dll.as_os_str());
    let bytes: Vec<u8> = dll_wide
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    unsafe {
        let process = Handle::new(OpenProcess(
            PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_WRITE
                | PROCESS_VM_READ,
            0,
            pid,
        ))?;
        let remote = VirtualAllocEx(
            process.0,
            ptr::null(),
            bytes.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote.is_null() {
            return Err(io::Error::last_os_error());
        }
        let result = (|| -> io::Result<()> {
            let mut written = 0usize;
            if WriteProcessMemory(
                process.0,
                remote,
                bytes.as_ptr() as *const c_void,
                bytes.len(),
                &mut written,
            ) == 0
                || written != bytes.len()
            {
                return Err(io::Error::last_os_error());
            }
            let kernel = GetModuleHandleW(wide("kernel32.dll").as_ptr());
            if kernel.is_null() {
                return Err(io::Error::last_os_error());
            }
            let Some(address) = GetProcAddress(kernel, c"LoadLibraryW".as_ptr().cast()) else {
                return Err(io::Error::last_os_error());
            };
            let start: unsafe extern "system" fn(*mut c_void) -> u32 = mem::transmute(address);
            let thread = Handle::new(CreateRemoteThread(
                process.0,
                ptr::null(),
                0,
                Some(start),
                remote,
                0,
                ptr::null_mut(),
            ))?;
            let wait = WaitForSingleObject(thread.0, 5000);
            if wait == WAIT_TIMEOUT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for remote thread",
                ));
            }
            let mut exit_code = 0u32;
            if GetExitCodeThread(thread.0, &mut exit_code) == 0 {
                return Err(io::Error::last_os_error());
            }
            if exit_code == 0 {
                return Err(io::Error::other("LoadLibraryW failed in target process"));
            }
            Ok(())
        })();
        VirtualFreeEx(process.0, remote, 0, MEM_RELEASE);
        result
    }
}

fn inject_dll_cross_arch(pid: u32, dll: &Path, target_bits: u32) -> io::Result<()> {
    // dll-syringe only supports x64 injector -> x86 (WOW64) target for cross-bitness.
    if usize::BITS != 64 || target_bits != 32 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cross-architecture injection only supports 64-bit injector -> 32-bit target",
        ));
    }
    let process = dll_syringe::process::OwnedProcess::from_pid(pid)?;
    let syringe = dll_syringe::Syringe::for_process(process);
    syringe
        .inject(dll)
        .map(|_| ())
        .map_err(|error| io::Error::other(error.to_string()))
}

/// Unloads a loaded module in a 64-bit target process by running `FreeLibrary` remotely.
pub fn unload_module(pid: u32, module_base: u64) -> io::Result<()> {
    if pid <= 4 {
        return Err(system_process_error(pid));
    }
    if module_base == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid module base",
        ));
    }
    if process_bitness(pid) != 64 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unloading modules in 32-bit processes is not supported",
        ));
    }
    unsafe {
        let kernel = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        if kernel.is_null() {
            return Err(io::Error::last_os_error());
        }
        let Some(address) = GetProcAddress(kernel, c"FreeLibrary".as_ptr().cast()) else {
            return Err(io::Error::last_os_error());
        };
        let start: unsafe extern "system" fn(*mut c_void) -> u32 = mem::transmute(address);
        let process = Handle::new(OpenProcess(
            PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_WRITE
                | PROCESS_VM_READ,
            0,
            pid,
        ))?;
        let thread = Handle::new(CreateRemoteThread(
            process.0,
            ptr::null(),
            0,
            Some(start),
            module_base as *mut c_void,
            0,
            ptr::null_mut(),
        ))?;
        let wait = WaitForSingleObject(thread.0, 5000);
        if wait == WAIT_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for FreeLibrary",
            ));
        }
        let mut exit_code = 0u32;
        if GetExitCodeThread(thread.0, &mut exit_code) == 0 {
            return Err(io::Error::last_os_error());
        }
        if exit_code == 0 {
            return Err(io::Error::other("FreeLibrary failed in target process"));
        }
        Ok(())
    }
}

fn read_remote_bytes(process: &Handle, address: u64, size: usize) -> io::Result<Vec<u8>> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut buffer = vec![0u8; size];
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process.0,
            address as *const c_void,
            buffer.as_mut_ptr().cast(),
            size,
            &mut read,
        )
    };
    if ok == 0 && read == 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(read);
    Ok(buffer)
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset + 2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u64_le(data: &[u8], offset: usize) -> Option<u64> {
    data.get(offset..offset + 8).map(|bytes| {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        u64::from_le_bytes(raw)
    })
}

fn write_u32_le(data: &mut [u8], offset: usize, value: u32) -> bool {
    if let Some(slot) = data.get_mut(offset..offset + 4) {
        slot.copy_from_slice(&value.to_le_bytes());
        true
    } else {
        false
    }
}

fn align_up(value: u32, alignment: u32) -> u32 {
    let alignment = alignment.max(1);
    let remainder = value % alignment;
    if remainder == 0 {
        value
    } else {
        value.saturating_add(alignment - remainder)
    }
}

#[derive(Clone, Copy)]
struct PeSectionInfo {
    header_offset: usize,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
}

fn repair_imports(mem: &mut [u8], optional: &[u8], magic: u16, dir_start: usize) {
    let Some(import_rva) = u32_at(optional, dir_start + 8) else {
        return;
    };
    let import_size = u32_at(optional, dir_start + 12).unwrap_or(0);
    if import_rva == 0 || import_size == 0 {
        return;
    }
    let thunk_size = if magic == 0x20b { 8usize } else { 4usize };
    let thunk_mask = if thunk_size == 8 {
        u64::MAX
    } else {
        u32::MAX as u64
    };
    let mut descriptor = import_rva as usize;
    for _ in 0..4096 {
        let Some(first_thunk) = u32_at(mem, descriptor + 16) else {
            break;
        };
        let Some(original_first_thunk) = u32_at(mem, descriptor + 0) else {
            break;
        };
        let name_rva = u32_at(mem, descriptor + 12).unwrap_or(0);
        let time_stamp = u32_at(mem, descriptor + 4).unwrap_or(0);
        let forwarder = u32_at(mem, descriptor + 8).unwrap_or(0);
        if first_thunk == 0
            && original_first_thunk == 0
            && name_rva == 0
            && time_stamp == 0
            && forwarder == 0
        {
            break;
        }
        if first_thunk != 0 && original_first_thunk != 0 {
            for index in 0..65536usize {
                let int_offset = original_first_thunk as usize + index * thunk_size;
                let iat_offset = first_thunk as usize + index * thunk_size;
                let value = if thunk_size == 8 {
                    read_u64_le(mem, int_offset)
                } else {
                    u32_at(mem, int_offset).map(|value| value as u64)
                };
                let Some(value) = value else {
                    break;
                };
                if value == 0 {
                    break;
                }
                if thunk_size == 8 {
                    if iat_offset + 8 > mem.len() {
                        break;
                    }
                    mem[iat_offset..iat_offset + 8]
                        .copy_from_slice(&(value & thunk_mask).to_le_bytes());
                } else if !write_u32_le(mem, iat_offset, value as u32) {
                    break;
                }
            }
        }
        descriptor += 20;
        if descriptor + 20 > mem.len() {
            break;
        }
    }
}

fn repair_relocations(
    mem: &mut [u8],
    optional: &[u8],
    magic: u16,
    actual_base: u64,
    image_base: u64,
) {
    let delta = actual_base.wrapping_sub(image_base);
    if delta == 0 {
        return;
    }
    let dir_start = if magic == 0x20b { 112 } else { 96 };
    let Some(reloc_rva) = u32_at(optional, dir_start + 5 * 8) else {
        return;
    };
    let reloc_size = u32_at(optional, dir_start + 5 * 8 + 4).unwrap_or(0);
    if reloc_rva == 0 || reloc_size == 0 {
        return;
    }
    let start = reloc_rva as usize;
    let end = start.saturating_add(reloc_size as usize).min(mem.len());
    let mut offset = start;
    while offset + 8 <= end {
        let block_va = u32_at(mem, offset).unwrap_or(0) as usize;
        let block_size = u32_at(mem, offset + 4).unwrap_or(0) as usize;
        if block_size < 8 || offset + block_size > end {
            break;
        }
        let mut entry_offset = offset + 8;
        while entry_offset + 2 <= offset + block_size {
            let entry = read_u16_le(mem, entry_offset).unwrap_or(0);
            let kind = entry >> 12;
            let target = block_va.saturating_add((entry & 0x0FFF) as usize);
            match kind {
                10 => {
                    if target + 8 <= mem.len()
                        && let Some(value) = read_u64_le(mem, target)
                    {
                        mem[target..target + 8]
                            .copy_from_slice(&value.wrapping_sub(delta).to_le_bytes());
                    }
                }
                3 => {
                    if target + 4 <= mem.len()
                        && let Some(value) = u32_at(mem, target)
                    {
                        write_u32_le(mem, target, value.wrapping_sub(delta as u32));
                    }
                }
                _ => {}
            }
            entry_offset += 2;
        }
        offset += block_size;
    }
}

/// Rebuilds a PE file from the module loaded at `base`.
/// layout: 0=auto, 1=original RAW layout, 2=set RAW=VA, 3=keep memory layout.
pub fn dump_module_pe_with_options(
    pid: u32,
    base: u64,
    layout: usize,
    fix_imports: bool,
    fix_relocs: bool,
) -> io::Result<Vec<u8>> {
    const MAX_MODULE_SIZE: usize = 512 * 1024 * 1024;
    if base == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid module base",
        ));
    }
    unsafe {
        let process = Handle::new(OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        ))?;
        let dos = read_remote_bytes(&process, base, 0x40)?;
        let pe_offset = crate::windows::system::pe_layout::pe_offset(&dos)
            .ok_or_else(|| io::Error::other("invalid DOS header"))?;
        let pe_offset = u64::from(pe_offset);
        let pe_header = read_remote_bytes(&process, base.wrapping_add(pe_offset), 24)?;
        let pe_header = crate::windows::system::pe_layout::parse_pe_header(&pe_header)
            .ok_or_else(|| io::Error::other("invalid PE signature"))?;
        let section_count = pe_header.section_count as usize;
        let optional_size = pe_header.optional_size as usize;
        if section_count == 0
            || section_count > 1024
            || optional_size < 64
            || optional_size > 0x1000
        {
            return Err(io::Error::other("invalid PE header sizes"));
        }
        let optional_bytes =
            read_remote_bytes(&process, base.wrapping_add(pe_offset + 24), optional_size)?;
        if optional_bytes.len() < optional_size {
            return Err(io::Error::other("invalid optional header"));
        }
        let optional = crate::windows::system::pe_layout::parse_optional(&optional_bytes)
            .ok_or_else(|| io::Error::other("unsupported PE optional header"))?;
        let magic = optional.magic;
        let size_of_image = optional.size_of_image as usize;
        let size_of_headers = optional.size_of_headers as usize;
        let file_alignment = optional.file_alignment;
        if size_of_image == 0
            || size_of_image > MAX_MODULE_SIZE
            || size_of_headers == 0
            || size_of_headers > size_of_image
        {
            return Err(io::Error::other("invalid PE image size"));
        }
        let image_base = optional.image_base;
        let dir_start = optional.data_directory_start;
        let section_table_offset = (pe_offset as usize) + 24 + optional_size;
        let section_table = read_remote_bytes(
            &process,
            base.wrapping_add(section_table_offset as u64),
            section_count * 40,
        )?;
        if section_table.len() < section_count * 40 {
            return Err(io::Error::other("truncated section table"));
        }
        let mut sections = Vec::with_capacity(section_count);
        for (index, raw) in
            crate::windows::system::pe_layout::parse_sections(&section_table, section_count)
                .into_iter()
                .enumerate()
        {
            if raw.virtual_address as usize >= size_of_image {
                return Err(io::Error::other("section outside image"));
            }
            sections.push(PeSectionInfo {
                header_offset: section_table_offset + index * 40,
                virtual_size: raw.virtual_size,
                virtual_address: raw.virtual_address,
                raw_size: raw.raw_size,
                raw_pointer: raw.raw_pointer,
            });
        }
        let mut mem = vec![0u8; size_of_image];
        let header_len = size_of_headers.min(size_of_image);
        let headers = read_remote_bytes(&process, base, header_len)?;
        let copy_len = headers.len().min(mem.len());
        mem[..copy_len].copy_from_slice(&headers[..copy_len]);
        for section in &sections {
            let va = section.virtual_address as usize;
            let content_len = if section.virtual_size == 0 {
                section.raw_size as usize
            } else {
                section.virtual_size as usize
            };
            let available = size_of_image.saturating_sub(va);
            let read_len = content_len.min(available);
            if read_len == 0 {
                continue;
            }
            match read_remote_bytes(&process, base.wrapping_add(va as u64), read_len) {
                Ok(bytes) => {
                    let n = bytes.len().min(mem.len() - va);
                    mem[va..va + n].copy_from_slice(&bytes[..n]);
                }
                Err(_) => {}
            }
        }
        if fix_imports {
            repair_imports(&mut mem, &optional_bytes, magic, dir_start);
        }
        if fix_relocs {
            repair_relocations(&mut mem, &optional_bytes, magic, base, image_base);
        }
        let raw_valid = sections.iter().all(|section| {
            section.raw_size == 0
                || (section.raw_pointer != 0
                    && (section.raw_pointer as usize)
                        .checked_add(section.raw_size as usize)
                        .is_some_and(|end| end <= MAX_MODULE_SIZE))
        });
        let mode = match layout {
            1 => 1,
            2 => 2,
            3 => 3,
            _ => {
                if raw_valid {
                    1
                } else {
                    2
                }
            }
        };
        match mode {
            3 => Ok(mem),
            2 => {
                let mut file_size = size_of_headers;
                for section in &sections {
                    let content_len = if section.virtual_size == 0 {
                        section.raw_size
                    } else {
                        section.virtual_size
                    }
                    .max(1);
                    let aligned = align_up(content_len, file_alignment);
                    let header_offset = section.header_offset;
                    if !write_u32_le(&mut mem, header_offset + 16, aligned)
                        || !write_u32_le(&mut mem, header_offset + 20, section.virtual_address)
                    {
                        return Err(io::Error::other("section header outside module image"));
                    }
                    file_size = file_size
                        .max((section.virtual_address as usize).saturating_add(aligned as usize));
                }
                let mut output = vec![0u8; file_size.min(size_of_image)];
                let n = output.len().min(mem.len());
                output[..n].copy_from_slice(&mem[..n]);
                Ok(output)
            }
            _ => {
                let mut file_size = size_of_headers;
                for section in &sections {
                    if section.raw_size == 0 {
                        continue;
                    }
                    file_size = file_size.max(
                        (section.raw_pointer as usize).saturating_add(section.raw_size as usize),
                    );
                }
                if file_size > MAX_MODULE_SIZE {
                    return Err(io::Error::other("PE file too large"));
                }
                let mut output = vec![0u8; file_size];
                let header_copy = size_of_headers.min(mem.len()).min(output.len());
                output[..header_copy].copy_from_slice(&mem[..header_copy]);
                for section in &sections {
                    if section.raw_size == 0 || section.raw_pointer == 0 {
                        continue;
                    }
                    let va = section.virtual_address as usize;
                    let content_len = if section.virtual_size == 0 {
                        section.raw_size as usize
                    } else {
                        (section.virtual_size as usize).min(section.raw_size as usize)
                    };
                    let copy_len = content_len
                        .min(mem.len().saturating_sub(va))
                        .min(section.raw_size as usize);
                    let raw_ptr = section.raw_pointer as usize;
                    if raw_ptr + copy_len <= output.len() {
                        output[raw_ptr..raw_ptr + copy_len]
                            .copy_from_slice(&mem[va..va + copy_len]);
                    }
                }
                Ok(output)
            }
        }
    }
}

#[cfg(test)]
/// Rebuilds a disk PE image using the default layout.
pub fn dump_module_pe(pid: u32, base: u64) -> io::Result<Vec<u8>> {
    dump_module_pe_with_options(pid, base, 0, false, false)
}

fn oep_sections(
    sections: &[crate::windows::system::pe_layout::PeSection],
) -> Vec<crate::domain::pe_oep::OepSection> {
    sections
        .iter()
        .map(|section| crate::domain::pe_oep::OepSection {
            name: section.name.clone(),
            virtual_address: section.virtual_address,
            span: section.span(),
        })
        .collect()
}

fn read_file_exact_at(file: &mut File, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0u8; len];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn disk_oep_side(path: &str) -> crate::domain::pe_oep::OepSide {
    use crate::domain::pe_oep::OepSide;
    let mut side = OepSide::default();
    let path = path.trim();
    if path.is_empty() {
        side.error = Some("module path is empty".into());
        return side;
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            side.error = Some(error.to_string());
            return side;
        }
    };
    let parsed = (|| -> io::Result<(u32, u64, Vec<crate::windows::system::pe_layout::PeSection>, u32)> {
        let dos = read_file_exact_at(&mut file, 0, 0x40)?;
        let pe_offset = crate::windows::system::pe_layout::pe_offset(&dos)
            .ok_or_else(|| io::Error::other("invalid DOS header"))?;
        let header = read_file_exact_at(&mut file, u64::from(pe_offset), 24)?;
        let header = crate::windows::system::pe_layout::parse_pe_header(&header)
            .ok_or_else(|| io::Error::other("invalid PE signature"))?;
        let optional_size = header.optional_size as usize;
        if optional_size < 64 || optional_size > 0x1000 {
            return Err(io::Error::other("invalid optional header size"));
        }
        let optional =
            read_file_exact_at(&mut file, u64::from(pe_offset) + 24, optional_size)?;
        let optional = crate::windows::system::pe_layout::parse_optional(&optional)
            .ok_or_else(|| io::Error::other("unsupported optional header"))?;
        let count = (header.section_count as usize).min(1024);
        let table = read_file_exact_at(
            &mut file,
            u64::from(pe_offset) + 24 + optional_size as u64,
            count * 40,
        )?;
        let sections = crate::windows::system::pe_layout::parse_sections(&table, count);
        Ok((optional.entry_point, optional.image_base, sections, optional.size_of_headers))
    })();
    let (entry_rva, image_base, sections, headers_size) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            side.error = Some(error.to_string());
            return side;
        }
    };
    side.entry_rva = Some(entry_rva);
    side.image_base = Some(image_base);
    side.sections = oep_sections(&sections);
    let file_offset = if (entry_rva as usize) < headers_size as usize {
        Some(u64::from(entry_rva))
    } else {
        sections
            .iter()
            .find(|section| {
                entry_rva >= section.virtual_address
                    && u64::from(entry_rva)
                        < u64::from(section.virtual_address)
                            .saturating_add(u64::from(section.raw_size))
            })
            .map(|section| {
                u64::from(section.raw_pointer) + u64::from(entry_rva - section.virtual_address)
            })
    };
    match file_offset {
        Some(offset) => match read_file_exact_at(&mut file, offset, 32) {
            Ok(bytes) => side.bytes = bytes,
            Err(error) => side.bytes_error = Some(error.to_string()),
        },
        None => side.bytes_error = Some("entry point is outside file-backed sections".into()),
    }
    side
}

fn remote_pe_sections(
    process: &Handle,
    base: u64,
) -> io::Result<(u32, u64, Vec<crate::domain::pe_oep::OepSection>)> {
    let dos = read_remote_bytes(process, base, 0x40)?;
    let pe_offset = crate::windows::system::pe_layout::pe_offset(&dos)
        .ok_or_else(|| io::Error::other("invalid DOS header"))?;
    let header = read_remote_bytes(process, base.wrapping_add(u64::from(pe_offset)), 24)?;
    let header = crate::windows::system::pe_layout::parse_pe_header(&header)
        .ok_or_else(|| io::Error::other("invalid PE signature"))?;
    let optional_size = header.optional_size as usize;
    if optional_size < 64
        || optional_size > 0x1000
        || header.section_count == 0
        || header.section_count > 1024
    {
        return Err(io::Error::other("invalid PE header sizes"));
    }
    let optional = read_remote_bytes(
        process,
        base.wrapping_add(u64::from(pe_offset) + 24),
        optional_size,
    )?;
    let optional = crate::windows::system::pe_layout::parse_optional(&optional)
        .ok_or_else(|| io::Error::other("unsupported optional header"))?;
    let count = header.section_count as usize;
    let table = read_remote_bytes(
        process,
        base.wrapping_add(u64::from(pe_offset) + 24 + optional_size as u64),
        count * 40,
    )?;
    let sections = crate::windows::system::pe_layout::parse_sections(&table, count);
    Ok((
        optional.entry_point,
        optional.image_base,
        oep_sections(&sections),
    ))
}

fn remote_oep_side(pid: u32, base: u64) -> crate::domain::pe_oep::OepSide {
    use crate::domain::pe_oep::OepSide;
    let mut side = OepSide::default();
    let process = match unsafe {
        Handle::new(OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        ))
    } {
        Ok(handle) => handle,
        Err(error) => {
            side.error = Some(error.to_string());
            return side;
        }
    };
    let (entry_rva, image_base, sections) = match remote_pe_sections(&process, base) {
        Ok(parsed) => parsed,
        Err(error) => {
            side.error = Some(error.to_string());
            return side;
        }
    };
    side.entry_rva = Some(entry_rva);
    side.image_base = Some(image_base);
    side.sections = sections;
    match read_remote_bytes(&process, base.wrapping_add(u64::from(entry_rva)), 32) {
        Ok(bytes) => side.bytes = bytes,
        Err(error) => side.bytes_error = Some(error.to_string()),
    }
    side
}

pub fn compare_module_oep(
    pid: u32,
    base: u64,
    disk_path: &str,
) -> crate::domain::pe_oep::OepComparison {
    crate::domain::pe_oep::compare(disk_oep_side(disk_path), remote_oep_side(pid, base))
}

pub fn remote_pe_base_info(pid: u32, base: u64) -> Result<Option<(u32, u64)>, String> {
    if base == 0 {
        return Err("invalid PE base".into());
    }
    let process = unsafe {
        Handle::new(OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        ))
    }
    .map_err(|error| error.to_string())?;
    let (entry_rva, image_base, _) =
        remote_pe_sections(&process, base).map_err(|error| error.to_string())?;
    Ok(Some((entry_rva, image_base)))
}

unsafe fn signer_name_from_verify_state(state_data: HANDLE) -> Option<String> {
    if state_data.is_null() {
        return None;
    }
    let provider = unsafe { WTHelperProvDataFromStateData(state_data) };
    if provider.is_null() {
        return None;
    }
    let provider = unsafe { &*(provider as *const CRYPT_PROVIDER_DATA) };
    if provider.csSigners == 0 || provider.pasSigners.is_null() {
        return None;
    }
    let signer = unsafe { &*(provider.pasSigners as *const CRYPT_PROVIDER_SGNR) };
    let mut cert = ptr::null();
    if !signer.pasCertChain.is_null()
        && signer.csCertChain > 0
        && !unsafe { (*signer.pasCertChain).pCert }.is_null()
    {
        cert = unsafe { (*signer.pasCertChain).pCert };
    } else if !signer.pChainContext.is_null() {
        let chain = unsafe { &*(signer.pChainContext as *const CERT_CHAIN_CONTEXT) };
        if chain.cChain > 0 && !chain.rgpChain.is_null() && !unsafe { *chain.rgpChain }.is_null() {
            let simple = unsafe { &**chain.rgpChain };
            if simple.cElement > 0
                && !simple.rgpElement.is_null()
                && !unsafe { *simple.rgpElement }.is_null()
            {
                cert = unsafe { (**simple.rgpElement).pCertContext };
            }
        }
    }
    if cert.is_null() {
        return None;
    }
    let size = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; size as usize];
    let written = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };
    if written == 0 {
        return None;
    }
    let mut length = (written as usize).min(buffer.len());
    while length > 0 && buffer[length - 1] == 0 {
        length -= 1;
    }
    Some(String::from_utf16_lossy(&buffer[..length]))
}

fn format_wintrust_error(code: u32) -> String {
    let mut buffer = [0u16; 512];
    let length = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            ptr::null(),
            code,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            ptr::null(),
        )
    };
    if length > 0 {
        let message = String::from_utf16_lossy(&buffer[..length as usize]);
        let message = message.trim();
        if !message.is_empty() {
            return format!("{code:08X} {message}");
        }
    }
    format!("{code:08X}")
}

/// Verifies the Authenticode signature of a file.
pub fn verify_file_signature(path: &str) -> signature::SignatureResult {
    if path.trim().is_empty() {
        return signature::SignatureResult::inaccessible("path is empty");
    }
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return signature::SignatureResult::inaccessible(format!("{path}: not a regular file"));
        }
        Err(error) => {
            return signature::SignatureResult::inaccessible(format!("{path}: {error}"));
        }
    }
    let wide_path = wide(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: ptr::null_mut(),
        pgKnownSubject: ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut file_info;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = unsafe {
        WinVerifyTrust(
            ptr::null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        )
    };
    // 无论后续读取签名者信息是否失败，都归还 WinVerifyTrust 的状态数据。
    let data_ptr = std::ptr::addr_of_mut!(data);
    let action_ptr = std::ptr::addr_of_mut!(action);
    let _close_guard = std::mem::DropGuard::new((), move |()| unsafe {
        (*data_ptr).dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(ptr::null_mut(), &mut *action_ptr, data_ptr.cast::<c_void>());
    });
    let owner = unsafe { signer_name_from_verify_state(data.hWVTStateData) };
    if result == 0 {
        return signature::SignatureResult::valid(owner);
    }
    let code = result as u32;
    let status = signature::SignatureStatus::from_wintrust_code(code);
    match status {
        signature::SignatureStatus::Unsigned => signature::SignatureResult::unsigned(owner),
        signature::SignatureStatus::Invalid => {
            signature::SignatureResult::invalid(owner, format_wintrust_error(code))
        }
        signature::SignatureStatus::Inaccessible => signature::SignatureResult::inaccessible(
            format!("{path}: {}", format_wintrust_error(code)),
        ),
        signature::SignatureStatus::Valid | signature::SignatureStatus::VerifyFailed => {
            signature::SignatureResult::verify_failed(owner, format_wintrust_error(code))
        }
    }
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct MemoryRegionInfo {
    pub base: u64,
    pub size: u64,
    pub allocation_base: u64,
    pub protect: u32,
    pub state: u32,
    pub kind: u32,
    pub module_path: String,
}

pub fn memory_region_info(pid: u32, address: u64) -> Option<MemoryRegionInfo> {
    unsafe {
        let raw = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
            0,
            pid,
        );
        let handle = match Handle::new(raw) {
            Ok(handle) => handle,
            Err(error) => {
                log::warn!("无法打开进程查询内存区域：{error}");
                return None;
            }
        };
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let written = VirtualQueryEx(
            handle.0,
            address as *const c_void,
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if written == 0 {
            return None;
        }
        let module_path = if mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED {
            let mut buffer = vec![0u16; 1024];
            let len = GetMappedFileNameW(
                handle.0,
                address as *const c_void,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            );
            if len > 0 {
                let nt_path = String::from_utf16_lossy(&buffer[..len as usize]);
                let map = crate::windows::process::process_details::dos_device_map();
                crate::windows::process::process_details::nt_to_dos_path(&nt_path, &map)
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        Some(MemoryRegionInfo {
            base: mbi.BaseAddress as usize as u64,
            size: mbi.RegionSize as u64,
            allocation_base: mbi.AllocationBase as usize as u64,
            protect: mbi.Protect,
            state: mbi.State,
            kind: mbi.Type,
            module_path,
        })
    }
}

pub fn memory_region_for(pid: u32, address: u64) -> Option<String> {
    let region = memory_region_info(pid, address)?;
    if region.kind != MEM_IMAGE && region.kind != MEM_MAPPED {
        return None;
    }
    (!region.module_path.is_empty()).then_some(region.module_path)
}

pub fn process_bitness(pid: u32) -> u32 {
    unsafe {
        let raw = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        match Handle::new(raw) {
            Ok(handle) => {
                let mut process_machine: IMAGE_FILE_MACHINE = 0;
                let mut native_machine: IMAGE_FILE_MACHINE = 0;
                if IsWow64Process2(handle.0, &mut process_machine, &mut native_machine) != 0 {
                    let machine = if process_machine == IMAGE_FILE_MACHINE_UNKNOWN {
                        native_machine
                    } else {
                        process_machine
                    };
                    match machine {
                        IMAGE_FILE_MACHINE_I386 => return 32,
                        IMAGE_FILE_MACHINE_AMD64
                        | IMAGE_FILE_MACHINE_ARM64
                        | IMAGE_FILE_MACHINE_IA64 => return 64,
                        _ => {}
                    }
                }
                let mut wow64 = 0i32;
                if IsWow64Process(handle.0, &mut wow64) != 0 && wow64 != 0 {
                    return 32;
                }
            }
            Err(error) => {
                log::warn!("无法打开进程查询位数：{error}；按系统位数处理");
            }
        }
    }
    usize::BITS
}

pub fn current_image_base() -> u64 {
    unsafe { GetModuleHandleW(ptr::null()) as usize as u64 }
}

pub fn read_process_memory(pid: u32, address: u64, size: usize) -> io::Result<Vec<u8>> {
    if size == 0 || size > 512 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid read size",
        ));
    }
    unsafe {
        let raw = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        let handle = Handle::new(raw)?;
        let mut buffer = vec![0u8; size];
        let mut read = 0usize;
        let ok = ReadProcessMemory(
            handle.0,
            address as *const _,
            buffer.as_mut_ptr() as *mut _,
            size,
            &mut read,
        );
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        buffer.truncate(read);
        Ok(buffer)
    }
}

#[cfg(test)]
pub fn write_process_memory(pid: u32, address: u64, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty write data",
        ));
    }
    unsafe {
        let raw = OpenProcess(
            PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        let handle = Handle::new(raw)?;
        let mut written = 0usize;
        let ok = WriteProcessMemory(
            handle.0,
            address as *const _,
            data.as_ptr() as *const _,
            data.len(),
            &mut written,
        );
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(written)
    }
}

/// 使用 DbgHelp 还原 MSVC 修饰名；无法还原或没有变化时返回 None。
pub fn demangle_symbol(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    unsafe {
        let input = wide(name);
        let mut output = vec![0u16; 4096];
        let length = UnDecorateSymbolNameW(
            input.as_ptr(),
            output.as_mut_ptr(),
            output.len() as u32,
            UNDNAME_COMPLETE,
        );
        if length == 0 {
            return None;
        }
        let decoded = String::from_utf16_lossy(&output[..length as usize]);
        if decoded.is_empty() || decoded == name {
            None
        } else {
            Some(decoded)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_file_stem_removes_path_separators() {
        assert_eq!(sanitize_file_stem("a/b:c d.exe"), "a_b_c_d.exe");
        assert_eq!(sanitize_file_stem(""), "process");
    }

    #[test]
    fn module_pe_dump_rebuilds_disk_header() {
        let pid = std::process::id();
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize as u64;
        assert_ne!(base, 0);
        let image = dump_module_pe(pid, base).unwrap();
        assert_eq!(&image[..2], b"MZ");
        let pe_offset = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
        assert_eq!(&image[pe_offset..pe_offset + 4], b"PE\0\0");
    }

    #[test]
    fn module_dump_all_layouts_produce_valid_pe() {
        let pid = std::process::id();
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize as u64;
        for layout in 0..=3 {
            let image = dump_module_pe_with_options(pid, base, layout, true, true).unwrap();
            assert_eq!(&image[..2], b"MZ");
            let pe_offset = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
            assert_eq!(&image[pe_offset..pe_offset + 4], b"PE\0\0");
        }
    }

    #[test]
    fn verifies_system_module_signature() {
        let result = verify_file_signature("C:\\Windows\\System32\\ntdll.dll");
        assert_eq!(result.status, signature::SignatureStatus::Valid);
        assert!(
            result
                .signer
                .as_deref()
                .is_some_and(|owner| !owner.is_empty())
        );
    }

    #[test]
    fn missing_signature_target_is_inaccessible() {
        let result = verify_file_signature("Z:\\OpenSysView\\definitely-missing.exe");
        assert_eq!(result.status, signature::SignatureStatus::Inaccessible);
        assert!(result.error.is_some());
    }

    #[test]
    fn memory_read_write_roundtrip_in_current_process() {
        let mut buffer = [1u8, 2, 3, 4];
        let pid = std::process::id();
        let address = buffer.as_mut_ptr() as u64;
        write_process_memory(pid, address, &[9, 8, 7, 6]).unwrap();
        assert_eq!(
            read_process_memory(pid, address, buffer.len()).unwrap(),
            vec![9, 8, 7, 6]
        );
    }

    #[test]
    fn system_processes_are_rejected() {
        assert!(terminate_process(0).is_err());
        assert!(suspend_process(4).is_err());
    }
    #[test]
    fn demangles_decorated_cpp_symbols() {
        let decoded = demangle_symbol("?func@@YAHH@Z").expect("decorated symbol");
        assert_eq!(decoded, "int __cdecl func(int)");
        assert_eq!(demangle_symbol("func"), None);
    }
}
