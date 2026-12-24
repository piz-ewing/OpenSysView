//! 基于 `windows_registry::Key` 的薄扩展：只补齐 crate 缺少的错误码判断与组合操作，
//! 不封装裸 HKEY，也不替代 `windows_registry` 自身的创建/枚举/typed API。

use windows_registry::{Key, OpenOptions, Result};

pub(crate) const VIEW_DEFAULT: u32 = 0;
pub(crate) const VIEW_64: u32 = windows_sys::Win32::System::Registry::KEY_WOW64_64KEY;
pub(crate) const VIEW_32: u32 = windows_sys::Win32::System::Registry::KEY_WOW64_32KEY;

pub(crate) fn is_missing_key_code(code: i32) -> bool {
    code == 0x8007_0002u32 as i32 || code == 0x8007_0003u32 as i32
}

pub(crate) fn apply_view(options: &mut OpenOptions<'_>, view: u32) {
    if view & VIEW_32 != 0 {
        options.wow64_32();
    } else if view & VIEW_64 != 0 {
        options.wow64_64();
    }
}

pub(crate) fn open_key(root: &'static Key, subkey: &str, access: u32, view: u32) -> Result<Key> {
    let mut options = root.options();
    options.access(access);
    apply_view(&mut options, view);
    options.open(subkey)
}

pub(crate) fn open_key_optional(
    root: &'static Key,
    subkey: &str,
    access: u32,
    view: u32,
) -> Result<Option<Key>> {
    match open_key(root, subkey, access, view) {
        Ok(key) => Ok(Some(key)),
        Err(error) if is_missing_key_code(error.code().0) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn create_key(root: &'static Key, subkey: &str, access: u32, view: u32) -> Result<Key> {
    let mut options = root.options();
    options.access(access);
    apply_view(&mut options, view);
    options.create().open(subkey)
}

pub(crate) fn remove_tree_if_exists(root: &'static Key, path: &str) -> Result<()> {
    match root.remove_tree(path) {
        Ok(()) => Ok(()),
        Err(error) if is_missing_key_code(error.code().0) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn remove_value_if_exists(key: &Key, name: &str) -> Result<()> {
    match key.remove_value(name) {
        Ok(()) => Ok(()),
        Err(error) if is_missing_key_code(error.code().0) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn get_raw_value(key: &Key, name: &str) -> Result<Option<(u32, Vec<u8>)>> {
    match key.get_value(name) {
        Ok(value) => Ok(Some((u32::from(value.ty()), value.as_ref().to_vec()))),
        Err(error) if is_missing_key_code(error.code().0) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn set_raw_value(key: &Key, name: &str, kind: u32, data: &[u8]) -> Result<()> {
    key.set_bytes(name, windows_registry::Type::from(kind), data)
}
