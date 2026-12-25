use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cpui::Bitmap;
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Mutex, OnceLock};

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

pub struct Icons {
    cache: HashMap<String, Option<Bitmap>>,
}

impl Icons {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    fn normalize(path: &str) -> String {
        let p = path.trim();
        let p = p.strip_prefix("../assets/").unwrap_or(p);
        let p = p.strip_prefix("assets/").unwrap_or(p);
        if p == "icon.ico" || p.starts_with("icons/") {
            p.to_string()
        } else if p.starts_with("revtools/")
            || p.starts_with("systools/")
            || p.starts_with("devkits/")
            || p.starts_with("kernel/")
            || p.starts_with("procs/")
            || p.starts_with("main/")
            || p.starts_with("toolbar/")
        {
            format!("icons/{p}")
        } else {
            p.to_string()
        }
    }

    fn load_bytes(bytes: &[u8], ext: &str) -> Option<Bitmap> {
        if ext.eq_ignore_ascii_case("png") {
            return Bitmap::from_png(bytes).ok();
        }
        if ext.eq_ignore_ascii_case("ico") {
            let dir = ico::IconDir::read(Cursor::new(bytes)).ok()?;
            let entry = dir
                .entries()
                .iter()
                .max_by_key(|entry| u64::from(entry.width()) * u64::from(entry.height()))?;
            let image = entry.decode().ok()?;
            return Bitmap::from_rgba(image.width(), image.height(), image.rgba_data().to_vec());
        }
        None
    }

    pub fn contains(&self, path: &str) -> bool {
        let rel = Self::normalize(path);
        rel.starts_with("data:") || EMBEDDED_ASSETS.iter().any(|(name, _)| *name == rel)
    }

    pub fn has_cached(&self, key: &str) -> bool {
        self.cache.contains_key(&Self::normalize(key))
    }

    pub fn get(&mut self, path: &str) -> Option<Bitmap> {
        let rel = Self::normalize(path);
        if let Some(cached) = self.cache.get(&rel) {
            return cached.clone();
        }
        if let Some(encoded) = rel.strip_prefix("data:image/x-icon;base64,") {
            let bitmap = BASE64_STANDARD
                .decode(encoded)
                .ok()
                .and_then(|bytes| Self::load_bytes(&bytes, "ico"));
            self.cache.insert(rel, bitmap.clone());
            return bitmap;
        }
        let bytes = EMBEDDED_ASSETS
            .iter()
            .find(|(name, _)| *name == rel)
            .map(|(_, bytes)| *bytes);
        let ext = rel.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
        let bitmap = bytes.and_then(|bytes| Self::load_bytes(bytes, ext));
        self.cache.insert(rel, bitmap.clone());
        bitmap
    }

    pub fn app(&mut self) -> Option<Bitmap> {
        self.get(crate::ui::theme::app_icon_asset())
    }

    /// Stores an externally extracted bitmap (for example a file's real icon).
    pub fn set_external(&mut self, key: &str, bitmap: Option<Bitmap>) -> bool {
        let rel = Self::normalize(key);
        let present = bitmap.is_some();
        self.cache.insert(rel, bitmap);
        present
    }
}

/// Loads an embedded theme ornament bitmap once and keeps it cached for later frames.
pub fn theme_art(path: &str) -> Option<Bitmap> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Bitmap>>>> = OnceLock::new();
    let rel = Icons::normalize(path);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(cache) = cache.lock()
        && let Some(bitmap) = cache.get(&rel)
    {
        return bitmap.clone();
    }
    let bytes = EMBEDDED_ASSETS
        .iter()
        .find(|(name, _)| *name == rel)
        .map(|(_, bytes)| *bytes);
    let ext = rel.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    let bitmap = bytes.and_then(|bytes| Icons::load_bytes(bytes, ext));
    if let Ok(mut cache) = cache.lock() {
        cache.insert(rel, bitmap.clone());
    }
    bitmap
}

pub fn decode_bitmap(bytes: &[u8], ext: &str) -> Option<Bitmap> {
    Icons::load_bytes(bytes, ext)
}

fn load_asset_icon(name: &str) -> Option<Bitmap> {
    let bytes = EMBEDDED_ASSETS
        .iter()
        .find(|(asset, _)| *asset == name)
        .map(|(_, bytes)| *bytes)?;
    Icons::load_bytes(bytes, "ico")
}

pub fn load_app_icon_for_preset(preset: u8) -> Option<Bitmap> {
    load_asset_icon(crate::ui::theme::app_icon_asset_for_preset(preset))
}
