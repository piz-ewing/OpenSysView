//! 从可执行文件提取真实图标，并转换为 cpui 使用的 RGBA 位图。
use super::super::wide;
use cpui::Bitmap;
use std::mem::size_of;
use std::ptr;
use windows_sys::Win32::{
    Graphics::Gdi::*,
    UI::{
        Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW},
        WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO},
    },
};

fn ensure_com() {
    crate::windows::support::com::ensure_sta();
}

/// 提取指定 exe 路径的 32×32 图标；没有图标资源时返回 `None`。
pub fn icon_for_path(path: &str) -> Option<Bitmap> {
    if path.trim().is_empty() {
        return None;
    }
    ensure_com();
    unsafe {
        let wpath = wide(path);
        let mut info = SHFILEINFOW::default();
        let ok = SHGetFileInfoW(
            wpath.as_ptr(),
            0,
            &mut info,
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if ok == 0 || info.hIcon.is_null() {
            return None;
        }
        let _destroy_icon = std::mem::DropGuard::new(info.hIcon, |icon| {
            DestroyIcon(icon);
        });
        hicon_to_bitmap(info.hIcon)
    }
}

unsafe fn hicon_to_bitmap(hicon: HICON) -> Option<Bitmap> {
    let mut info = ICONINFO::default();
    if unsafe { GetIconInfo(hicon, &mut info) } == 0 {
        return None;
    }
    let _color_guard = std::mem::DropGuard::new(info.hbmColor, |bitmap| {
        if !bitmap.is_null() {
            unsafe { DeleteObject(bitmap as _) };
        }
    });
    let _mask_guard = std::mem::DropGuard::new(info.hbmMask, |bitmap| {
        if !bitmap.is_null() {
            unsafe { DeleteObject(bitmap as _) };
        }
    });
    if info.hbmColor.is_null() {
        None
    } else {
        unsafe { bitmap_to_rgba(info.hbmColor, info.hbmMask) }
    }
}

unsafe fn bitmap_info(width: i32, height: i32, bits: u16) -> BITMAPINFO {
    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = width;
    bmi.bmiHeader.biHeight = -height;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = bits;
    bmi.bmiHeader.biCompression = BI_RGB;
    bmi
}

unsafe fn bitmap_to_rgba(color: HBITMAP, mask: HBITMAP) -> Option<Bitmap> {
    let mut bmp = BITMAP::default();
    if unsafe {
        GetObjectW(
            color as _,
            size_of::<BITMAP>() as i32,
            (&mut bmp as *mut BITMAP).cast(),
        )
    } == 0
    {
        return None;
    }
    let width = bmp.bmWidth;
    let height = bmp.bmHeight;
    if width <= 0 || height <= 0 || width > 512 || height > 512 {
        return None;
    }
    let hdc = unsafe { GetDC(ptr::null_mut()) };
    if hdc.is_null() {
        return None;
    }
    let _release_dc = std::mem::DropGuard::new(hdc, |hdc| unsafe {
        ReleaseDC(ptr::null_mut(), hdc);
    });
    let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
    let mut bmi = unsafe { bitmap_info(width, height, 32) };
    let lines = unsafe {
        GetDIBits(
            hdc,
            color,
            0,
            height as u32,
            pixels.as_mut_ptr().cast(),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if lines == 0 {
        return None;
    }
    let has_alpha = pixels.chunks_exact(4).any(|pixel| pixel[3] != 0);
    if !has_alpha {
        unsafe { apply_mask(hdc, &mut pixels, width, height, mask) };
    }
    if !has_alpha {
        // 掩码里全透明的图标没有可显示内容。
        if pixels.chunks_exact(4).all(|pixel| pixel[3] == 0) {
            return None;
        }
    }
    for pixel in pixels.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
    Bitmap::from_rgba(width as u32, height as u32, pixels)
}

unsafe fn apply_mask(hdc: HDC, pixels: &mut [u8], width: i32, height: i32, mask: HBITMAP) {
    if mask.is_null() {
        for pixel in pixels.chunks_exact_mut(4) {
            pixel[3] = 255;
        }
        return;
    }
    let stride = ((width as usize + 31) / 32) * 4;
    let mut bits = vec![0u8; stride * height as usize];
    let mut bmi = unsafe { bitmap_info(width, height, 1) };
    let lines = unsafe {
        GetDIBits(
            hdc,
            mask,
            0,
            height as u32,
            bits.as_mut_ptr().cast(),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if lines == 0 {
        for pixel in pixels.chunks_exact_mut(4) {
            pixel[3] = 255;
        }
        return;
    }
    for row in 0..height as usize {
        for col in 0..width as usize {
            let byte = bits[row * stride + col / 8];
            let transparent = (byte >> (7 - (col % 8))) & 1 != 0;
            let index = (row * width as usize + col) * 4 + 3;
            pixels[index] = if transparent { 0 } else { 255 };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_real_exe_icon() {
        let path = std::env::current_exe().unwrap();
        let path = path.to_string_lossy();
        let icon = icon_for_path(&path).expect("current exe icon");
        let (w, h) = icon.size();
        assert!(w >= 16 && h >= 16);
        assert!(icon.rgba().chunks_exact(4).any(|p| p[3] != 0));
        eprintln!("icon {w}x{h}");
    }
}
