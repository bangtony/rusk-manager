use parking_lot::Mutex;
use std::path::Path;
use std::sync::OnceLock;
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS,
};
use windows::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_SYSTEM, FILE_FLAGS_AND_ATTRIBUTES, INVALID_FILE_ATTRIBUTES,
};
use windows::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_APARTMENTTHREADED};
use windows::Win32::UI::Controls::{IImageList, ILD_TRANSPARENT};
use windows::Win32::Foundation::{ERROR_SUCCESS, LPARAM, SIZE, WPARAM};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_READ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::UI::Shell::{
    ExtractIconExW, IShellItemImageFactory, SHCreateItemFromParsingName, SHGetFileInfoW,
    SHGetImageList, SHGetKnownFolderIDList, SHParseDisplayName, FOLDERID_Desktop,
    FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music, FOLDERID_Pictures,
    FOLDERID_RecycleBinFolder, FOLDERID_Videos, KF_FLAG_DEFAULT, SHFILEINFOW, SHGFI_ICON,
    SHGFI_LARGEICON, SHGFI_PIDL, SHGFI_SMALLICON, SHGFI_SYSICONINDEX, SHGFI_USEFILEATTRIBUTES,
    SHIL_EXTRALARGE, SHIL_JUMBO, SHIL_SMALL, SIIGBF_BIGGERSIZEOK, SIIGBF_INCACHEONLY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, SendMessageW, HICON, ICONINFO, ICON_SMALL, WM_SETICON,
};

use super::fs::to_wide_null;

/// Windows Explorer only checks `desktop.ini` for a custom folder icon when the folder has
/// `FILE_ATTRIBUTE_READONLY` or `FILE_ATTRIBUTE_SYSTEM` set. Normal folders all share one icon.
pub fn has_custom_folder_icon(path: &str) -> bool {
    let wide = to_wide_null(path);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return false;
    }
    (attrs & (FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_SYSTEM.0)) != 0
}

fn shell_icon_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn encode_bgra_to_fast_png(width: u32, height: u32, bgra_top_down: &[u8]) -> Vec<u8> {
    let row_bytes = (width as usize) * 4;
    let raw_len = (height as usize) * (1 + row_bytes);
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..height as usize {
        raw.push(0);
        let row = &bgra_top_down[y * row_bytes..(y + 1) * row_bytes];
        for px in row.chunks_exact(4) {
            raw.push(px[2]);
            raw.push(px[1]);
            raw.push(px[0]);
            raw.push(px[3]);
        }
    }

    let num_blocks = (raw.len() + 65534) / 65535;
    let mut zlib = Vec::with_capacity(2 + raw.len() + num_blocks * 5 + 4);
    zlib.push(0x78);
    zlib.push(0x01);

    let mut offset = 0usize;
    while offset < raw.len() {
        let take = (raw.len() - offset).min(65535);
        let is_final = offset + take >= raw.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len16 = take as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + take]);
        offset += take;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn hicon_to_png(hicon: HICON) -> Option<Vec<u8>> {
    if hicon.is_invalid() {
        return None;
    }

    let mut icon_info = ICONINFO::default();
    if unsafe { GetIconInfo(hicon, &mut icon_info) }.is_err() {
        return None;
    }

    let result = (|| -> Option<Vec<u8>> {
        let hbm = if !icon_info.hbmColor.is_invalid() {
            icon_info.hbmColor
        } else {
            icon_info.hbmMask
        };
        if hbm.is_invalid() {
            return None;
        }

        let mut bmp = BITMAP::default();
        let got = unsafe {
            GetObjectW(
                hbm,
                std::mem::size_of::<BITMAP>() as i32,
                Some(&mut bmp as *mut _ as *mut _),
            )
        };
        if got == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 {
            return None;
        }

        let width = bmp.bmWidth as u32;
        let height = bmp.bmHeight as u32;
        let mut bi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut pixels = vec![0u8; (width * height * 4) as usize];
        let hdc = unsafe { GetDC(None) };
        let lines = unsafe {
            GetDIBits(
                hdc,
                hbm,
                0,
                height,
                Some(pixels.as_mut_ptr() as *mut _),
                &mut bi,
                DIB_RGB_COLORS,
            )
        };
        unsafe {
            ReleaseDC(None, hdc);
        }
        if lines == 0 {
            return None;
        }

        if !pixels.chunks_exact(4).any(|p| p[3] != 0) {
            for chunk in pixels.chunks_exact_mut(4) {
                if chunk[0] != 0 || chunk[1] != 0 || chunk[2] != 0 {
                    chunk[3] = 255;
                }
            }
        }

        Some(encode_bgra_to_fast_png(width, height, &pixels))
    })();

    unsafe {
        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor);
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask);
        }
    }

    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconSize {
    Small,
    Large,
    Jumbo,
    Thumb,
}

fn hbitmap_to_png(hbm: windows::Win32::Graphics::Gdi::HBITMAP) -> Option<Vec<u8>> {
    if hbm.is_invalid() {
        return None;
    }
    let mut bmp = BITMAP::default();
    let got = unsafe {
        GetObjectW(
            hbm,
            std::mem::size_of::<BITMAP>() as i32,
            Some(&mut bmp as *mut _ as *mut _),
        )
    };
    if got == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 {
        return None;
    }
    let width = bmp.bmWidth as u32;
    let height = bmp.bmHeight as u32;
    let mut bi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            biHeight: -(height as i32),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut pixels = vec![0u8; (width * height * 4) as usize];
    let hdc = unsafe { GetDC(None) };
    let lines = unsafe {
        GetDIBits(
            hdc,
            hbm,
            0,
            height,
            Some(pixels.as_mut_ptr() as *mut _),
            &mut bi,
            DIB_RGB_COLORS,
        )
    };
    unsafe {
        ReleaseDC(None, hdc);
    }
    if lines == 0 {
        return None;
    }

    if !pixels.chunks_exact(4).any(|p| p[3] != 0) {
        for chunk in pixels.chunks_exact_mut(4) {
            chunk[3] = 255;
        }
    }

    Some(encode_bgra_to_fast_png(width, height, &pixels))
}

fn extract_shell_thumbnail(path: &str, px: i32) -> Option<Vec<u8>> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let wide = to_wide_null(path);
        let factory: IShellItemImageFactory =
            SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None).ok()?;
        let sz = SIZE { cx: px, cy: px };
        let hbm = factory
            .GetImage(sz, SIIGBF_BIGGERSIZEOK | SIIGBF_INCACHEONLY)
            .or_else(|_| factory.GetImage(sz, SIIGBF_BIGGERSIZEOK))
            .ok()?;
        let bmp = hbitmap_to_png(hbm);
        let _ = DeleteObject(hbm);
        bmp
    }
}

fn icon_from_sys_index_locked(sys_index: i32, size: IconSize) -> Option<Vec<u8>> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let shil = match size {
            IconSize::Small => SHIL_SMALL,
            IconSize::Large => SHIL_EXTRALARGE,
            IconSize::Jumbo | IconSize::Thumb => SHIL_JUMBO,
        };
        let img_list: IImageList = SHGetImageList(shil as i32).ok()?;
        let hicon = img_list.GetIcon(sys_index, ILD_TRANSPARENT.0).ok()?;
        let png = hicon_to_png(hicon);
        let _ = DestroyIcon(hicon);
        png
    }
}

fn extract_pidl_icon_locked(pidl: *const windows::Win32::UI::Shell::Common::ITEMIDLIST, size: IconSize) -> Option<Vec<u8>> {
    if pidl.is_null() {
        return None;
    }

    if size == IconSize::Small {
        let mut shfi = SHFILEINFOW::default();
        let ok = unsafe {
            SHGetFileInfoW(
                PCWSTR(pidl as *const u16),
                FILE_FLAGS_AND_ATTRIBUTES(0),
                Some(&mut shfi),
                std::mem::size_of::<SHFILEINFOW>() as u32,
                SHGFI_PIDL | SHGFI_ICON | SHGFI_SMALLICON,
            )
        };
        if ok != 0 && !shfi.hIcon.is_invalid() {
            let png = hicon_to_png(shfi.hIcon);
            unsafe {
                let _ = DestroyIcon(shfi.hIcon);
            }
            if png.is_some() {
                return png;
            }
        }
    }

    let mut shfi = SHFILEINFOW::default();
    let ok = unsafe {
        SHGetFileInfoW(
            PCWSTR(pidl as *const u16),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut shfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_PIDL | SHGFI_SYSICONINDEX | SHGFI_LARGEICON,
        )
    };
    if ok != 0 && shfi.iIcon > 0 {
        if let Some(png) = icon_from_sys_index_locked(shfi.iIcon, size) {
            return Some(png);
        }
    }

    let large = size != IconSize::Small;
    let mut shfi2 = SHFILEINFOW::default();
    let ok2 = unsafe {
        SHGetFileInfoW(
            PCWSTR(pidl as *const u16),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut shfi2),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_PIDL | SHGFI_ICON | if large { SHGFI_LARGEICON } else { SHGFI_SMALLICON },
        )
    };
    if ok2 == 0 || shfi2.hIcon.is_invalid() {
        return None;
    }
    let png = hicon_to_png(shfi2.hIcon);
    unsafe {
        let _ = DestroyIcon(shfi2.hIcon);
    }
    png
}

fn extract_shell_parsing_name(parsing_name: &str, size: IconSize) -> Option<Vec<u8>> {
    let _guard = shell_icon_lock().lock();
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let wide = to_wide_null(parsing_name);
        let mut pidl = std::ptr::null_mut();
        if SHParseDisplayName(PCWSTR(wide.as_ptr()), None, &mut pidl, 0, None).is_err() || pidl.is_null() {
            return None;
        }
        let png = extract_pidl_icon_locked(pidl, size);
        CoTaskMemFree(Some(pidl as *const _));
        png
    }
}

fn extract_known_folder_icon(guid: &windows::core::GUID, size: IconSize) -> Option<Vec<u8>> {
    let _guard = shell_icon_lock().lock();
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let pidl = SHGetKnownFolderIDList(guid, KF_FLAG_DEFAULT.0 as u32, None).ok()?;
        let png = extract_pidl_icon_locked(pidl, size);
        CoTaskMemFree(Some(pidl as *const _));
        png
    }
}

fn extract_path_icon(
    path: &str,
    attrs: FILE_FLAGS_AND_ATTRIBUTES,
    use_attrs: bool,
    size: IconSize,
) -> Option<Vec<u8>> {
    if !use_attrs {
        if let Some(png) = extract_shell_parsing_name(path, size) {
            return Some(png);
        }
    }

    let _guard = shell_icon_lock().lock();
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }

    let wide = to_wide_null(path);

    if size == IconSize::Small {
        let mut shfi = SHFILEINFOW::default();
        let mut flags = SHGFI_ICON | SHGFI_SMALLICON;
        if use_attrs {
            flags |= SHGFI_USEFILEATTRIBUTES;
        }
        let ok = unsafe {
            SHGetFileInfoW(
                PCWSTR(wide.as_ptr()),
                attrs,
                Some(&mut shfi),
                std::mem::size_of::<SHFILEINFOW>() as u32,
                flags,
            )
        };
        if ok != 0 && !shfi.hIcon.is_invalid() {
            let png = hicon_to_png(shfi.hIcon);
            unsafe {
                let _ = DestroyIcon(shfi.hIcon);
            }
            if png.is_some() {
                return png;
            }
        }
    }

    let mut shfi = SHFILEINFOW::default();
    let mut flags = SHGFI_SYSICONINDEX | SHGFI_LARGEICON;
    if use_attrs {
        flags |= SHGFI_USEFILEATTRIBUTES;
    }

    let ok = unsafe {
        SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            attrs,
            Some(&mut shfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            flags,
        )
    };
    if ok != 0 && shfi.iIcon > 0 {
        if let Some(png) = icon_from_sys_index_locked(shfi.iIcon, size) {
            return Some(png);
        }
    }

    let large = size != IconSize::Small;
    let mut shfi2 = SHFILEINFOW::default();
    let mut flags2 = SHGFI_ICON | if large { SHGFI_LARGEICON } else { SHGFI_SMALLICON };
    if use_attrs {
        flags2 |= SHGFI_USEFILEATTRIBUTES;
    }
    let ok2 = unsafe {
        SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            attrs,
            Some(&mut shfi2),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            flags2,
        )
    };
    if ok2 == 0 || shfi2.hIcon.is_invalid() {
        return None;
    }
    let png = hicon_to_png(shfi2.hIcon);
    unsafe {
        let _ = DestroyIcon(shfi2.hIcon);
    }
    png
}

fn extract_windows_terminal_icon(size: IconSize) -> Option<Vec<u8>> {
    unsafe {
        let base = to_wide_null(
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
        );
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(base.as_ptr()), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut idx = 0u32;
        let mut pkg_root: Option<String> = None;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            if RegEnumKeyExW(hkey, idx, windows::core::PWSTR(name_buf.as_mut_ptr()), &mut name_len, None, windows::core::PWSTR::null(), None, None) != ERROR_SUCCESS {
                break;
            }
            idx += 1;
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if name.starts_with("Microsoft.WindowsTerminal_") {
                let mut sub = HKEY::default();
                let sub_w = to_wide_null(&name);
                if RegOpenKeyExW(hkey, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut sub) == ERROR_SUCCESS {
                    let val_name = to_wide_null("PackageRootFolder");
                    let mut vbuf = [0u16; 512];
                    let mut vsize = (vbuf.len() * 2) as u32;
                    let mut kind = REG_VALUE_TYPE::default();
                    if RegQueryValueExW(
                        sub,
                        PCWSTR(val_name.as_ptr()),
                        None,
                        Some(&mut kind),
                        Some(vbuf.as_mut_ptr() as *mut u8),
                        Some(&mut vsize),
                    ) == ERROR_SUCCESS
                        && kind == REG_SZ
                        && vsize >= 4
                    {
                        let len = (vsize as usize / 2).saturating_sub(1);
                        pkg_root = Some(String::from_utf16_lossy(&vbuf[..len]));
                    }
                    let _ = RegCloseKey(sub);
                }
                if pkg_root.is_some() {
                    break;
                }
            }
        }
        let _ = RegCloseKey(hkey);

        if let Some(root) = pkg_root {
            for rel in [
                r"Images\Square44x44Logo.targetsize-16.png",
                r"Images\Square44x44Logo.targetsize-24.png",
                r"Images\Square44x44Logo.scale-100.png",
            ] {
                let p = Path::new(&root).join(rel);
                if let Ok(bytes) = std::fs::read(&p) {
                    if bytes.len() > 32 {
                        return Some(bytes);
                    }
                }
            }
            let exe = format!(r"{}\WindowsTerminal.exe,0", root);
            return extract_icon_spec(&exe, size);
        }
    }
    None
}

pub fn extract_icon_spec(spec: &str, size: IconSize) -> Option<Vec<u8>> {
    let large = size != IconSize::Small;
    let cleaned = spec.trim().trim_matches('"');
    let (file_part, idx) = if let Some(comma) = cleaned.rfind(',') {
        let idx_str = cleaned[comma + 1..].trim();
        if let Ok(parsed) = idx_str.parse::<i32>() {
            (cleaned[..comma].trim().trim_matches('"'), parsed)
        } else {
            (cleaned, 0)
        }
    } else {
        (cleaned, 0)
    };

    let wide = to_wide_null(file_part);
    let mut h_large = HICON::default();
    let mut h_small = HICON::default();
    let count = unsafe {
        ExtractIconExW(
            PCWSTR(wide.as_ptr()),
            idx,
            if large { Some(&mut h_large) } else { None },
            if !large { Some(&mut h_small) } else { None },
            1,
        )
    };
    let hicon = if large { h_large } else { h_small };
    if count > 0 && !hicon.is_invalid() {
        let png = hicon_to_png(hicon);
        unsafe {
            let _ = DestroyIcon(hicon);
        }
        return png;
    }
    extract_path_icon(file_part, FILE_ATTRIBUTE_NORMAL, false, size)
}

fn extract_raw_hicon_for_window(target: &str) -> Option<HICON> {
    let _guard = shell_icon_lock().lock();
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let mut pidl: *mut windows::Win32::UI::Shell::Common::ITEMIDLIST = std::ptr::null_mut();

        let got_pidl = match target {
            "__home" => {
                let w = to_wide_null("shell:::{f874310e-b6b7-47dc-bc84-b9e6b38f5903}");
                SHParseDisplayName(PCWSTR(w.as_ptr()), None, &mut pidl, 0, None).is_ok()
            }
            "__gallery" => {
                let w = to_wide_null("shell:::{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}");
                SHParseDisplayName(PCWSTR(w.as_ptr()), None, &mut pidl, 0, None).is_ok()
            }
            "__thispc" => {
                let w = to_wide_null("shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}");
                SHParseDisplayName(PCWSTR(w.as_ptr()), None, &mut pidl, 0, None).is_ok()
            }
            "__recycle" => {
                let w = to_wide_null("shell:::{645FF040-5081-101B-9F08-00AA002F954E}");
                SHParseDisplayName(PCWSTR(w.as_ptr()), None, &mut pidl, 0, None).is_ok()
            }
            "__desktop" => SHGetKnownFolderIDList(&FOLDERID_Desktop, KF_FLAG_DEFAULT.0 as u32, None)
                .map(|p| { pidl = p; true })
                .unwrap_or(false),
            "__downloads" => SHGetKnownFolderIDList(&FOLDERID_Downloads, KF_FLAG_DEFAULT.0 as u32, None)
                .map(|p| { pidl = p; true })
                .unwrap_or(false),
            "__documents" => SHGetKnownFolderIDList(&FOLDERID_Documents, KF_FLAG_DEFAULT.0 as u32, None)
                .map(|p| { pidl = p; true })
                .unwrap_or(false),
            "__pictures" => SHGetKnownFolderIDList(&FOLDERID_Pictures, KF_FLAG_DEFAULT.0 as u32, None)
                .map(|p| { pidl = p; true })
                .unwrap_or(false),
            "__music" => SHGetKnownFolderIDList(&FOLDERID_Music, KF_FLAG_DEFAULT.0 as u32, None)
                .map(|p| { pidl = p; true })
                .unwrap_or(false),
            "__videos" => SHGetKnownFolderIDList(&FOLDERID_Videos, KF_FLAG_DEFAULT.0 as u32, None)
                .map(|p| { pidl = p; true })
                .unwrap_or(false),
            _ => {
                let w = to_wide_null(target);
                SHParseDisplayName(PCWSTR(w.as_ptr()), None, &mut pidl, 0, None).is_ok()
            }
        };

        if got_pidl && !pidl.is_null() {
            let mut shfi = SHFILEINFOW::default();
            let ok = SHGetFileInfoW(
                PCWSTR(pidl as *const u16),
                FILE_FLAGS_AND_ATTRIBUTES(0),
                Some(&mut shfi),
                std::mem::size_of::<SHFILEINFOW>() as u32,
                SHGFI_PIDL | SHGFI_ICON | SHGFI_SMALLICON,
            );
            CoTaskMemFree(Some(pidl as *const _));
            if ok != 0 && !shfi.hIcon.is_invalid() {
                return Some(shfi.hIcon);
            }
        }
    }
    None
}

fn prev_window_small_icons() -> &'static Mutex<std::collections::HashMap<isize, isize>> {
    static PREV: OnceLock<Mutex<std::collections::HashMap<isize, isize>>> = OnceLock::new();
    PREV.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn set_window_preview_icon(raw_hwnd: isize, target: &str) {
    if let Some(new_icon) = extract_raw_hicon_for_window(target) {
        unsafe {
            let hwnd = windows::Win32::Foundation::HWND(raw_hwnd as *mut std::ffi::c_void);
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                WPARAM(ICON_SMALL as usize),
                LPARAM(new_icon.0 as isize),
            );
            let mut map = prev_window_small_icons().lock();
            if let Some(old_raw) = map.insert(raw_hwnd, new_icon.0 as isize) {
                let old_h = HICON(old_raw as *mut std::ffi::c_void);
                if !old_h.is_invalid() && old_h != new_icon {
                    let _ = DestroyIcon(old_h);
                }
            }
        }
    }
}

pub fn cleanup_window_preview_icon(raw_hwnd: isize) {
    if raw_hwnd == 0 {
        return;
    }
    if let Some(old_raw) = prev_window_small_icons().lock().remove(&raw_hwnd) {
        let old_h = HICON(old_raw as *mut std::ffi::c_void);
        if !old_h.is_invalid() {
            unsafe {
                let _ = DestroyIcon(old_h);
            }
        }
    }
}

pub fn get_icon_png(target: &str, is_dir: bool, size: IconSize, thumb_px: i32) -> Option<Vec<u8>> {
    if size == IconSize::Thumb && !target.starts_with("__") {
        let px = thumb_px.clamp(64, 384);
        if let Some(png) = extract_shell_thumbnail(target, px) {
            return Some(png);
        }
        return get_icon_png(target, is_dir, IconSize::Jumbo, px);
    }

    if let Some(spec) = target.strip_prefix("__spec:") {
        return extract_icon_spec(spec, size);
    }

    if target.starts_with("__") {
        return match target {
            "__terminal" => {
                extract_windows_terminal_icon(size)
                    .or_else(|| extract_icon_spec(r"C:\Windows\System32\cmd.exe,0", size))
            }
            "__home" => extract_shell_parsing_name("shell:::{f874310e-b6b7-47dc-bc84-b9e6b38f5903}", size),
            "__gallery" => extract_shell_parsing_name("shell:::{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}", size)
                .or_else(|| extract_known_folder_icon(&FOLDERID_Pictures, size)),
            "__thispc" => extract_shell_parsing_name("shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", size),
            "__libraries" => extract_shell_parsing_name("shell:::{031E4825-7B94-4dc3-B131-E946B44C8DD5}", size),
            "__recycle" => extract_known_folder_icon(&FOLDERID_RecycleBinFolder, size)
                .or_else(|| extract_shell_parsing_name("shell:::{645FF040-5081-101B-9F08-00AA002F954E}", size)),
            "__desktop" => extract_known_folder_icon(&FOLDERID_Desktop, size),
            "__downloads" => extract_known_folder_icon(&FOLDERID_Downloads, size),
            "__documents" => extract_known_folder_icon(&FOLDERID_Documents, size),
            "__pictures" => extract_known_folder_icon(&FOLDERID_Pictures, size),
            "__music" => extract_known_folder_icon(&FOLDERID_Music, size),
            "__videos" => extract_known_folder_icon(&FOLDERID_Videos, size),
            "__pin" => extract_icon_spec(r"C:\Windows\System32\imageres.dll,-5100", size),
            "__folder" => extract_path_icon("folder", FILE_ATTRIBUTE_DIRECTORY, true, size),
            "__exe" => extract_path_icon("app.exe", FILE_ATTRIBUTE_NORMAL, true, size),
            _ => extract_path_icon("file", FILE_ATTRIBUTE_NORMAL, true, size),
        };
    }

    let ext = Path::new(target)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    let is_drive_root = target.len() <= 3 && target.as_bytes().get(1) == Some(&b':');
    let is_unique_icon = is_drive_root || matches!(ext.as_str(), "exe" | "lnk" | "ico" | "cur" | "ani" | "scr");

    if is_unique_icon || is_dir {
        extract_path_icon(
            target,
            if is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_NORMAL },
            false,
            size,
        )
    } else {
        let dummy = if ext.is_empty() {
            "file".to_string()
        } else {
            format!("file.{}", ext)
        };
        extract_path_icon(&dummy, FILE_ATTRIBUTE_NORMAL, true, size)
    }
}
