use std::ffi::c_void;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, HWND};
use windows::Win32::Graphics::Dwm::{
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryA};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_BINARY,
    REG_DWORD, REG_VALUE_TYPE,
};
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::WindowsAndMessaging::{
    LoadImageW, SendMessageW, ICON_BIG, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, WM_SETICON,
};
use windows::Win32::Foundation::{LPARAM, WPARAM};

use super::fs::to_wide_null;

#[derive(Debug, Clone, Copy)]
pub struct WindowsAccentPalette {
    pub base: (u8, u8, u8),
    pub light: (u8, u8, u8),
    pub dark: (u8, u8, u8),
}

pub fn get_windows_accent_palette() -> WindowsAccentPalette {
    unsafe {
        let acc_key = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent");
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(acc_key.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) == ERROR_SUCCESS
        {
            let val_name = to_wide_null("AccentPalette");
            let mut buf = [0u8; 32];
            let mut size = buf.len() as u32;
            let mut kind = REG_VALUE_TYPE::default();
            let ok = RegQueryValueExW(
                hkey,
                PCWSTR(val_name.as_ptr()),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            );
            let _ = RegCloseKey(hkey);
            if ok == ERROR_SUCCESS && kind == REG_BINARY && size >= 16 {
                let light = (buf[4], buf[5], buf[6]);
                let base = (buf[12], buf[13], buf[14]);
                let dark = (buf[16], buf[17], buf[18]);
                return WindowsAccentPalette { base, light, dark };
            }
        }

        let subkey = to_wide_null(r"Software\Microsoft\Windows\DWM");
        let mut hkey2 = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey2,
        ) == ERROR_SUCCESS
        {
            let val_name = to_wide_null("AccentColor");
            let mut val: u32 = 0;
            let mut size = std::mem::size_of::<u32>() as u32;
            let mut kind = REG_VALUE_TYPE::default();
            let ok = RegQueryValueExW(
                hkey2,
                PCWSTR(val_name.as_ptr()),
                None,
                Some(&mut kind),
                Some(&mut val as *mut u32 as *mut u8),
                Some(&mut size),
            );
            let _ = RegCloseKey(hkey2);
            if ok == ERROR_SUCCESS && kind == REG_DWORD {
                let r = (val & 0xFF) as u8;
                let g = ((val >> 8) & 0xFF) as u8;
                let b = ((val >> 16) & 0xFF) as u8;
                let lighten = |c: u8| -> u8 { (c as f32 + (255.0 - c as f32) * 0.42).min(255.0) as u8 };
                let darken = |c: u8| -> u8 { (c as f32 * 0.8) as u8 };
                return WindowsAccentPalette {
                    base: (r, g, b),
                    light: (lighten(r), lighten(g), lighten(b)),
                    dark: (darken(r), darken(g), darken(b)),
                };
            }
        }
    }
    WindowsAccentPalette {
        base: (0x00, 0x78, 0xD4),
        light: (0x60, 0xCD, 0xFF),
        dark: (0x00, 0x5F, 0xB8),
    }
}

/// Native popup menus (Shell context menus) follow the app mode: 2 = force dark, 3 = force light.
pub fn set_menu_theme(dark: bool) {
    unsafe {
        if let Ok(hux) = LoadLibraryA(PCSTR(b"uxtheme.dll\0".as_ptr())) {
            if let Some(f) = GetProcAddress(hux, PCSTR(135usize as *const u8)) {
                let set_mode: extern "system" fn(i32) -> i32 = std::mem::transmute(f);
                set_mode(if dark { 2 } else { 3 });
            }
            if let Some(f) = GetProcAddress(hux, PCSTR(136usize as *const u8)) {
                let flush: extern "system" fn() = std::mem::transmute(f);
                flush();
            }
        }
    }
}

/// Dark or light DWM frame (border, Snap preview) for one window.
pub fn set_window_dark(raw_hwnd: isize, dark: bool) {
    let hwnd = HWND(raw_hwnd as *mut c_void);
    let value: i32 = dark as i32;
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &value as *const i32 as *const c_void, std::mem::size_of::<i32>() as u32);
    }
}

pub fn apply_win11_effects(raw_hwnd: isize, dark_mode: bool) {
    set_menu_theme(dark_mode);
    let hwnd = HWND(raw_hwnd as *mut c_void);
    unsafe {
        let dark: i32 = dark_mode as i32;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const i32 as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );

        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner as *const _ as *const c_void,
            std::mem::size_of_val(&corner) as u32,
        );

        let margins = MARGINS {
            cxLeftWidth: 0,
            cxRightWidth: 0,
            cyTopHeight: 1,
            cyBottomHeight: 0,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);

        if let Ok(hmod) = GetModuleHandleW(None) {
            if let Ok(hicon) = LoadImageW(
                hmod,
                PCWSTR(32512usize as *const u16),
                IMAGE_ICON,
                0,
                0,
                LR_DEFAULTSIZE | LR_SHARED,
            ) {
                if !hicon.is_invalid() {
                    SendMessageW(
                        hwnd,
                        WM_SETICON,
                        WPARAM(ICON_BIG as usize),
                        LPARAM(hicon.0 as isize),
                    );
                }
            }
        }
    }
}
