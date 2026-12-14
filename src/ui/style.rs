//! Task Manager's dark palette (measured from Windows 11 Task Manager) and the Windows accent.

use std::cell::Cell;

use gpui::{div, prelude::*, px, rgb, Div, Hsla, Rgba};

pub const FONT: &str = "Segoe UI Variable Text";
pub const FONT_DISPLAY: &str = "Segoe UI Variable Display";
/// The process lists draw "Segoe UI" with ClearType (like File Explorer), not WinUI's grayscale text.
pub const FONT_LIST: &str = "Segoe UI";
pub const ICONS: &str = "Segoe Fluent Icons";

/// Below the 1 px window border line; the content pane's top border sits at y = 45 like native.
pub const TITLEBAR_H: f32 = 44.0;
pub const NAV_W: f32 = 241.0;
pub const NAV_W_COLLAPSED: f32 = 50.0;
pub const ROW_H: f32 = 28.0;

pub const BG_CHROME: u32 = 0x202020;
pub const BG: u32 = 0x191919;
pub const LINE: u32 = 0x2d2d2d;
pub const NAV_SELECTED: u32 = 0x2d2d2d;
pub const NAV_HOVER: u32 = 0x2a2a2a;
pub const TEXT: u32 = 0xffffff;
pub const TEXT2: u32 = 0xcdcdcd;
pub const TEXT_DISABLED: u32 = 0x7a7a7a;
pub const GRAPH_BORDER: u32 = 0x757575;
pub const GRAPH_GRID: u32 = 0x2c2c2c;
pub const ROW_HOVER: u32 = 0x262626;
pub const ROW_SELECTED: u32 = 0x2d2d2d;

thread_local! {
    static LIGHT: Cell<bool> = const { Cell::new(false) };
}

pub fn is_light() -> bool {
    LIGHT.with(|l| l.get())
}

pub fn set_light(on: bool) {
    LIGHT.with(|l| l.set(on));
}

/// Windows app mode (HKCU\...\Themes\Personalize, AppsUseLightTheme).
pub fn system_is_light() -> bool {
    use windows::core::w;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let mut v = 0u32;
    let mut size = 4u32;
    let ok = unsafe { RegGetValueW(HKEY_CURRENT_USER, w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"), w!("AppsUseLightTheme"), RRF_RT_REG_DWORD, None, Some(&mut v as *mut u32 as *mut _), Some(&mut size)) };
    ok.is_ok() && v == 1
}

/// The "theme" setting: "light", "dark" or (default) follow Windows.
pub fn resolve(setting: Option<&str>) -> bool {
    match setting {
        Some("light") => true,
        Some("dark") => false,
        _ => system_is_light(),
    }
}

/// Colors are written as their dark value; in light mode each maps to the Windows 11 light
/// Task Manager color (graph colors: Task Manager's light palette).
fn light_of(hex: u32) -> u32 {
    match hex {
        // surfaces
        0x202020 => 0xf3f3f3,
        0x191919 => 0xf9f9f9,
        0x2b2b2b => 0xfbfbfb,
        0x292929 => 0xffffff,
        0x262626 | 0x323232 | 0x383838 | 0x3c3c3c | 0x171717 => 0xf0f0f0,
        0x272727 => 0xefefef,
        0x2a2a2a => 0xededed,
        0x2d2d2d => 0xe9e9e9,
        0x373737 => 0xf5f5f5,
        // lines
        0x1d1d1d | 0x1f1f1f | 0x2c2c2c | 0x303030 | 0x353535 => 0xe5e5e5,
        0x222222 | 0x3a3a3a | 0x3e3e3e => 0xe0e0e0,
        0x3f3f3f => 0xececec,
        0x757575 => 0x9a9a9a,
        // scrollbar / check boxes
        0x959595 | 0x8e8e8e | 0x9f9f9f | 0x9e9e9e => 0x8a8a8a,
        0xb5b5b5 => 0x707070,
        0x4c4c4c => 0xcccccc,
        // text
        0xffffff | 0xf0f0f0 | 0xe0e0e0 => 0x1a1a1a,
        0xcfcfcf | 0xcdcdcd | 0xd0d0d0 | 0xc8c8c8 | 0xd6d6d6 => 0x5f5f5f,
        0xa0a0a0 | 0xa8a8a8 | 0x848484 | 0x6e6e6e | 0x7a7a7a => 0x9a9a9a,
        0x000000 => 0xffffff,
        // status
        0x6ccb5f => 0x0f7b0f,
        0xe0c000 => 0x9d5d00,
        // graphs (stroke, fill): CPU, Memory, Disk, Network, GPU, kernel time, legends
        0x38b4de => 0x117dbb,
        0x0f313b => 0xf1f6fa,
        0x5c9efa => 0x8b12ae,
        0x0f1d34 => 0xf4f2f4,
        0x84c718 => 0x4da60c,
        0x1a2806 => 0xeff7e7,
        0xf5628e => 0xa74f01,
        0x430f22 => 0xfcf3eb,
        0xde68f2 => 0x6f2da8,
        0x410f46 => 0xf3edf8,
        0x1f7fa3 => 0x0b5a87,
        0x16495b => 0xdceaf3,
        0x218b8b => 0x4da60c,
        0xef8ccb => 0xa74f01,
        other => other,
    }
}

thread_local! {
    static ACCENT: Cell<[u32; 8]> = const { Cell::new([0xe6cef0, 0xba9cd4, 0x8963b8, 0x744da9, 0x654199, 0x402775, 0x1f0e54, 0xef6950]) };
}

/// Windows accent palette (Light3, Light2, Light1, Base, Dark1, Dark2, Dark3).
pub fn load_accent() {
    use windows::core::w;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_BINARY};
    let mut buf = [0u8; 32];
    let mut size = 32u32;
    let ok = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent"), w!("AccentPalette"), RRF_RT_REG_BINARY, None, Some(buf.as_mut_ptr() as *mut _), Some(&mut size))
    };
    if ok.is_ok() && size >= 28 {
        let mut p = [0u32; 8];
        for (i, c) in p.iter_mut().enumerate() {
            *c = ((buf[i * 4] as u32) << 16) | ((buf[i * 4 + 1] as u32) << 8) | buf[i * 4 + 2] as u32;
        }
        ACCENT.with(|a| a.set(p));
    }
}

pub fn accent(i: usize) -> u32 {
    ACCENT.with(|a| a.get()[i])
}

/// Selection pill / links / check boxes: AccentLight2 on dark, AccentDark1 on light.
pub fn accent_light() -> Rgba {
    rgb(if is_light() { accent(4) } else { accent(1) })
}

pub fn c(hex: u32) -> Rgba {
    rgb(if is_light() { light_of(hex) } else { hex })
}

/// A translucent white veil on dark, the matching black veil on light (hover fills).
pub fn veil(alpha: u32) -> Rgba {
    gpui::rgba(if is_light() { (alpha * 6 / 10).max(1) } else { 0xffffff00 | alpha })
}

pub fn mix(a: u32, b: u32, t: f32) -> u32 {
    let ch = |s: u32| {
        let x = ((a >> s) & 0xff) as f32;
        let y = ((b >> s) & 0xff) as f32;
        ((x + (y - x) * t).round().clamp(0.0, 255.0) as u32) << s
    };
    ch(16) | ch(8) | ch(0)
}

/// Heat map cell: AccentDark2 over the background, stronger with load (Task Manager levels).
pub fn heat(level: f32) -> Rgba {
    let a = if level < 0.01 {
        0.3
    } else if level < 0.05 {
        0.7
    } else if level < 0.25 {
        0.85
    } else {
        1.0
    };
    if is_light() {
        rgb(mix(0xf9f9f9, accent(2), a * 0.45))
    } else {
        rgb(mix(BG, accent(5), a))
    }
}

/// A Segoe Fluent Icons glyph.
pub fn glyph(code: u32, size: f32, color: impl Into<Hsla>) -> Div {
    div()
        .font_family(ICONS)
        .text_size(px(size))
        .line_height(px(size))
        .text_color(color.into())
        .flex_none()
        .child(char::from_u32(code).unwrap_or(' ').to_string())
}

pub mod g {
    pub const MENU: u32 = 0xE700;
    pub const SEARCH: u32 = 0xE721;
    pub const MORE: u32 = 0xE712;
    pub const SETTINGS: u32 = 0xE713;
    pub const PROCESSES: u32 = 0xECAA;
    pub const PERFORMANCE: u32 = 0xE9D9;
    pub const HISTORY: u32 = 0xE81C;
    pub const STARTUP: u32 = 0xEC4A;
    pub const USERS: u32 = 0xE716;
    pub const USER: u32 = 0xE77B;
    pub const DETAILS: u32 = 0xE8FD;
    pub const SERVICES: u32 = 0xEA86;
    pub const RUN_TASK: u32 = 0xF7ED;
    pub const END_TASK: u32 = 0xE733;
    pub const LEAF: u32 = 0xEC0A;
    pub const CHEVRON_RIGHT: u32 = 0xE970;
    pub const CHEVRON_DOWN: u32 = 0xE96E;
    pub const SORT_UP: u32 = 0xE96D;
    pub const SORT_DOWN: u32 = 0xE96E;
    pub const PAUSE: u32 = 0xEDB4;
    pub const CHECK: u32 = 0xE73E;
    pub const PROPERTIES: u32 = 0xE90F;
    pub const DISCONNECT: u32 = 0xE8F8;
    pub const MANAGE_USERS: u32 = 0xEF58;
}

/// Human-readable sizes like Task Manager ("2,678.8 MB", "11.7 GB").
pub fn mb(bytes: u64) -> String {
    group_decimal(bytes as f64 / 1024.0 / 1024.0, 1) + " MB"
}

pub fn gb(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / 1024.0 / 1024.0 / 1024.0)
}

pub fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB", b / 1024.0 / 1024.0 / 1024.0)
    } else if b >= 1024.0 * 1024.0 {
        format!("{:.0} MB", b / 1024.0 / 1024.0)
    } else {
        format!("{:.0} KB", b / 1024.0)
    }
}

pub fn group_decimal(v: f64, decimals: usize) -> String {
    let s = format!("{:.*}", decimals, v);
    let (int, frac) = s.split_once('.').map(|(a, b)| (a.to_string(), format!(".{b}"))).unwrap_or((s.clone(), String::new()));
    let mut out = String::new();
    for (i, ch) in int.chars().enumerate() {
        if i > 0 && (int.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out + &frac
}

/// Bits per second: "56.0 Kbps", "3.6 Mbps", "0 Kbps".
pub fn bps(v: f64) -> String {
    if v >= 1e9 {
        format!("{:.1} Gbps", v / 1e9)
    } else if v >= 1e6 {
        format!("{:.1} Mbps", v / 1e6)
    } else if v >= 1e3 {
        format!("{:.1} Kbps", v / 1e3)
    } else {
        "0 Kbps".into()
    }
}

/// Bytes per second: "36.5 KB/s", "1.2 MB/s".
pub fn bytes_rate(v: f64) -> String {
    if v >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB/s", v / 1024.0 / 1024.0 / 1024.0)
    } else if v >= 1024.0 * 1024.0 {
        format!("{:.1} MB/s", v / 1024.0 / 1024.0)
    } else if v >= 1024.0 {
        format!("{:.1} KB/s", v / 1024.0)
    } else {
        "0 KB/s".into()
    }
}

/// An explicit value per theme where one dark color has several roles.
pub fn pick(dark: u32, light: u32) -> Rgba {
    rgb(if is_light() { light } else { dark })
}
