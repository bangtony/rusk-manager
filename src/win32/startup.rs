//! Startup apps, as Task Manager lists them: `Run` keys and Startup folders, enabled/disabled
//! through the same `Explorer\StartupApproved` values Windows uses.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
    KEY_WOW64_64KEY, KEY_WRITE, REG_BINARY, REG_OPTION_NON_VOLATILE, REG_VALUE_TYPE,
};

use super::fs::{from_wide, to_wide_null};

const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

#[derive(Clone, Debug)]
pub struct StartupItem {
    pub name: String,
    pub publisher: String,
    pub enabled: bool,
    /// Executable (or shortcut) used for the icon and the publisher.
    pub target: String,
    /// Where it is approved: (root is HKLM, StartupApproved subkey, value name).
    approved: (bool, &'static str, String),
}

fn open(root: HKEY, path: &str, write: bool) -> Option<HKEY> {
    let p = to_wide_null(path);
    let mut key = HKEY::default();
    unsafe {
        if write {
            (RegCreateKeyExW(root, PCWSTR(p.as_ptr()), 0, PCWSTR::null(), REG_OPTION_NON_VOLATILE, KEY_WRITE | KEY_WOW64_64KEY, None, &mut key, None) == ERROR_SUCCESS).then_some(key)
        } else {
            (RegOpenKeyExW(root, PCWSTR(p.as_ptr()), 0, KEY_READ | KEY_WOW64_64KEY, &mut key) == ERROR_SUCCESS).then_some(key)
        }
    }
}

/// (name, data bytes, type) of every value under a key.
fn values(root: HKEY, path: &str) -> Vec<(String, Vec<u8>, u32)> {
    let mut out = Vec::new();
    let Some(key) = open(root, path, false) else { return out };
    unsafe {
        for i in 0.. {
            let mut name = vec![0u16; 512];
            let mut name_len = name.len() as u32;
            let mut data = vec![0u8; 4096];
            let mut data_len = data.len() as u32;
            let mut kind = 0u32;
            let r = RegEnumValueW(key, i, PWSTR(name.as_mut_ptr()), &mut name_len, None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut data_len));
            if r != ERROR_SUCCESS {
                break;
            }
            data.truncate(data_len as usize);
            out.push((String::from_utf16_lossy(&name[..name_len as usize]), data, kind));
        }
        let _ = RegCloseKey(key);
    }
    out
}

fn approved_state(hklm: bool, sub: &str, name: &str) -> bool {
    let root = if hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let Some(key) = open(root, &format!(r"{APPROVED}\{sub}"), false) else { return true };
    let n = to_wide_null(name);
    let mut data = [0u8; 12];
    let mut len = data.len() as u32;
    let mut kind = REG_VALUE_TYPE::default();
    let r = unsafe { RegQueryValueExW(key, PCWSTR(n.as_ptr()), None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut len)) };
    unsafe {
        let _ = RegCloseKey(key);
    }
    // Odd first byte (0x01 / 0x03 / 0x07) = disabled.
    r != ERROR_SUCCESS || data[0] & 1 == 0
}

fn utf16_bytes(data: &[u8]) -> String {
    let words: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    from_wide(&words)
}

/// The executable in a command line ("\"C:\a b\x.exe\" -x" / "C:\x.exe /y"), with env vars expanded.
fn command_target(cmd: &str) -> String {
    let cmd = expand(cmd.trim());
    if let Some(rest) = cmd.strip_prefix('"') {
        return rest.split('"').next().unwrap_or_default().to_string();
    }
    let lower = cmd.to_ascii_lowercase();
    if let Some(i) = lower.find(".exe") {
        return cmd[..i + 4].to_string();
    }
    cmd.split_whitespace().next().unwrap_or_default().to_string()
}

fn expand(s: &str) -> String {
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    if !s.contains('%') {
        return s.to_string();
    }
    let w = to_wide_null(s);
    let mut buf = vec![0u16; 2048];
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(w.as_ptr()), Some(&mut buf)) };
    if n == 0 {
        s.to_string()
    } else {
        from_wide(&buf)
    }
}

/// Task Manager names `Run` entries by their executable's file name ("Lightshot.exe").
fn display_name(target: &str, fallback: &str) -> (String, String) {
    let (_, company) = super::procinfo::version_strings(target);
    let file = std::path::Path::new(target).file_name().map(|f| f.to_string_lossy().to_string()).filter(|f| !f.is_empty()).unwrap_or_else(|| fallback.to_string());
    (file, company)
}

pub fn items() -> Vec<StartupItem> {
    let mut out = Vec::new();
    let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let sources: [(bool, &str, &'static str); 3] = [(false, run, "Run"), (true, run, "Run"), (true, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32")];
    for (hklm, path, sub) in sources {
        let root = if hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
        for (name, data, kind) in values(root, path) {
            if kind != 1 && kind != 2 {
                continue; // REG_SZ / REG_EXPAND_SZ
            }
            let target = command_target(&utf16_bytes(&data));
            let (title, publisher) = display_name(&target, &name);
            out.push(StartupItem { name: title, publisher, enabled: approved_state(hklm, sub, &name), target, approved: (hklm, sub, name) });
        }
    }
    let folders = [(false, std::env::var("APPDATA").map(|a| format!(r"{a}\Microsoft\Windows\Start Menu\Programs\Startup")).unwrap_or_default()), (true, std::env::var("ProgramData").map(|a| format!(r"{a}\Microsoft\Windows\Start Menu\Programs\Startup")).unwrap_or_default())];
    for (hklm, dir) in folders {
        let Ok(read) = std::fs::read_dir(&dir) else { continue };
        for e in read.flatten() {
            let file = e.file_name().to_string_lossy().to_string();
            if file.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = e.path().to_string_lossy().to_string();
            let stem = std::path::Path::new(&file).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or(file.clone());
            out.push(StartupItem { name: stem, publisher: String::new(), enabled: approved_state(hklm, "StartupFolder", &file), target: path, approved: (hklm, "StartupFolder", file) });
        }
    }
    out
}

/// Turns a startup item on or off (HKLM items need administrator rights).
pub fn set_enabled(item: &StartupItem, on: bool) -> bool {
    let (hklm, sub, name) = &item.approved;
    let root = if *hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let Some(key) = open(root, &format!(r"{APPROVED}\{sub}"), true) else { return false };
    let mut data = [0u8; 12];
    data[0] = if on { 0x02 } else { 0x03 };
    if !on {
        let ft = unsafe { windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime() };
        data[4..8].copy_from_slice(&ft.dwLowDateTime.to_le_bytes());
        data[8..12].copy_from_slice(&ft.dwHighDateTime.to_le_bytes());
    }
    let n = to_wide_null(name);
    let ok = unsafe { RegSetValueExW(key, PCWSTR(n.as_ptr()), 0, REG_BINARY, Some(&data)) } == ERROR_SUCCESS;
    unsafe {
        let _ = RegCloseKey(key);
    }
    ok
}

/// "Last BIOS time" in seconds (firmware POST time recorded at boot).
pub fn last_bios_seconds() -> Option<f32> {
    super::hw::reg_dword(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "FwPOSTTime").map(|ms| ms as f32 / 1000.0)
}
