//! Shared helpers: time, known locations, registry reading, streaming SHA-256, command lines.

use std::sync::OnceLock;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_QWORD, REG_SZ, REG_VALUE_TYPE,
};

use crate::win32::fs::to_wide_null;

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Local "YYYY-MM-DD HH:MM:SS" for a Unix time in ms.
pub fn fmt_time(ms: i64) -> String {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    if ms <= 0 {
        return "—".into();
    }
    let ft100 = (ms as u64) * 10_000 + 116_444_736_000_000_000;
    let ft = FILETIME { dwLowDateTime: ft100 as u32, dwHighDateTime: (ft100 >> 32) as u32 };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    unsafe {
        if FileTimeToSystemTime(&ft, &mut utc).is_err() || SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).is_err() {
            return "—".into();
        }
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond)
}

/// FILETIME (100 ns since 1601) → Unix ms.
pub fn filetime_ms(ft: i64) -> i64 {
    if ft <= 116_444_736_000_000_000 {
        return 0;
    }
    (ft - 116_444_736_000_000_000) / 10_000
}

pub struct Dirs {
    pub windows: String,
    pub system32: String,
    pub syswow64: String,
    pub program_files: Vec<String>,
    pub program_data: String,
    pub users: String,
    pub public: String,
    pub system_drive: String,
}

fn env_lower(k: &str) -> String {
    std::env::var(k).unwrap_or_default().to_lowercase().trim_end_matches('\\').to_string()
}

pub fn dirs() -> &'static Dirs {
    static D: OnceLock<Dirs> = OnceLock::new();
    D.get_or_init(|| {
        let windows = {
            let w = env_lower("SystemRoot");
            if w.is_empty() { r"c:\windows".to_string() } else { w }
        };
        let system_drive = windows.get(..2).unwrap_or("c:").to_string();
        let mut program_files: Vec<String> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().map(|k| env_lower(k)).filter(|s| !s.is_empty()).collect();
        program_files.dedup();
        let public = {
            let p = env_lower("PUBLIC");
            if p.is_empty() { format!(r"{system_drive}\users\public") } else { p }
        };
        Dirs {
            system32: format!(r"{windows}\system32"),
            syswow64: format!(r"{windows}\syswow64"),
            program_data: {
                let p = env_lower("ProgramData");
                if p.is_empty() { format!(r"{system_drive}\programdata") } else { p }
            },
            users: format!(r"{system_drive}\users"),
            public,
            program_files,
            windows,
            system_drive,
        }
    })
}

pub fn parent_dir(path: &str) -> &str {
    path.rfind('\\').map(|i| &path[..i]).unwrap_or("")
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn under(path: &str, dir: &str) -> bool {
    !dir.is_empty() && path.len() > dir.len() && path.starts_with(dir) && path.as_bytes()[dir.len()] == b'\\'
}

/// Where a (lowercase) path sits, when that place is writable by ordinary users and popular
/// with malware. The kinds are ordered by how unusual they are for real programs.
pub fn risky_location(p: &str) -> Option<&'static str> {
    let d = dirs();
    if p.contains(r"\$recycle.bin\") {
        return Some("the Recycle Bin");
    }
    if p.contains(r"\appdata\local\temp\") || under(p, &format!(r"{}\temp", d.windows)) || p.contains(r"\local settings\temp\") {
        return Some("a temporary folder");
    }
    if under(p, &d.public) {
        return Some(r"C:\Users\Public");
    }
    if parent_dir(p) == d.program_data {
        return Some("the root of ProgramData");
    }
    if p.contains(r"\appdata\roaming\") && parent_dir(p).ends_with(r"\appdata\roaming") {
        return Some(r"the root of AppData\Roaming");
    }
    if parent_dir(p).len() == 2 && parent_dir(p).ends_with(':') {
        return Some("the root of a drive");
    }
    if under(p, &format!(r"{}\perflogs", d.system_drive)) {
        return Some(r"C:\PerfLogs");
    }
    None
}

/// Folders that ordinary users can write to (not Program Files / Windows).
pub fn user_writable(p: &str) -> bool {
    let d = dirs();
    if p.is_empty() || under(p, &d.windows) && !under(p, &format!(r"{}\temp", d.windows)) {
        return false;
    }
    if d.program_files.iter().any(|pf| under(p, pf)) {
        return false;
    }
    under(p, &d.users) || under(p, &d.program_data) || risky_location(p).is_some()
}

pub fn in_windows(p: &str) -> bool {
    under(p, &dirs().windows)
}

// ---------------------------------------------------------------- registry

pub struct Key(pub HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// `view`: 0 = default, 64 = 64-bit view, 32 = WOW6432 view.
pub fn open_key(root: HKEY, path: &str, view: u32) -> Option<Key> {
    let w = to_wide_null(path);
    let mut h = HKEY::default();
    let access = KEY_READ
        | match view {
            64 => KEY_WOW64_64KEY,
            32 => KEY_WOW64_32KEY,
            _ => Default::default(),
        };
    let r = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), 0, access, &mut h) };
    (r == ERROR_SUCCESS).then_some(Key(h))
}

/// Registry data as text (REG_SZ / EXPAND_SZ / MULTI_SZ joined with "; ", numbers in decimal).
fn data_text(kind: REG_VALUE_TYPE, data: &[u8]) -> String {
    match kind {
        REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => {
            let wide: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let parts: Vec<String> = wide.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect();
            parts.join("; ")
        }
        REG_DWORD if data.len() >= 4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string(),
        REG_QWORD if data.len() >= 8 => u64::from_le_bytes(data[..8].try_into().unwrap_or_default()).to_string(),
        _ => String::new(),
    }
}

pub fn values(key: &Key) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for i in 0..4096u32 {
        let mut name = vec![0u16; 16384];
        let mut name_len = name.len() as u32;
        let mut kind = 0u32;
        let mut data = vec![0u8; 65536];
        let mut data_len = data.len() as u32;
        let r = unsafe { RegEnumValueW(key.0, i, PWSTR(name.as_mut_ptr()), &mut name_len, None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut data_len)) };
        if r != ERROR_SUCCESS {
            break;
        }
        let n = String::from_utf16_lossy(&name[..name_len as usize]);
        out.push((n, data_text(REG_VALUE_TYPE(kind), &data[..data_len as usize])));
    }
    out
}

pub fn subkeys(key: &Key) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..100_000u32 {
        let mut name = vec![0u16; 512];
        let mut len = name.len() as u32;
        let r = unsafe { RegEnumKeyExW(key.0, i, PWSTR(name.as_mut_ptr()), &mut len, None, PWSTR::null(), None, None) };
        if r != ERROR_SUCCESS {
            break;
        }
        out.push(String::from_utf16_lossy(&name[..len as usize]));
    }
    out
}

pub fn value(key: &Key, name: &str) -> Option<String> {
    let w = to_wide_null(name);
    let mut kind = REG_VALUE_TYPE::default();
    let mut data = vec![0u8; 65536];
    let mut len = data.len() as u32;
    let r = unsafe { RegQueryValueExW(key.0, PCWSTR(w.as_ptr()), None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut len)) };
    (r == ERROR_SUCCESS).then(|| data_text(kind, &data[..len as usize]))
}

pub fn reg(root: HKEY, path: &str, name: &str) -> Option<String> {
    value(&open_key(root, path, 64)?, name)
}

pub fn expand_env(s: &str) -> String {
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    if !s.contains('%') {
        return s.to_string();
    }
    let w = to_wide_null(s);
    let mut buf = vec![0u16; 4096];
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(w.as_ptr()), Some(&mut buf)) };
    if n == 0 || n as usize > buf.len() {
        return s.to_string();
    }
    crate::win32::fs::from_wide(&buf)
}

/// The executable a command line starts (quoted or not, with spaces), `\SystemRoot\`, `\??\` and
/// environment variables resolved; for rundll32 / regsvr32 the DLL it loads is returned too.
pub fn command_target(cmd: &str) -> (String, Option<String>) {
    let cmd = expand_env(cmd.trim());
    let d = dirs();
    let normalize = |p: &str| -> String {
        let mut p = p.trim().trim_matches('"').to_string();
        let lower = p.to_lowercase();
        if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
            p = format!(r"{}\{}", d.windows, rest);
        } else if lower.starts_with(r"\??\") || lower.starts_with(r"\\?\") {
            p = p[4..].to_string();
        } else if lower.starts_with(r"system32\") {
            p = format!(r"{}\{}", d.windows, p);
        }
        p
    };
    let (exe, rest) = if let Some(stripped) = cmd.strip_prefix('"') {
        match stripped.find('"') {
            Some(i) => (stripped[..i].to_string(), stripped[i + 1..].to_string()),
            None => (stripped.to_string(), String::new()),
        }
    } else {
        // Unquoted: the longest prefix ending in an executable extension.
        let lower = cmd.to_lowercase();
        let mut cut = None;
        for ext in [".exe", ".com", ".bat", ".cmd", ".scr", ".pif", ".dll", ".vbs", ".js", ".ps1", ".lnk", ".hta", ".cpl", ".msi", ".sys"] {
            let mut from = 0;
            while let Some(i) = lower[from..].find(ext) {
                let end = from + i + ext.len();
                if end == lower.len() || lower.as_bytes()[end] == b' ' || lower.as_bytes()[end] == b',' {
                    cut = Some(cut.map_or(end, |c: usize| c.min(end)));
                    break;
                }
                from = end;
            }
        }
        match cut {
            Some(end) => (cmd[..end].to_string(), cmd[end..].to_string()),
            None => match cmd.split_once(' ') {
                Some((a, b)) => (a.to_string(), b.to_string()),
                None => (cmd.clone(), String::new()),
            },
        }
    };
    let mut exe = normalize(&exe);
    if !exe.contains('\\') && !exe.is_empty() {
        // A bare name: System32 like the shell would find it.
        let with_ext = if exe.contains('.') { exe.clone() } else { format!("{exe}.exe") };
        let candidate = format!(r"{}\{}", d.system32, with_ext);
        if std::path::Path::new(&candidate).exists() {
            exe = candidate;
        }
    }
    let name = file_name(&exe).to_lowercase();
    let secondary = if name == "rundll32.exe" || name == "regsvr32.exe" {
        let arg = rest.trim();
        let arg = arg.split(|c| c == ',').next().unwrap_or("");
        let parts: Vec<&str> = if arg.starts_with('"') { vec![arg] } else { arg.split_whitespace().filter(|a| !a.starts_with('/') && !a.starts_with('-')).collect() };
        parts.first().map(|p| normalize(p)).filter(|p| !p.is_empty())
    } else {
        None
    };
    (exe, secondary)
}

// ---------------------------------------------------------------- files

/// Size and last write time (Unix ms).
pub fn file_meta(path: &str) -> Option<(u64, i64)> {
    let m = std::fs::metadata(path).ok()?;
    let mtime = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
    Some((m.len(), mtime))
}

/// Streaming SHA-256 (BCrypt), at most `max` bytes (None when the file is bigger, unreadable or
/// changed while it was read).
pub fn sha256(path: &str, max: u64) -> Result<String, String> {
    use std::io::Read;
    use windows::Win32::Security::Cryptography::{BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData, BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE};
    let before = file_meta(path).ok_or("The file can't be read")?;
    if before.0 > max {
        return Err(format!("Larger than the {} MB limit", max / 1024 / 1024));
    }
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut h = BCRYPT_HASH_HANDLE::default();
    unsafe {
        if BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut h, None, None, 0).is_err() {
            return Err("BCrypt is unavailable".into());
        }
    }
    let mut buf = vec![0u8; 1 << 20];
    let result = loop {
        match f.read(&mut buf) {
            Ok(0) => {
                let mut out = [0u8; 32];
                let ok = unsafe { BCryptFinishHash(h, &mut out, 0).is_ok() };
                break if ok { Ok(out.iter().map(|b| format!("{b:02x}")).collect::<String>()) } else { Err("Hash failed".into()) };
            }
            Ok(n) => unsafe {
                if BCryptHashData(h, &buf[..n], 0).is_err() {
                    break Err("Hash failed".into());
                }
            },
            Err(e) => break Err(e.to_string()),
        }
    };
    unsafe {
        let _ = BCryptDestroyHash(h);
    }
    if result.is_ok() && file_meta(path) != Some(before) {
        return Err("The file changed while it was read (unstable)".into());
    }
    result
}

/// The first `n` bytes of a file.
pub fn head(path: &str, n: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(_) => return None,
        }
    }
    buf.truncate(got);
    Some(buf)
}

/// Shell known folder path (e.g. FOLDERID_Startup).
pub fn known_folder(id: &windows::core::GUID) -> Option<String> {
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        windows::Win32::System::Com::CoTaskMemFree(Some(p.0 as *const _));
        s
    }
}

/// Replaces the user's profile folder and name in text that leaves the PC (reports).
pub fn redact(s: &str) -> String {
    let mut out = s.to_string();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.is_empty() {
            out = replace_ci(&out, &profile, "%USERPROFILE%");
        }
    }
    if let Ok(user) = std::env::var("USERNAME") {
        if user.len() > 2 {
            out = replace_ci(&out, &user, "%USERNAME%");
        }
    }
    out
}

fn replace_ci(s: &str, from: &str, to: &str) -> String {
    let lower = s.to_lowercase();
    let from_l = from.to_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while let Some(j) = lower[i..].find(&from_l) {
        out.push_str(&s[i..i + j]);
        out.push_str(to);
        i += j + from_l.len();
    }
    out.push_str(&s[i..]);
    out
}

/// Data directory of Rusk Manager (%LOCALAPPDATA%\Rusk Manager[_instance]).
pub fn data_dir() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let d = base.join(format!("Rusk Manager{}", crate::win32::instance::instance_suffix()));
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn is_admin() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut e = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenElevation, Some(&mut e as *mut _ as *mut _), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len).is_ok();
        let _ = CloseHandle(token);
        ok && e.TokenIsElevated != 0
    }
}
