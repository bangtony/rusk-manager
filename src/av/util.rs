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
        // Unquoted: the earliest prefix ending in an executable extension.
        // ASCII-only lowercasing preserves exact UTF-8 byte offsets for slicing `cmd`.
        let lower = cmd.to_ascii_lowercase();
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
    if from.is_empty() {
        return s.to_string();
    }
    let needle: Vec<char> = from.chars().flat_map(|c| c.to_lowercase()).collect();
    if needle.is_empty() {
        return s.to_string();
    }
    let mut lowered: Vec<(char, usize, usize)> = Vec::with_capacity(s.len());
    for (byte_idx, ch) in s.char_indices() {
        let byte_end = byte_idx + ch.len_utf8();
        for lc in ch.to_lowercase() {
            lowered.push((lc, byte_idx, byte_end));
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut last_byte = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= lowered.len() {
        if lowered[i..i + needle.len()].iter().zip(&needle).all(|((c, _, _), n)| c == n) {
            let start_b = lowered[i].1;
            let end_b = lowered[i + needle.len() - 1].2;
            if start_b >= last_byte {
                out.push_str(&s[last_byte..start_b]);
                out.push_str(to);
                last_byte = end_b;
                i += needle.len();
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[last_byte..]);
    out
}

/// Cryptographically secure random bytes via CNG; never silently returns zeros.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut b = vec![0u8; n];
    unsafe {
        BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG).ok().map_err(|e| format!("RNG failed: {}", e.message()))?;
    }
    Ok(b)
}

/// Constant-time comparison for digests / MAC tags.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_HMAC_SHA256_ALG_HANDLE};
    let mut out = [0u8; 32];
    unsafe {
        BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, Some(key), data, &mut out).ok().map_err(|e| format!("HMAC failed: {}", e.message()))?;
    }
    Ok(out)
}

pub fn sha256_bytes(data: &[u8]) -> Result<String, String> {
    use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
    let mut out = [0u8; 32];
    unsafe {
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, data, &mut out).ok().map_err(|e| format!("SHA-256 failed: {}", e.message()))?;
    }
    Ok(hex_encode(&out))
}

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hex_str = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(hex_str, 16).ok()?);
    }
    Some(out)
}

const CACHE_MAGIC: &[u8; 8] = b"RUSKC2\0\0";

/// Seals a local cache blob with per-user DPAPI + purpose-bound entropy so casual tampering or
/// corruption is detected (never silently trusted).
pub fn seal_cache(purpose: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let entropy_bytes = format!("RuskManager-Cache-v2:{purpose}");
    let input = CRYPT_INTEGER_BLOB { cbData: plain.len() as u32, pbData: plain.as_ptr() as *mut u8 };
    let entropy = CRYPT_INTEGER_BLOB { cbData: entropy_bytes.len() as u32, pbData: entropy_bytes.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(&input, PCWSTR::null(), Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).map_err(|e| format!("DPAPI seal: {}", e.message()))?;
        let mut blob = Vec::with_capacity(CACHE_MAGIC.len() + out.cbData as usize);
        blob.extend_from_slice(CACHE_MAGIC);
        blob.extend_from_slice(std::slice::from_raw_parts(out.pbData, out.cbData as usize));
        let _ = LocalFree(HLOCAL(out.pbData as *mut core::ffi::c_void));
        Ok(blob)
    }
}

/// Opens a sealed local cache blob. Returns `Err(true)` if the file had the header but failed
/// authentication (tampered / corrupted), `Err(false)` if it is legacy / unsealed.
pub fn open_cache(purpose: &str, blob: &[u8]) -> Result<Vec<u8>, bool> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    if blob.len() <= CACHE_MAGIC.len() || &blob[..CACHE_MAGIC.len()] != CACHE_MAGIC {
        return Err(false);
    }
    let body = &blob[CACHE_MAGIC.len()..];
    let entropy_bytes = format!("RuskManager-Cache-v2:{purpose}");
    let input = CRYPT_INTEGER_BLOB { cbData: body.len() as u32, pbData: body.as_ptr() as *mut u8 };
    let entropy = CRYPT_INTEGER_BLOB { cbData: entropy_bytes.len() as u32, pbData: entropy_bytes.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        if CryptUnprotectData(&input, None, Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).is_err() {
            return Err(true);
        }
        let plain = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as *mut core::ffi::c_void));
        Ok(plain)
    }
}

/// True if `path` (or any existing component if `check_parents` is true) is a reparse point / symlink.
pub fn is_reparse_point(path: &std::path::Path, check_parents: bool) -> bool {
    use windows::Win32::Storage::FileSystem::{GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES};
    let check_one = |p: &std::path::Path| -> bool {
        let w = to_wide_null(&p.to_string_lossy());
        let attr = unsafe { GetFileAttributesW(PCWSTR(w.as_ptr())) };
        attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
    };
    if check_one(path) {
        return true;
    }
    if check_parents {
        let mut cur = path.parent();
        while let Some(p) = cur {
            if p.as_os_str().is_empty() || p.to_string_lossy().len() <= 3 {
                break;
            }
            if check_one(p) {
                return true;
            }
            cur = p.parent();
        }
    }
    false
}

/// Resolves the canonical final Win32 path of an open file handle (defeats symlink/junction aliasing).
pub fn final_path(h: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};
    let mut buf = vec![0u16; 1024];
    let n = unsafe { GetFinalPathNameByHandleW(h, &mut buf, FILE_NAME_NORMALIZED) };
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..n as usize]);
    Some(s.strip_prefix(r"\\?\UNC\").map(|r| format!(r"\\{r}")).or_else(|| s.strip_prefix(r"\\?\").map(String::from)).unwrap_or(s))
}

/// Absolute path to a built-in executable under System32 (never relies on PATH / CWD).
pub fn system_exe(rel: &str) -> String {
    format!(r"{}\{}", dirs().system32, rel)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_safe_replace_ci_and_command_target() {
        // 'İ' (U+0130, 2 UTF-8 bytes) lowercases to "i\u{307}" (3 UTF-8 bytes): old code panicked here.
        let s = r"C:\Users\İvan\Alice\file.txt";
        assert_eq!(replace_ci(s, "alice", "%USER%"), r"C:\Users\İvan\%USER%\file.txt");
        assert_eq!(replace_ci("İstanbul", "İSTANBUL", "OK"), "OK");
        let (exe, _) = command_target(r"C:\Users\İvan\App\tool.exe --flag");
        assert_eq!(exe, r"C:\Users\İvan\App\tool.exe");
    }

    #[test]
    fn cache_seal_and_tamper_detection() {
        let plain = br#"{"test":123}"#;
        let sealed = seal_cache("unit-test", plain).expect("seal_cache");
        assert_eq!(open_cache("unit-test", &sealed), Ok(plain.to_vec()));
        // Wrong purpose must fail authentication.
        assert_eq!(open_cache("other-purpose", &sealed), Err(true));
        // Flipping a byte in the DPAPI blob must fail authentication.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert_eq!(open_cache("unit-test", &tampered), Err(true));
        // Legacy plaintext is rejected as unsealed (Err(false)).
        assert_eq!(open_cache("unit-test", plain), Err(false));
    }

    #[test]
    fn crypto_helpers() {
        assert!(ct_eq(b"abcdef", b"abcdef"));
        assert!(!ct_eq(b"abcdef", b"abcdeg"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert_eq!(hex_decode("0a1bff"), Some(vec![0x0a, 0x1b, 0xff]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
        let h = sha256_bytes(b"hello").unwrap();
        assert_eq!(h, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    }
}
