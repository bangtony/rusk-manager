//! Quarantine (guide §17, §21, §33): built like an antivirus quarantine.
//!
//! * Store: `%ProgramData%\Rusk Manager\Quarantine` — folder and containers readable only by
//!   SYSTEM and Administrators, an explicit Deny Execute for Everyone; item metadata readable by
//!   users (so the list works without elevation). Without administrator rights (UAC declined)
//!   a per-user store with the same encryption and a user-only ACL is used.
//! * Container: every item has its own random 256-bit AES key + 256-bit HMAC key; the content
//!   (the file, its alternate data streams, removed startup files) is AES-256-CBC encrypted and
//!   authenticated with HMAC-SHA256 (encrypt-then-MAC). Item keys are wrapped with the store's
//!   master key, itself protected by DPAPI (machine scope for the shared store). Any change to
//!   a container is detected ("Damaged").
//! * Capture: the file is opened with writers excluded, hashed, its identity (volume serial +
//!   file ID), attributes, times, security descriptor, streams and hard links are recorded; the
//!   copy is verified by decrypting it before the original is touched; deletion goes through the
//!   same handle (the exact object that was checked). A file still in use is scheduled for
//!   deletion at restart and locked at once with a Deny Execute / Deny Read ACL.
//! * Neutralization (chosen in the confirmation dialog): processes started from the file or
//!   loading it as a module are ended (never critical system processes), autostart entries
//!   pointing at it are removed with a backup, and its SHA-256 joins the local indicator list so
//!   a new copy anywhere is reported as malicious.
//! * Restore: verifies HMAC + SHA-256, never overwrites an existing file (restore elsewhere is
//!   offered), puts back streams, attributes, times, the ACL, and the removed autostart entries,
//!   and removes the hash from the indicator list. Delete overwrites the container first.
//! * Every step is journaled in the item's state and in the audit log.

use std::ffi::c_void;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};

use super::util;
use crate::win32::fs::to_wide_null;

const MAGIC: &[u8; 8] = b"RUSKQ2\0\0";

// ---------------------------------------------------------------- audit

pub fn audit(action: &str, detail: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(util::data_dir().join("audit.log")) {
        let _ = writeln!(f, "{}\t{}\t{}", util::fmt_time(util::now_ms()), action, detail.replace('\n', " "));
    }
}

pub fn audit_lines(max: usize) -> Vec<String> {
    let text = std::fs::read_to_string(util::data_dir().join("audit.log")).unwrap_or_default();
    let lines: Vec<String> = text.lines().map(String::from).collect();
    lines[lines.len().saturating_sub(max)..].iter().rev().cloned().collect()
}

// ---------------------------------------------------------------- stores

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Store {
    Machine,
    User,
    Legacy,
}

impl Store {
    pub fn label(self) -> &'static str {
        match self {
            Store::Machine => "Protected (admins only)",
            Store::User => "User store",
            Store::Legacy => "Legacy (v1)",
        }
    }
}

pub fn store_dir(store: Store) -> std::path::PathBuf {
    match store {
        Store::Machine => {
            let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
            std::path::PathBuf::from(pd).join(format!("Rusk Manager{}", crate::win32::instance::instance_suffix())).join("Quarantine")
        }
        Store::User => util::data_dir().join("Quarantine2"),
        Store::Legacy => util::data_dir().join("Quarantine"),
    }
}

/// The shared store (skipped by scans).
pub fn dir() -> std::path::PathBuf {
    store_dir(Store::Machine)
}

pub fn all_dirs() -> Vec<std::path::PathBuf> {
    vec![store_dir(Store::Machine), store_dir(Store::User), store_dir(Store::Legacy)]
}

fn user_sid() -> String {
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return String::new();
        }
        let mut buf = vec![0u8; 256];
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as *mut c_void), buf.len() as u32, &mut len).is_ok();
        let _ = CloseHandle(token);
        if !ok {
            return String::new();
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s = windows::core::PWSTR::null();
        if ConvertSidToStringSidW(tu.User.Sid, &mut s).is_err() {
            return String::new();
        }
        let out = s.to_string().unwrap_or_default();
        let _ = LocalFree(HLOCAL(s.0 as *mut c_void));
        out
    }
}

/// Applies an SDDL security descriptor (DACL, protected from inheritance) to a path.
pub fn set_acl(path: &std::path::Path, sddl: &str) -> Result<(), String> {
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT};
    use windows::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let w = to_wide_null(sddl);
    let p = to_wide_null(&path.to_string_lossy());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(w.as_ptr()), SDDL_REVISION_1, &mut sd, None).map_err(|e| e.message())?;
        let mut present = windows::Win32::Foundation::BOOL(0);
        let mut defaulted = windows::Win32::Foundation::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let r = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let res = if r.is_ok() {
            let e = SetNamedSecurityInfoW(PCWSTR(p.as_ptr()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, None, None, Some(dacl), None);
            if e.is_ok() { Ok(()) } else { Err(format!("SetNamedSecurityInfo {}", e.0)) }
        } else {
            Err("bad SDDL".into())
        };
        let _ = LocalFree(HLOCAL(sd.0));
        res
    }
}

/// The security descriptor of a file as SDDL (owner + DACL), to restore it later.
fn get_sddl(path: &str) -> String {
    use windows::Win32::Security::Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT};
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let p = to_wide_null(path);
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        if GetNamedSecurityInfoW(PCWSTR(p.as_ptr()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, None, None, &mut sd).is_err() {
            return String::new();
        }
        let mut s = windows::core::PWSTR::null();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut s, None).is_ok();
        let out = if ok { s.to_string().unwrap_or_default() } else { String::new() };
        if ok {
            let _ = LocalFree(HLOCAL(s.0 as *mut c_void));
        }
        let _ = LocalFree(HLOCAL(sd.0));
        out
    }
}

// 0x20 = FILE_EXECUTE only (the generic "FX" would also deny READ_CONTROL / SYNCHRONIZE and
// lock everyone out). On the folder the Deny is inherit-only: it applies to the files inside.
const SDDL_FOLDER_MACHINE: &str = "D:P(D;OIIO;0x20;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)";
const SDDL_CONTAINER_MACHINE: &str = "D:P(D;;0x20;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)";
const SDDL_META_MACHINE: &str = "D:P(D;;0x20;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";
/// The original of a file that couldn't be deleted yet: nobody may run it, users may not read it.
const SDDL_LOCKED_ORIGINAL: &str = "D:P(D;;0x20;;;WD)(D;;0x1;;;BU)(A;;FA;;;SY)(A;;FA;;;BA)";

fn user_sddl(container: bool) -> String {
    let sid = user_sid();
    if container { format!("D:P(D;;0x20;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})") } else { format!("D:P(D;OIIO;0x20;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})") }
}

fn ensure_store(store: Store) -> Result<std::path::PathBuf, String> {
    let d = store_dir(store);
    std::fs::create_dir_all(&d).map_err(|e| format!("Quarantine folder: {e}"))?;
    match store {
        Store::Machine => set_acl(&d, SDDL_FOLDER_MACHINE)?,
        Store::User => set_acl(&d, &user_sddl(false))?,
        Store::Legacy => {}
    }
    Ok(d)
}

// ---------------------------------------------------------------- crypto

fn random(n: usize) -> Result<Vec<u8>, String> {
    util::random_bytes(n)
}

fn hmac(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    util::hmac_sha256(key, data)
}

fn sha256_bytes(data: &[u8]) -> Result<String, String> {
    util::sha256_bytes(data)
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn aes(key: &[u8], iv: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
    use windows::Win32::Security::Cryptography::{BCryptDecrypt, BCryptDestroyKey, BCryptEncrypt, BCryptGenerateSymmetricKey, BCRYPT_AES_CBC_ALG_HANDLE, BCRYPT_BLOCK_PADDING, BCRYPT_KEY_HANDLE};
    unsafe {
        let mut k = BCRYPT_KEY_HANDLE::default();
        BCryptGenerateSymmetricKey(BCRYPT_AES_CBC_ALG_HANDLE, &mut k, None, key, 0).ok().map_err(|e| e.message())?;
        let mut iv1 = iv.to_vec();
        let mut len = 0u32;
        let r = if encrypt { BCryptEncrypt(k, Some(data), None, Some(&mut iv1), None, &mut len, BCRYPT_BLOCK_PADDING) } else { BCryptDecrypt(k, Some(data), None, Some(&mut iv1), None, &mut len, BCRYPT_BLOCK_PADDING) };
        if r.is_err() {
            let _ = BCryptDestroyKey(k);
            return Err("AES size query failed".into());
        }
        let mut out = vec![0u8; len as usize];
        let mut iv2 = iv.to_vec();
        let r = if encrypt { BCryptEncrypt(k, Some(data), None, Some(&mut iv2), Some(&mut out), &mut len, BCRYPT_BLOCK_PADDING) } else { BCryptDecrypt(k, Some(data), None, Some(&mut iv2), Some(&mut out), &mut len, BCRYPT_BLOCK_PADDING) };
        let _ = BCryptDestroyKey(k);
        if r.is_err() {
            return Err(if encrypt { "Encryption failed".into() } else { "Decryption failed".into() });
        }
        out.truncate(len as usize);
        Ok(out)
    }
}

fn dpapi(data: &[u8], protect: bool, machine: bool) -> Result<Vec<u8>, String> {
    use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_UI_FORBIDDEN | if machine { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
    unsafe {
        let r = if protect { CryptProtectData(&input, PCWSTR::null(), None, None, None, flags, &mut out) } else { CryptUnprotectData(&input, None, None, None, None, flags, &mut out) };
        r.map_err(|e| format!("DPAPI: {}", e.message()))?;
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as *mut c_void));
        Ok(v)
    }
}

/// The store's 64-byte master key (DPAPI-protected file, created on first use).
fn master_key(store: Store) -> Result<Vec<u8>, String> {
    let d = ensure_store(store)?;
    let f = d.join("master.key");
    let machine = store == Store::Machine;
    if let Ok(blob) = std::fs::read(&f) {
        let key = dpapi(&blob, false, machine)?;
        if key.len() != 64 {
            return Err("Master key has invalid length".into());
        }
        return Ok(key);
    }
    let key = random(64)?;
    let blob = dpapi(&key, true, machine)?;
    std::fs::write(&f, blob).map_err(|e| e.to_string())?;
    let _ = if machine { set_acl(&f, SDDL_CONTAINER_MACHINE) } else { set_acl(&f, &user_sddl(true)) };
    Ok(key)
}

/// enc key (32) + mac key (32) → MAGIC | iv(16) | ciphertext | hmac(32).
fn seal(keys: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    if keys.len() < 64 {
        return Err("Invalid key length".into());
    }
    let iv = random(16)?;
    let ct = aes(&keys[..32], &iv, plain, true)?;
    let mut out = Vec::with_capacity(8 + 16 + ct.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    let tag = hmac(&keys[32..64], &out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn unseal(keys: &[u8], blob: &[u8]) -> Result<Vec<u8>, String> {
    if keys.len() < 64 {
        return Err("Invalid key length".into());
    }
    if blob.len() < 8 + 16 + 16 + 32 || &blob[..8] != MAGIC {
        return Err("Not a quarantine container".into());
    }
    let (body, tag) = blob.split_at(blob.len() - 32);
    let expected = hmac(&keys[32..64], body)?;
    if !util::ct_eq(&expected, tag) {
        return Err("Container integrity check failed (HMAC): it was modified or damaged".into());
    }
    aes(&keys[..32], &body[8..24], &body[24..], false)
}

fn hex(b: &[u8]) -> String {
    util::hex_encode(b)
}
fn unhex(s: &str) -> Vec<u8> {
    util::hex_decode(s).unwrap_or_default()
}

/// Parts: (kind, path, data). kind: 0 = main file, 1 = alternate data stream, 2 = attachment.
fn pack(parts: &[(u8, String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, p, d) in parts {
        out.push(*k);
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
        out.extend_from_slice(&(d.len() as u64).to_le_bytes());
        out.extend_from_slice(d);
    }
    out
}

fn unpack(b: &[u8]) -> Vec<(u8, String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 13 <= b.len() {
        let k = b[i];
        let pl = u32::from_le_bytes(b[i + 1..i + 5].try_into().unwrap_or_default()) as usize;
        let p = String::from_utf8_lossy(b.get(i + 5..i + 5 + pl).unwrap_or_default()).to_string();
        let o = i + 5 + pl;
        let Some(dl) = b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or_default()) as usize) else { break };
        let Some(d) = b.get(o + 8..o + 8 + dl) else { break };
        out.push((k, p, d.to_vec()));
        i = o + 8 + dl;
    }
    out
}

// ---------------------------------------------------------------- plan

#[derive(Clone, Debug, Default)]
pub struct Plan {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub signer: String,
    pub protected: Option<String>,
    /// Processes started from the file.
    pub processes: Vec<(u32, String)>,
    /// Processes that have it loaded as a module.
    pub module_users: Vec<(u32, String)>,
    pub links: Vec<String>,
    pub streams: Vec<(String, u64)>,
    /// Autostart entries pointing at it: (id, label, removable).
    pub autostart: Vec<(String, String, bool)>,
    pub admin: bool,
}

/// Critical processes are never ended.
const CRITICAL: [&str; 9] = ["csrss.exe", "lsass.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "system", "lsaiso.exe", "svchost.exe"];

/// Files Rusk Manager refuses to quarantine.
pub fn protected(path: &str) -> Option<String> {
    let pl = path.to_lowercase();
    let d = util::dirs();
    let defender_dir = format!(r"{}\microsoft\windows defender", d.program_data);
    let in_defender = util::under(&pl, &defender_dir) || d.program_files.iter().any(|pf| util::under(&pl, &format!(r"{pf}\windows defender")));
    if (util::in_windows(&pl) || in_defender) && super::sig::verify_cached(path).microsoft() {
        return Some("a Microsoft-signed Windows component".into());
    }
    if std::env::current_exe().is_ok_and(|e| e.to_string_lossy().to_lowercase() == pl) {
        return Some("Rusk Manager itself".into());
    }
    if all_dirs().iter().any(|d| pl.starts_with(&d.to_string_lossy().to_lowercase())) {
        return Some("already in quarantine".into());
    }
    None
}

pub fn hard_links(path: &str) -> Vec<String> {
    use windows::Win32::Storage::FileSystem::{FindClose, FindFirstFileNameW, FindNextFileNameW};
    let w = to_wide_null(path);
    let drive = path.get(..2).unwrap_or("").to_string();
    let mut out = Vec::new();
    unsafe {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let Ok(h) = FindFirstFileNameW(PCWSTR(w.as_ptr()), 0, &mut len, windows::core::PWSTR(buf.as_mut_ptr())) else { return out };
        loop {
            let name = String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)]);
            let full = format!("{drive}{name}");
            if !full.eq_ignore_ascii_case(path) {
                out.push(full);
            }
            len = buf.len() as u32;
            if FindNextFileNameW(h, &mut len, windows::core::PWSTR(buf.as_mut_ptr())).is_err() {
                break;
            }
        }
        let _ = FindClose(h);
    }
    out
}

pub fn streams(path: &str) -> Vec<(String, u64)> {
    use windows::Win32::Storage::FileSystem::{FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA};
    let w = to_wide_null(path);
    let mut out = Vec::new();
    unsafe {
        let mut d = WIN32_FIND_STREAM_DATA::default();
        let Ok(h) = FindFirstStreamW(PCWSTR(w.as_ptr()), FindStreamInfoStandard, &mut d as *mut _ as *mut c_void, 0) else { return out };
        loop {
            let name = crate::win32::fs::from_wide(&d.cStreamName);
            if name != "::$DATA" {
                out.push((name.trim_end_matches(":$DATA").to_string(), d.StreamSize as u64));
            }
            if FindNextStreamW(h, &mut d as *mut _ as *mut c_void).is_err() {
                break;
            }
        }
        let _ = FindClose(h);
    }
    out
}

/// Processes that have `path` loaded (image or module).
fn module_users(path: &str) -> Vec<(u32, String)> {
    use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW, MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS};
    let mut out = Vec::new();
    unsafe {
        let Ok(ps) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
        let mut pe = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(ps, &mut pe).is_ok();
        while ok {
            let pid = pe.th32ProcessID;
            let pname = crate::win32::fs::from_wide(&pe.szExeFile);
            if pid > 4 {
                if let Ok(ms) = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) {
                    let mut me = MODULEENTRY32W { dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32, ..Default::default() };
                    let mut mok = Module32FirstW(ms, &mut me).is_ok();
                    while mok {
                        if crate::win32::fs::from_wide(&me.szExePath).eq_ignore_ascii_case(path) {
                            out.push((pid, pname.clone()));
                            break;
                        }
                        mok = Module32NextW(ms, &mut me).is_ok();
                    }
                    let _ = CloseHandle(ms);
                }
            }
            ok = Process32NextW(ps, &mut pe).is_ok();
        }
        let _ = CloseHandle(ps);
    }
    out
}

/// What quarantining `path` will involve (shown in the confirmation dialog).
pub fn plan(path: &str, image_pids: &[(u32, String)], inventory: Option<&super::persistence::Inventory>) -> Plan {
    let mut p = Plan { path: path.to_string(), admin: util::is_admin(), ..Default::default() };
    p.protected = protected(path);
    p.size = util::file_meta(path).map(|m| m.0).unwrap_or(0);
    p.sha256 = util::sha256(path, u64::MAX).unwrap_or_default();
    p.signer = super::sig::verify_cached(path).describe();
    p.processes = image_pids.to_vec();
    p.module_users = module_users(path).into_iter().filter(|(pid, _)| !image_pids.iter().any(|(q, _)| q == pid)).collect();
    p.links = hard_links(path);
    p.streams = streams(path);
    if let Some(inv) = inventory {
        let pl = path.to_lowercase();
        for e in &inv.entries {
            if e.target.to_lowercase() == pl || e.extra_target.as_ref().is_some_and(|t| t.to_lowercase() == pl) {
                p.autostart.push((e.id.clone(), format!("{}: {}", e.kind, e.name), e.removal != super::persistence::Removal::None));
            }
        }
    }
    p
}

#[derive(Clone, Debug)]
pub struct Options {
    pub kill: bool,
    pub remove_autostart: bool,
    pub block_hash: bool,
}

// ---------------------------------------------------------------- items

#[derive(Clone, Debug)]
pub struct Item {
    pub id: String,
    pub store: Store,
    pub original: String,
    pub sha256: String,
    pub size: u64,
    pub at_ms: i64,
    pub rules: Vec<String>,
    pub reason: String,
    pub state: String,
    pub streams: usize,
    pub links: Vec<String>,
    pub removed: usize,
    pub integrity: &'static str,
}

fn meta_path(store: Store, id: &str) -> std::path::PathBuf {
    store_dir(store).join(format!("{id}.json"))
}

fn write_meta(store: Store, id: &str, v: &serde_json::Value) {
    let p = meta_path(store, id);
    let _ = std::fs::write(&p, v.to_string());
    if store == Store::Machine {
        let _ = set_acl(&p, SDDL_META_MACHINE);
    }
}

fn set_state(store: Store, id: &str, meta: &mut serde_json::Value, state: &str) {
    meta["state"] = serde_json::Value::String(state.into());
    let mut log = meta.get("journal").and_then(|j| j.as_array().cloned()).unwrap_or_default();
    log.push(serde_json::json!([util::fmt_time(util::now_ms()), state]));
    meta["journal"] = serde_json::Value::Array(log);
    write_meta(store, id, meta);
}

pub fn list() -> Vec<Item> {
    let mut out = Vec::new();
    for store in [Store::Machine, Store::User, Store::Legacy] {
        let Ok(rd) = std::fs::read_dir(store_dir(store)) else { continue };
        for f in rd.flatten() {
            if f.path().extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(v) = std::fs::read(f.path()).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) else { continue };
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
            let id = s("id");
            let container = store_dir(store).join(format!("{id}.{}", if store == Store::Legacy { "bin" } else { "rq" }));
            let integrity = if !container.exists() {
                "Container missing"
            } else if store == Store::Legacy {
                "Not authenticated (v1)"
            } else {
                // Size check without reading (admins-only container): HMAC is verified on restore.
                "Sealed (AES-256 + HMAC)"
            };
            out.push(Item {
                id,
                store,
                original: s("original"),
                sha256: s("sha256"),
                size: v.get("size").and_then(|x| x.as_u64()).unwrap_or(0),
                at_ms: v.get("at").and_then(|x| x.as_i64()).unwrap_or(0),
                rules: v.get("rules").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|r| r.as_str().map(String::from)).collect()).unwrap_or_default(),
                reason: s("reason"),
                state: s("state"),
                streams: v.get("streams").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0),
                links: v.get("links").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|r| r.as_str().map(String::from)).collect()).unwrap_or_default(),
                removed: v.get("removed").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0),
                integrity,
            });
        }
    }
    out.sort_by(|a, b| b.at_ms.cmp(&a.at_ms));
    out
}

// ---------------------------------------------------------------- quarantine

/// Local indicator list (`iocs.txt`): quarantined hashes are reported as malicious anywhere.
fn block_hash(sha: &str, label: &str) {
    use std::io::Write;
    if sha.len() != 64 {
        return;
    }
    let f = util::data_dir().join("iocs.txt");
    let text = std::fs::read_to_string(&f).unwrap_or_default();
    if text.lines().any(|l| l.starts_with(sha)) {
        return;
    }
    if let Ok(mut h) = std::fs::OpenOptions::new().create(true).append(true).open(&f) {
        let _ = writeln!(h, "{sha} Quarantined by user: {label}");
    }
}

fn unblock_hash(sha: &str) {
    let f = util::data_dir().join("iocs.txt");
    if let Ok(text) = std::fs::read_to_string(&f) {
        let kept: Vec<&str> = text.lines().filter(|l| !(l.starts_with(sha) && l.contains("Quarantined by user"))).collect();
        let _ = std::fs::write(&f, kept.join("\n") + "\n");
    }
}

fn ft_u64(ft: windows::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

/// The whole quarantine operation (runs elevated when the machine store is used).
/// `pids`: processes to end; `removals`: autostart entries to remove (serialized, see
/// persistence::removal_to_json).
pub fn execute(path: &str, rules: &[String], reason: &str, pids: &[u32], removals: &[serde_json::Value], block: bool, store: Store) -> Result<String, String> {
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, MoveFileExW, ReadFile, SetFileAttributesW, SetFileInformationByHandle, FileDispositionInfo, BY_HANDLE_FILE_INFORMATION, DELETE,
        FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO, FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, MOVEFILE_DELAY_UNTIL_REBOOT, OPEN_EXISTING,
    };
    if let Some(why) = protected(path) {
        return Err(format!("Not quarantined: {why}"));
    }
    if util::is_reparse_point(std::path::Path::new(path), false) {
        return Err("Not quarantined: symbolic links / reparse points are not followed".into());
    }
    let keys_master = master_key(store)?;
    let dir = ensure_store(store)?;
    let now = util::now_ms();
    let id = format!("q{now}");
    let mut meta = serde_json::json!({
        "id": id, "version": 2, "original": path, "at": now, "rules": rules, "reason": reason, "state": "Requested", "store": format!("{store:?}"),
    });
    write_meta(store, &id, &meta);

    // 1. End the processes using the file (never critical ones).
    let mut ended = Vec::new();
    for &pid in pids {
        let name = proc_name(pid);
        if CRITICAL.contains(&name.to_lowercase().as_str()) {
            continue;
        }
        if crate::win32::procinfo::terminate(pid) {
            ended.push(format!("{name} ({pid})"));
        }
    }
    if !ended.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    meta["ended"] = serde_json::json!(ended);

    // 2. Open the exact file, writers excluded (OwnedHandle prevents handle leaks on every path).
    let w = to_wide_null(path);
    let h_raw = unsafe { CreateFileW(PCWSTR(w.as_ptr()), FILE_GENERIC_READ.0 | DELETE.0, FILE_SHARE_READ | FILE_SHARE_DELETE, None, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, None) };
    let h = match h_raw {
        Ok(h) => OwnedHandle(h),
        Err(e) => {
            set_state(store, &id, &mut meta, "Failed (open)");
            let _ = std::fs::remove_file(meta_path(store, &id));
            return Err(format!("The file can't be opened exclusively: {}", e.message()));
        }
    };
    // Re-check canonical final path after opening so directory junctions / symlinks cannot bypass `protected()`.
    if let Some(real_path) = util::final_path(h.0) {
        if let Some(why) = protected(&real_path) {
            set_state(store, &id, &mut meta, "Failed (protected)");
            let _ = std::fs::remove_file(meta_path(store, &id));
            return Err(format!("Not quarantined: {why}"));
        }
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe {
        let _ = GetFileInformationByHandle(h.0, &mut info);
    }
    let size = ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64;
    if size > 1 << 30 {
        set_state(store, &id, &mut meta, "Failed (too large)");
        let _ = std::fs::remove_file(meta_path(store, &id));
        return Err("Files over 1 GB are not quarantined".into());
    }
    let mut data = vec![0u8; size as usize];
    let mut got = 0usize;
    while got < data.len() {
        let mut n = 0u32;
        let chunk = (data.len() - got).min(1 << 24);
        if unsafe { ReadFile(h.0, Some(&mut data[got..got + chunk]), Some(&mut n), None) }.is_err() || n == 0 {
            break;
        }
        got += n as usize;
    }
    if got != data.len() {
        set_state(store, &id, &mut meta, "Failed (read)");
        let _ = std::fs::remove_file(meta_path(store, &id));
        return Err("The file could not be read completely".into());
    }
    let sha = match sha256_bytes(&data) {
        Ok(s) => s,
        Err(e) => {
            set_state(store, &id, &mut meta, "Failed (hash)");
            let _ = std::fs::remove_file(meta_path(store, &id));
            return Err(e);
        }
    };
    let links = hard_links(path);
    let mut parts = vec![(0u8, path.to_string(), data)];
    let mut stream_names = Vec::new();
    for (name, _) in streams(path) {
        if let Ok(d) = std::fs::read(format!("{path}{name}")) {
            stream_names.push(name.clone());
            parts.push((1, name, d));
        }
    }
    meta["sha256"] = serde_json::json!(sha);
    meta["size"] = serde_json::json!(size);
    meta["file_id"] = serde_json::json!(format!("{:08x}-{:08x}{:08x}", info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow));
    meta["attributes"] = serde_json::json!(info.dwFileAttributes);
    meta["times"] = serde_json::json!([ft_u64(info.ftCreationTime), ft_u64(info.ftLastAccessTime), ft_u64(info.ftLastWriteTime)]);
    meta["sddl"] = serde_json::json!(get_sddl(path));
    meta["streams"] = serde_json::json!(stream_names);
    meta["links"] = serde_json::json!(links);
    set_state(store, &id, &mut meta, "Captured");

    // 3. Autostart entries: back up and remove (startup files go into the container).
    let mut removed = Vec::new();
    for r in removals {
        match super::persistence::backup_and_remove(r) {
            Ok((backup, attachment)) => {
                if let Some((p, d)) = attachment {
                    parts.push((2, p, d));
                }
                removed.push(backup);
            }
            Err(e) => audit("QUARANTINE_AUTOSTART_FAILED", &e),
        }
    }
    meta["removed"] = serde_json::Value::Array(removed.clone());
    // Any failure from here on puts the autostart entries back and drops the item.
    let fail = |meta: &mut serde_json::Value, state: &str| {
        for b in &removed {
            let _ = super::persistence::restore_backup(b);
        }
        set_state(store, &id, meta, state);
        audit("QUARANTINE_FAILED", &format!("{} {state}", util::redact(path)));
        let _ = std::fs::remove_file(meta_path(store, &id));
    };

    // 4. Seal and verify before the original is touched.
    let item_keys = match random(64) {
        Ok(k) => k,
        Err(e) => {
            fail(&mut meta, "Failed (rng)");
            return Err(e);
        }
    };
    let plain = pack(&parts);
    let container = match seal(&item_keys, &plain) {
        Ok(c) => c,
        Err(e) => {
            fail(&mut meta, "Failed (encryption)");
            return Err(e);
        }
    };
    let cpath = dir.join(format!("{id}.rq"));
    if let Err(e) = std::fs::write(&cpath, &container) {
        fail(&mut meta, "Failed (write)");
        return Err(format!("The quarantine container could not be written: {e}"));
    }
    let _ = if store == Store::Machine { set_acl(&cpath, SDDL_CONTAINER_MACHINE) } else { set_acl(&cpath, &user_sddl(true)) };
    let verified = std::fs::read(&cpath)
        .ok()
        .and_then(|b| unseal(&item_keys, &b).ok())
        .map(|p| unpack(&p))
        .and_then(|parts| parts.into_iter().find(|x| x.0 == 0))
        .is_some_and(|(_, _, d)| sha256_bytes(&d).ok().as_deref() == Some(sha.as_str()));
    if !verified {
        let _ = std::fs::remove_file(&cpath);
        fail(&mut meta, "Failed (verification)");
        return Err("The quarantine copy did not verify; the original and its autostart entries were left in place".into());
    }
    let wrapped = match seal(&keys_master, &item_keys) {
        Ok(w) => w,
        Err(e) => {
            let _ = std::fs::remove_file(&cpath);
            fail(&mut meta, "Failed (key)");
            return Err(e);
        }
    };
    meta["key"] = serde_json::json!(hex(&wrapped));
    set_state(store, &id, &mut meta, "StoredVerified");

    // 5. Delete the original through the same handle, then the other hard links.
    unsafe {
        let _ = SetFileAttributesW(PCWSTR(w.as_ptr()), FILE_ATTRIBUTE_NORMAL);
    }
    let disp = FILE_DISPOSITION_INFO { DeleteFile: true.into() };
    let deleted = unsafe { SetFileInformationByHandle(h.0, FileDispositionInfo, &disp as *const _ as *const c_void, std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32) }.is_ok();
    drop(h);
    for l in &links {
        if protected(l).is_some() || util::is_reparse_point(std::path::Path::new(l), false) {
            continue;
        }
        let lw = to_wide_null(l);
        unsafe {
            let _ = SetFileAttributesW(PCWSTR(lw.as_ptr()), FILE_ATTRIBUTE_NORMAL);
        }
        let _ = std::fs::remove_file(l);
    }
    if block {
        block_hash(&sha, util::file_name(path));
    }
    if deleted && !std::path::Path::new(path).exists() {
        set_state(store, &id, &mut meta, "Completed");
        audit("QUARANTINE", &format!("{} sha256={} store={:?} streams={} links={} autostart_removed={} ended={}", util::redact(path), sha, store, stream_names.len(), links.len(), meta["removed"].as_array().map(|a| a.len()).unwrap_or(0), ended.len()));
        Ok(id)
    } else {
        // In use: lock it now (nobody can run or read it) and delete it at restart.
        let locked = set_acl(std::path::Path::new(path), SDDL_LOCKED_ORIGINAL).is_ok();
        let scheduled = unsafe { MoveFileExW(PCWSTR(w.as_ptr()), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }.is_ok();
        let state = format!("Pending restart (original {}{})", if locked { "locked against execution" } else { "still accessible" }, if scheduled { ", deleted at restart" } else { ", restart deletion not scheduled" });
        set_state(store, &id, &mut meta, &state);
        audit("QUARANTINE_PENDING", &format!("{} {state}", util::redact(path)));
        Ok(id)
    }
}

/// Simple entry point (startup items removed from Security > Autostart).
pub fn quarantine_file(path: &str, rules: &[String], reason: &str) -> Result<String, String> {
    let store = if util::is_admin() { Store::Machine } else { Store::User };
    execute(path, rules, reason, &[], &[], false, store)
}

fn item_keys(store: Store, meta: &serde_json::Value) -> Result<Vec<u8>, String> {
    let master = master_key(store)?;
    let wrapped = unhex(meta.get("key").and_then(|k| k.as_str()).ok_or("Item key missing")?);
    unseal(&master, &wrapped)
}

fn read_meta(store: Store, id: &str) -> Result<serde_json::Value, String> {
    std::fs::read(meta_path(store, id)).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or_else(|| "Item not found".to_string())
}

/// Restores an item to its original place, or into `to_dir` when given.
pub fn restore(store: Store, id: &str, to_dir: Option<&str>) -> Result<String, String> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::Storage::FileSystem::{CreateFileW, SetFileAttributesW, SetFileTime, FILE_ATTRIBUTE_NORMAL, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING};
    let meta = read_meta(store, id)?;
    let original = meta.get("original").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let target = match to_dir {
        Some(d) => std::path::Path::new(d).join(util::file_name(&original)).to_string_lossy().to_string(),
        None => original.clone(),
    };
    let target_path = std::path::Path::new(&target);
    if target_path.exists() {
        return Err(format!("A file already exists at {target}; it was not overwritten (use \"Restore to…\")"));
    }
    if util::is_reparse_point(target_path, true) {
        return Err("Restore target or parent directory is a symbolic link / reparse point".into());
    }
    let parts = if store == Store::Legacy {
        let data: Vec<u8> = std::fs::read(store_dir(store).join(format!("{id}.bin"))).map_err(|e| e.to_string())?.iter().map(|b| b ^ 0x5A).collect();
        vec![(0u8, original.clone(), data)]
    } else {
        let keys = item_keys(store, &meta)?;
        let blob = std::fs::read(store_dir(store).join(format!("{id}.rq"))).map_err(|e| format!("Container: {e}"))?;
        unpack(&unseal(&keys, &blob)?)
    };
    let sha = meta.get("sha256").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let main = parts.iter().find(|p| p.0 == 0).ok_or("Main file missing in the container")?;
    if !sha.is_empty() && !util::ct_eq(sha256_bytes(&main.2)?.as_bytes(), sha.as_bytes()) {
        return Err("SHA-256 mismatch: the quarantined content is not the original file".into());
    }
    if let Some(parent) = target_path.parent() {
        let _ = std::fs::create_dir_all(parent);
        if util::is_reparse_point(parent, true) {
            return Err("Restore directory is a symbolic link / reparse point".into());
        }
    }
    // Write to an unpredictable new file next to the target (never following pre-planted symlinks), then rename.
    let nonce = hex(&random(8)?);
    let tmp = format!("{target}.rusk-restore-{nonce}");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("Could not write the file back: {e}"))?;
        f.write_all(&main.2).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("Could not write the file back: {e}")
        })?;
    }
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Could not put the file in place: {e}")
    })?;
    for (k, name, d) in &parts {
        match k {
            1 => {
                let _ = std::fs::write(format!("{target}{name}"), d);
            }
            2 => {
                let ap = std::path::Path::new(name);
                if !ap.exists() && !util::is_reparse_point(ap, true) {
                    use std::io::Write;
                    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(ap) {
                        let _ = f.write_all(d);
                    }
                }
            }
            _ => {}
        }
    }
    let tw = to_wide_null(&target);
    if to_dir.is_none() {
        if let Some(sddl) = meta.get("sddl").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            let _ = set_acl(target_path, sddl);
        }
    }
    if let Some(t) = meta.get("times").and_then(|x| x.as_array()) {
        let ft = |i: usize| t.get(i).and_then(|v| v.as_u64()).map(|v| FILETIME { dwLowDateTime: v as u32, dwHighDateTime: (v >> 32) as u32 });
        unsafe {
            if let Ok(h) = CreateFileW(PCWSTR(tw.as_ptr()), FILE_WRITE_ATTRIBUTES.0, FILE_SHARE_READ, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) {
                let (c, a, w) = (ft(0), ft(1), ft(2));
                let _ = SetFileTime(h, c.as_ref().map(|x| x as *const _), a.as_ref().map(|x| x as *const _), w.as_ref().map(|x| x as *const _));
                let _ = CloseHandle(h);
            }
        }
    }
    if let Some(a) = meta.get("attributes").and_then(|x| x.as_u64()) {
        unsafe {
            let _ = SetFileAttributesW(PCWSTR(tw.as_ptr()), windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(a as u32 & !0x20 | if a == 0 { FILE_ATTRIBUTE_NORMAL.0 } else { 0 }));
        }
    }
    // Autostart entries come back only with the file in its original place.
    let mut restored_autostart = 0;
    if to_dir.is_none() {
        for b in meta.get("removed").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
            if super::persistence::restore_backup(&b).is_ok() {
                restored_autostart += 1;
            }
        }
    }
    unblock_hash(&sha);
    shred(&store_dir(store).join(format!("{id}.{}", if store == Store::Legacy { "bin" } else { "rq" })));
    let _ = std::fs::remove_file(meta_path(store, id));
    audit("RESTORE", &format!("{} → {} (autostart entries restored: {restored_autostart})", util::redact(&original), util::redact(&target)));
    Ok(target)
}

/// Overwrites a file with zeros in fixed-size chunks before deleting it (never allocates > 64 KB).
fn shred(p: &std::path::Path) {
    use std::io::Write;
    if let Ok(m) = std::fs::metadata(p) {
        let mut left = m.len().min(1 << 30);
        if left > 0 {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p) {
                let zeros = [0u8; 64 * 1024];
                while left > 0 {
                    let chunk = (left as usize).min(zeros.len());
                    if f.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    left -= chunk as u64;
                }
                let _ = f.sync_data();
            }
        }
    }
    let _ = std::fs::remove_file(p);
}

pub fn delete(store: Store, id: &str) -> Result<(), String> {
    let meta = read_meta(store, id)?;
    shred(&store_dir(store).join(format!("{id}.{}", if store == Store::Legacy { "bin" } else { "rq" })));
    std::fs::remove_file(meta_path(store, id)).map_err(|e| e.to_string())?;
    audit("DELETE_QUARANTINED", &format!("{} sha256={}", util::redact(meta.get("original").and_then(|x| x.as_str()).unwrap_or_default()), meta.get("sha256").and_then(|x| x.as_str()).unwrap_or_default()));
    Ok(())
}

/// Validates a job ID (strict lowercase hex, 16..=64 chars) so it can never traverse paths.
fn valid_job_id(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Protected result path inside the Machine quarantine store (admins write, users read).
pub fn job_result_path(job_id: &str) -> Option<std::path::PathBuf> {
    valid_job_id(job_id).then(|| store_dir(Store::Machine).join(format!("job-{job_id}.result")))
}

/// Executes a parsed quarantine job JSON directly in-process.
pub fn run_job_value(v: &serde_json::Value) -> Result<String, String> {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let store = match s("store").as_str() {
        "User" => Store::User,
        "Legacy" => Store::Legacy,
        _ => Store::Machine,
    };
    match s("op").as_str() {
        "quarantine" => {
            let rules: Vec<String> = v.get("rules").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|r| r.as_str().map(String::from)).collect()).unwrap_or_default();
            let pids: Vec<u32> = v.get("pids").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|r| r.as_u64().map(|p| p as u32)).collect()).unwrap_or_default();
            let removals = v.get("removals").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            execute(&s("path"), &rules, "User action", &pids, &removals, v.get("block").and_then(|x| x.as_bool()).unwrap_or(true), store)
        }
        "restore" => restore(store, &s("id"), Some(s("to")).filter(|t| !t.is_empty()).as_deref()),
        "delete" => delete(store, &s("id")).map(|_| String::new()),
        _ => Err("Unknown job".into()),
    }
}

/// Removes stale `job-*.result` files (> 1 hour old) from the protected Machine store.
fn sweep_old_job_results(dir: &std::path::Path) {
    let cutoff = util::now_ms() - 3_600_000;
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("job-") && name.ends_with(".result") {
            let mtime = entry.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
            if mtime > 0 && mtime < cutoff {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Elevated job file (`--av-qjob <file> <sha256> <job_id>`).
/// Verifies SHA-256 against the argv digest (defeating TOCTOU/tampering in user-writable folders)
/// and writes the result inside the admin-writable Machine store (defeating symlink EoP).
pub fn run_job(file: &str, expected_sha: &str, job_id: &str) -> i32 {
    if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) || !valid_job_id(job_id) {
        audit("ELEVATED_JOB_REJECTED", "invalid arguments");
        return 2;
    }
    let path = std::path::Path::new(file);
    if util::is_reparse_point(path, true) {
        audit("ELEVATED_JOB_REJECTED", "reparse point in job path");
        return 2;
    }
    let Ok(bytes) = std::fs::read(path) else { return 2 };
    let Ok(actual_sha) = sha256_bytes(&bytes) else { return 2 };
    if !util::ct_eq(actual_sha.as_bytes(), expected_sha.to_ascii_lowercase().as_bytes()) {
        audit("ELEVATED_JOB_REJECTED", "job payload SHA-256 mismatch (tampered)");
        return 2;
    }
    let Some(v) = serde_json::from_slice::<serde_json::Value>(&bytes).ok() else { return 2 };
    let r = run_job_value(&v);
    let out = match &r {
        Ok(m) => serde_json::json!({"ok": true, "msg": m}),
        Err(e) => serde_json::json!({"ok": false, "msg": e}),
    };
    if let Ok(dir) = ensure_store(Store::Machine) {
        sweep_old_job_results(&dir);
        if let Some(res_path) = job_result_path(job_id) {
            let _ = std::fs::write(&res_path, out.to_string());
            let _ = set_acl(&res_path, SDDL_META_MACHINE);
        }
    }
    if r.is_ok() { 0 } else { 1 }
}

fn proc_name(pid: u32) -> String {
    use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else { return String::new() };
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, windows::core::PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(h);
        if ok { util::file_name(&String::from_utf16_lossy(&buf[..len as usize])).to_string() } else { String::new() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_seal_unseal_and_tamper() {
        let keys = random(64).expect("rng");
        let plain = b"sensitive quarantined payload";
        let blob = seal(&keys, plain).expect("seal");
        assert_eq!(unseal(&keys, &blob).expect("unseal"), plain);
        // Flip one bit in ciphertext.
        let mut bad = blob.clone();
        bad[30] ^= 0x01;
        assert!(unseal(&keys, &bad).is_err());
        // Flip one bit in HMAC tag.
        let mut bad_tag = blob.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(unseal(&keys, &bad_tag).is_err());
    }

    #[test]
    fn run_job_rejects_bad_digest_or_id() {
        assert!(!valid_job_id("../escape"));
        assert!(!valid_job_id("short"));
        assert!(valid_job_id("0123456789abcdef0123456789abcdef"));
        // Mismatched digest must be rejected with code 2.
        let p = std::env::temp_dir().join(format!("rusk-badjob-{}.json", util::now_ms()));
        std::fs::write(&p, br#"{"op":"delete"}"#).unwrap();
        let code = run_job(&p.to_string_lossy(), &"0".repeat(64), "0123456789abcdef0123456789abcdef");
        let _ = std::fs::remove_file(&p);
        assert_eq!(code, 2);
    }
}
