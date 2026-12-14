//! Per-process details that don't change while the process runs (path, description, user,
//! architecture), plus the actions on a process (End task, Efficiency mode).

use std::collections::HashMap;
use std::ffi::c_void;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{PSID, GetTokenInformation, LookupAccountSidW, TokenUser, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::Win32::System::Threading::{
    GetProcessInformation, IsWow64Process2, OpenProcess, OpenProcessToken, ProcessPowerThrottling, QueryFullProcessImageNameW, SetPriorityClass,
    SetProcessInformation, TerminateProcess, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_NAME_WIN32, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_TERMINATE,
};

use super::fs::to_wide_null;

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub path: String,
    pub description: String,
    pub company: String,
    pub user: String,
    /// "DOMAIN\user" (Settings > Show full account name).
    pub user_full: String,
    pub arch: &'static str,
    /// Claims to be from Microsoft (version info) outside the Windows folder, without a valid
    /// signature: a classic disguise.
    pub unsigned_microsoft: bool,
}

/// An open `PROCESS_QUERY_LIMITED_INFORMATION` handle (closed on drop).
pub struct ProcHandle(pub HANDLE);
unsafe impl Send for ProcHandle {}
impl Drop for ProcHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub fn open(pid: u32) -> Option<ProcHandle> {
    if pid == 0 {
        return None;
    }
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok().map(ProcHandle) }
}

fn image_path(h: HANDLE) -> String {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    unsafe {
        if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok() {
            return String::from_utf16_lossy(&buf[..len as usize]);
        }
    }
    String::new()
}

fn user_of(h: HANDLE) -> (String, String) {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(h, TOKEN_QUERY, &mut token).is_err() {
            return Default::default();
        }
        let mut buf = vec![0u8; 256];
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as *mut c_void), buf.len() as u32, &mut len).is_ok();
        let _ = CloseHandle(token);
        if !ok {
            return Default::default();
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        account_name(user.User.Sid)
    }
}

unsafe fn account_name(sid: PSID) -> (String, String) {
    let mut name = vec![0u16; 256];
    let mut domain = vec![0u16; 256];
    let (mut nl, mut dl) = (name.len() as u32, domain.len() as u32);
    let mut use_ = SID_NAME_USE::default();
    if LookupAccountSidW(PCWSTR::null(), sid, PWSTR(name.as_mut_ptr()), &mut nl, PWSTR(domain.as_mut_ptr()), &mut dl, &mut use_).is_ok() {
        let n = String::from_utf16_lossy(&name[..nl as usize]);
        let d = String::from_utf16_lossy(&domain[..dl as usize]);
        let full = if d.is_empty() { n.clone() } else { format!(r"{d}\{n}") };
        return (n, full);
    }
    Default::default()
}

fn arch_of(h: HANDLE) -> &'static str {
    use windows::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN};
    let (mut process, mut native) = (IMAGE_FILE_MACHINE::default(), IMAGE_FILE_MACHINE::default());
    unsafe {
        if IsWow64Process2(h, &mut process, Some(&mut native)).is_err() {
            return "";
        }
    }
    let m = if process == IMAGE_FILE_MACHINE_UNKNOWN { native } else { process };
    match m {
        IMAGE_FILE_MACHINE_I386 => "x86",
        IMAGE_FILE_MACHINE_ARM64 => "ARM64",
        _ => "x64",
    }
}

static VERSIONS: parking_lot::Mutex<Option<(HashMap<String, (String, String)>, bool)>> = parking_lot::Mutex::new(None);

fn cache_file() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(std::path::PathBuf::from(base).join(format!("Rusk Manager{}", super::instance::instance_suffix())).join("versions.json"))
}

/// Descriptions read in earlier runs (path -> description, company): the first process list
/// shows real names at once instead of reading ~200 version resources at start.
pub fn load_version_cache() {
    let mut map = HashMap::new();
    if let Some(v) = cache_file().and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) {
        if let Some(obj) = v.as_object() {
            for (k, e) in obj {
                let d = e.get(0).and_then(|x| x.as_str()).unwrap_or_default().to_string();
                let c = e.get(1).and_then(|x| x.as_str()).unwrap_or_default().to_string();
                map.insert(k.clone(), (d, c));
            }
        }
    }
    *VERSIONS.lock() = Some((map, false));
}

pub fn save_version_cache() {
    let mut guard = VERSIONS.lock();
    let Some((map, dirty)) = guard.as_mut() else { return };
    if !*dirty {
        return;
    }
    *dirty = false;
    let obj: serde_json::Map<String, serde_json::Value> = map.iter().map(|(k, (d, c))| (k.clone(), serde_json::json!([d, c]))).collect();
    let text = serde_json::Value::Object(obj).to_string();
    drop(guard);
    if let Some(f) = cache_file() {
        if let Some(dir) = f.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(f, text);
    }
}

/// `FileDescription` and `CompanyName` from the version resource (cached, also across runs).
pub fn version_strings(path: &str) -> (String, String) {
    if path.is_empty() {
        return Default::default();
    }
    let key = path.to_ascii_lowercase();
    if let Some((map, _)) = VERSIONS.lock().as_ref() {
        if let Some(v) = map.get(&key) {
            return v.clone();
        }
    }
    let v = read_version_strings(path);
    let mut guard = VERSIONS.lock();
    let entry = guard.get_or_insert_with(|| (HashMap::new(), false));
    entry.0.insert(key, v.clone());
    entry.1 = true;
    v
}

fn read_version_strings(path: &str) -> (String, String) {
    let wide = to_wide_null(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None);
        if size == 0 {
            return Default::default();
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, size, data.as_mut_ptr() as *mut c_void).is_err() {
            return Default::default();
        }
        let mut langs: Vec<(u16, u16)> = Vec::new();
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let key = to_wide_null(r"\VarFileInfo\Translation");
        if VerQueryValueW(data.as_ptr() as *const c_void, PCWSTR(key.as_ptr()), &mut ptr, &mut len).as_bool() && !ptr.is_null() {
            let n = len as usize / 4;
            let pairs = std::slice::from_raw_parts(ptr as *const u16, n * 2);
            for i in 0..n {
                langs.push((pairs[i * 2], pairs[i * 2 + 1]));
            }
        }
        langs.extend([(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]);
        let query = |name: &str| -> String {
            for (lang, cp) in &langs {
                let key = to_wide_null(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{name}"));
                let mut p: *mut c_void = std::ptr::null_mut();
                let mut l = 0u32;
                if VerQueryValueW(data.as_ptr() as *const c_void, PCWSTR(key.as_ptr()), &mut p, &mut l).as_bool() && !p.is_null() && l > 1 {
                    let s = std::slice::from_raw_parts(p as *const u16, l as usize);
                    let s = super::fs::from_wide(s).trim().to_string();
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
            String::new()
        };
        (query("FileDescription"), query("CompanyName"))
    }
}

pub fn resolve(pid: u32, image: &str, handle: Option<&ProcHandle>) -> ProcInfo {
    let mut info = ProcInfo::default();
    match pid {
        0 => {
            info.description = "System Idle Process".into();
            info.user = "SYSTEM".into();
            return info;
        }
        4 => {
            info.description = "NT Kernel & System".into();
            info.user = "SYSTEM".into();
            info.arch = "x64";
            return info;
        }
        _ => {}
    }
    if let Some(h) = handle {
        info.path = image_path(h.0);
        (info.user, info.user_full) = user_of(h.0);
        info.arch = arch_of(h.0);
    }
    let (desc, company) = version_strings(&info.path);
    info.description = desc;
    info.company = company;
    // Signatures are verified by the security engine on its own thread (av::sig).
    if info.description.is_empty() {
        info.description = match image.to_ascii_lowercase().as_str() {
            "registry" => "Registry".into(),
            "memory compression" => "Memory Compression".into(),
            "secure system" => "Secure System".into(),
            "csrss.exe" => "Client Server Runtime Process".into(),
            "smss.exe" => "Windows Session Manager".into(),
            "wininit.exe" => "Windows Start-Up Application".into(),
            "services.exe" => "Services and Controller app".into(),
            "lsass.exe" => "Local Security Authority Process".into(),
            "svchost.exe" => "Service Host".into(),
            "winlogon.exe" => "Windows Logon Application".into(),
            "fontdrvhost.exe" => "Usermode Font Driver Host".into(),
            "dwm.exe" => "Desktop Window Manager".into(),
            "lsaiso.exe" => "Credential Guard & VBS Key Isolation".into(),
            _ => String::new(),
        };
    }
    info
}

/// EcoQoS ("Efficiency mode") is on for the process.
pub fn efficiency(h: &ProcHandle) -> bool {
    let mut state = PROCESS_POWER_THROTTLING_STATE { Version: 1, ControlMask: 0, StateMask: 0 };
    unsafe {
        GetProcessInformation(h.0, ProcessPowerThrottling, &mut state as *mut _ as *mut c_void, std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32).is_ok()
            && state.ControlMask & 1 != 0
            && state.StateMask & 1 != 0
    }
}

/// Efficiency mode like Task Manager: EcoQoS + idle base priority (or back to normal).
pub fn set_efficiency(pid: u32, on: bool) -> bool {
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_SET_INFORMATION, false, pid) else { return false };
        let state = PROCESS_POWER_THROTTLING_STATE { Version: 1, ControlMask: 1, StateMask: if on { 1 } else { 0 } };
        let ok = SetProcessInformation(h, ProcessPowerThrottling, &state as *const _ as *const c_void, std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32).is_ok();
        let _ = SetPriorityClass(h, if on { IDLE_PRIORITY_CLASS } else { NORMAL_PRIORITY_CLASS });
        let _ = CloseHandle(h);
        ok
    }
}

pub fn terminate(pid: u32) -> bool {
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pid) else { return false };
        let ok = TerminateProcess(h, 1).is_ok();
        let _ = CloseHandle(h);
        ok
    }
}

/// Brings the first visible top-level window of these processes to the front ("Switch to").
pub fn switch_to(pids: &[u32]) -> bool {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindow, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindow, GW_OWNER, SW_RESTORE,
    };
    struct Find<'a> {
        pids: &'a [u32],
        found: HWND,
    }
    unsafe extern "system" fn cb(hwnd: HWND, lp: LPARAM) -> BOOL {
        let f = &mut *(lp.0 as *mut Find);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let owned = GetWindow(hwnd, GW_OWNER).map(|o| !o.0.is_null()).unwrap_or(false);
        if f.pids.contains(&pid) && IsWindowVisible(hwnd).as_bool() && !owned {
            f.found = hwnd;
            return BOOL(0);
        }
        BOOL(1)
    }
    let mut f = Find { pids, found: HWND::default() };
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut f as *mut _ as isize));
        if f.found.0.is_null() {
            return false;
        }
        if IsIconic(f.found).as_bool() {
            let _ = ShowWindow(f.found, SW_RESTORE);
        }
        SetForegroundWindow(f.found).as_bool()
    }
}

/// "Create memory dump file": a full dump in %TEMP%\<name>.DMP, like Task Manager.
pub fn memory_dump(pid: u32, name: &str) -> Result<String, String> {
    use windows::Win32::Storage::FileSystem::{CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_NONE};
    use windows::Win32::System::Diagnostics::Debug::{MiniDumpWithFullMemory, MiniDumpWithHandleData, MiniDumpWithThreadInfo, MiniDumpWithUnloadedModules, MiniDumpWriteDump, MINIDUMP_TYPE};
    use windows::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
    let stem = std::path::Path::new(name).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| name.to_string());
    let path = std::env::temp_dir().join(format!("{stem}.DMP")).to_string_lossy().to_string();
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).map_err(|e| e.message())?;
        let wide = to_wide_null(&path);
        let file = match CreateFileW(PCWSTR(wide.as_ptr()), FILE_GENERIC_WRITE.0, FILE_SHARE_NONE, None, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, HANDLE::default()) {
            Ok(f) => f,
            Err(e) => {
                let _ = CloseHandle(process);
                return Err(e.message());
            }
        };
        let kind = MINIDUMP_TYPE(MiniDumpWithFullMemory.0 | MiniDumpWithHandleData.0 | MiniDumpWithUnloadedModules.0 | MiniDumpWithThreadInfo.0);
        let r = MiniDumpWriteDump(process, pid, file, kind, None, None, None);
        let _ = CloseHandle(file);
        let _ = CloseHandle(process);
        r.map(|_| path.clone()).map_err(|e| e.message())
    }
}

/// Priority classes of the "Set priority" submenu, in Task Manager's order.
pub const PRIORITIES: [(&str, u32); 6] = [("Realtime", 0x100), ("High", 0x80), ("Above normal", 0x8000), ("Normal", 0x20), ("Below normal", 0x4000), ("Low", 0x40)];

pub fn priority(pid: u32) -> Option<u32> {
    use windows::Win32::System::Threading::GetPriorityClass;
    let h = open(pid)?;
    let p = unsafe { GetPriorityClass(h.0) };
    (p != 0).then_some(p)
}

pub fn set_priority(pid: u32, class: u32) -> bool {
    use windows::Win32::System::Threading::PROCESS_CREATION_FLAGS;
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_SET_INFORMATION, false, pid) else { return false };
        let ok = SetPriorityClass(h, PROCESS_CREATION_FLAGS(class)).is_ok();
        let _ = CloseHandle(h);
        ok
    }
}

/// A valid Authenticode signature (embedded; no revocation check, no UI).
pub fn is_signed(path: &str) -> bool {
    use windows::core::GUID;
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    let wide = to_wide_null(path);
    let mut file = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(wide.as_ptr()), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let r = WinVerifyTrust(windows::Win32::Foundation::HWND(-1isize as *mut _), &mut action, &mut data as *mut _ as *mut c_void);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(windows::Win32::Foundation::HWND(-1isize as *mut _), &mut action, &mut data as *mut _ as *mut c_void);
        r == 0
    }
}

/// SHA-256 of a file, as lowercase hex ("Check on VirusTotal").
pub fn sha256_file(path: &str) -> Option<String> {
    use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
    let data = std::fs::read(path).ok()?;
    let mut out = [0u8; 32];
    let status = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, &data, &mut out) };
    status.is_ok().then(|| out.iter().map(|b| format!("{b:02x}")).collect())
}
