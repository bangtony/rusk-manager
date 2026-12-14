//! Digital signature verification (guide §3.7): embedded Authenticode first, then the Windows
//! catalogs (most Windows binaries are catalog-signed). The result keeps the status, the source,
//! the verified signer and when it was checked; revocation is not checked online (recorded as
//! such), and `WinVerifyTrust` counts as success only when it returns exactly 0.

use std::collections::HashMap;
use std::ffi::c_void;

use parking_lot::Mutex;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use crate::win32::fs::to_wide_null;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigStatus {
    NotChecked,
    Verified,
    NoSignature,
    /// Signature present but not valid (tampered, expired, untrusted root…): native code.
    Invalid(u32),
    Error(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigSource {
    Embedded,
    Catalog,
    None,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct SigInfo {
    pub status: SigStatus,
    pub source: SigSource,
    /// Signer subject from the verified chain (not the version resource's CompanyName).
    pub signer: String,
    pub checked_ms: i64,
}

impl SigInfo {
    pub fn not_checked() -> SigInfo {
        SigInfo { status: SigStatus::NotChecked, source: SigSource::Unknown, signer: String::new(), checked_ms: 0 }
    }
    pub fn verified(&self) -> bool {
        self.status == SigStatus::Verified
    }
    pub fn microsoft(&self) -> bool {
        self.verified() && self.signer.to_lowercase().starts_with("microsoft")
    }
    /// Definitely unsigned or broken (NotChecked / Error are unknown, not "unsigned").
    pub fn bad(&self) -> bool {
        matches!(self.status, SigStatus::NoSignature | SigStatus::Invalid(_))
    }
    pub fn describe(&self) -> String {
        match &self.status {
            SigStatus::NotChecked => "Not checked".into(),
            SigStatus::Verified => {
                let src = if self.source == SigSource::Catalog { "catalog" } else { "embedded" };
                if self.signer.is_empty() { format!("Valid ({src})") } else { format!("Valid, {} ({src})", self.signer) }
            }
            SigStatus::NoSignature => "Not signed".into(),
            SigStatus::Invalid(code) => format!("Invalid: {} (0x{code:08X})", invalid_reason(*code)),
            SigStatus::Error(e) => format!("Could not be checked: {e}"),
        }
    }
}

pub fn invalid_reason(code: u32) -> &'static str {
    match code {
        0x80096010 => "the file was modified after signing",
        0x800B0101 => "the certificate has expired",
        0x800B0109 => "the root certificate is not trusted",
        0x800B0111 => "the certificate is explicitly distrusted",
        0x800B010C => "the certificate was revoked",
        0x80092026 => "blocked by security settings",
        0x800B0110 => "the certificate is not valid for code signing",
        0x80096019 => "the signature is malformed",
        _ => "the signature did not verify",
    }
}

const TRUST_E_NOSIGNATURE: u32 = 0x800B0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B0001;

static CACHE: Mutex<Option<HashMap<String, (u64, i64, SigInfo)>>> = Mutex::new(None);

/// Cached by path + size + last write time (a changed file is verified again).
pub fn verify_cached(path: &str) -> SigInfo {
    if path.is_empty() {
        return SigInfo::not_checked();
    }
    let key = path.to_lowercase();
    let Some((size, mtime)) = super::util::file_meta(path) else {
        return SigInfo { status: SigStatus::Error("file not accessible".into()), source: SigSource::Unknown, signer: String::new(), checked_ms: super::util::now_ms() };
    };
    if let Some(map) = CACHE.lock().as_ref() {
        if let Some((s, m, info)) = map.get(&key) {
            if *s == size && *m == mtime {
                return info.clone();
            }
        }
    }
    let info = verify(path);
    CACHE.lock().get_or_insert_with(HashMap::new).insert(key, (size, mtime, info.clone()));
    DIRTY.store(true, std::sync::atomic::Ordering::Relaxed);
    info
}

/// The cached result only (no verification).
pub fn peek(path: &str) -> Option<SigInfo> {
    CACHE.lock().as_ref()?.get(&path.to_lowercase()).map(|e| e.2.clone())
}

pub fn verify(path: &str) -> SigInfo {
    let now = super::util::now_ms();
    let (code, signer) = verify_embedded(path);
    if code == 0 {
        return SigInfo { status: SigStatus::Verified, source: SigSource::Embedded, signer, checked_ms: now };
    }
    if code == TRUST_E_NOSIGNATURE || code == TRUST_E_SUBJECT_FORM_UNKNOWN || code == TRUST_E_PROVIDER_UNKNOWN {
        match verify_catalog(path) {
            Some((0, signer)) => SigInfo { status: SigStatus::Verified, source: SigSource::Catalog, signer, checked_ms: now },
            Some((c, _)) => SigInfo { status: SigStatus::Invalid(c), source: SigSource::Catalog, signer: String::new(), checked_ms: now },
            None => SigInfo { status: SigStatus::NoSignature, source: SigSource::None, signer: String::new(), checked_ms: now },
        }
    } else {
        SigInfo { status: SigStatus::Invalid(code), source: SigSource::Embedded, signer: String::new(), checked_ms: now }
    }
}

unsafe fn signer_of(state: HANDLE) -> String {
    use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return String::new();
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
    if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
        return String::new();
    }
    let cert = (*(*sgnr).pasCertChain).pCert;
    if cert.is_null() {
        return String::new();
    }
    let mut buf = vec![0u16; 512];
    let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
    if n <= 1 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..n as usize - 1])
}

fn run_trust(data: &mut WINTRUST_DATA) -> (u32, String) {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let r = WinVerifyTrust(HWND(-1isize as *mut _), &mut action, data as *mut _ as *mut c_void) as u32;
        let signer = if r == 0 { signer_of(data.hWVTStateData) } else { String::new() };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(HWND(-1isize as *mut _), &mut action, data as *mut _ as *mut c_void);
        (r, signer)
    }
}

fn verify_embedded(path: &str) -> (u32, String) {
    let wide = to_wide_null(path);
    let mut file = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(wide.as_ptr()), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(WTD_CACHE_ONLY_URL_RETRIEVAL.0),
        ..Default::default()
    };
    run_trust(&mut data)
}

/// Catalog signature: hash the file the way the catalogs do (SHA-256, then SHA-1 for older
/// catalogs), find a catalog that lists it and verify the member against that catalog.
fn verify_catalog(path: &str) -> Option<(u32, String)> {
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
        CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    let wide = to_wide_null(path);
    unsafe {
        let file = CreateFileW(PCWSTR(wide.as_ptr()), FILE_GENERIC_READ.0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None).ok()?;
        let mut result = None;
        for alg in [windows::core::w!("SHA256"), windows::core::w!("SHA1")] {
            let mut admin: isize = 0;
            if CryptCATAdminAcquireContext2(&mut admin, None, alg, None, 0).is_err() {
                continue;
            }
            let mut size = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, None, 0);
            let mut hash = vec![0u8; size.max(64) as usize];
            size = hash.len() as u32;
            if CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, Some(hash.as_mut_ptr()), 0).is_err() {
                let _ = CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            hash.truncate(size as usize);
            let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, 0, None);
            if cat != 0 {
                let mut info = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                if CryptCATCatalogInfoFromContext(cat, &mut info, 0).is_ok() {
                    let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
                    let tag_w = to_wide_null(&tag);
                    let mut ci = WINTRUST_CATALOG_INFO {
                        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                        pcwszMemberTag: PCWSTR(tag_w.as_ptr()),
                        pcwszMemberFilePath: PCWSTR(wide.as_ptr()),
                        hMemberFile: file,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: hash.len() as u32,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    let mut data = WINTRUST_DATA {
                        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                        dwUIChoice: WTD_UI_NONE,
                        fdwRevocationChecks: WTD_REVOKE_NONE,
                        dwUnionChoice: WTD_CHOICE_CATALOG,
                        Anonymous: WINTRUST_DATA_0 { pCatalog: &mut ci },
                        dwStateAction: WTD_STATEACTION_VERIFY,
                        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(WTD_CACHE_ONLY_URL_RETRIEVAL.0),
                        ..Default::default()
                    };
                    result = Some(run_trust(&mut data));
                }
                let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if result.is_some() {
                break;
            }
        }
        let _ = CloseHandle(file);
        result
    }
}

fn cache_file() -> std::path::PathBuf {
    super::util::data_dir().join("signature_cache.json")
}

static DIRTY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Loads verified results of earlier runs (path + size + write time): a file that didn't
/// change is never verified again, so restarts cost no disk / CPU for signatures.
pub fn load_disk() {
    let Some(v) = std::fs::read(cache_file()).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) else { return };
    let Some(obj) = v.as_object() else { return };
    let mut map = HashMap::new();
    for (k, e) in obj {
        let a = |i: usize| e.get(i);
        let size = a(0).and_then(|x| x.as_u64()).unwrap_or(0);
        let mtime = a(1).and_then(|x| x.as_i64()).unwrap_or(0);
        let code = a(2).and_then(|x| x.as_i64()).unwrap_or(-1);
        let status = match code {
            0 => SigStatus::Verified,
            1 => SigStatus::NoSignature,
            c if c > 1 => SigStatus::Invalid(c as u32),
            _ => continue,
        };
        let source = match a(3).and_then(|x| x.as_u64()) {
            Some(1) => SigSource::Embedded,
            Some(2) => SigSource::Catalog,
            Some(3) => SigSource::None,
            _ => SigSource::Unknown,
        };
        let signer = a(4).and_then(|x| x.as_str()).unwrap_or_default().to_string();
        let checked = a(5).and_then(|x| x.as_i64()).unwrap_or(0);
        map.insert(k.clone(), (size, mtime, SigInfo { status, source, signer, checked_ms: checked }));
    }
    let mut c = CACHE.lock();
    let cur = c.get_or_insert_with(HashMap::new);
    for (k, v) in map {
        cur.entry(k).or_insert(v);
    }
}

pub fn save_disk() {
    if !DIRTY.swap(false, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let guard = CACHE.lock();
    let Some(map) = guard.as_ref() else { return };
    let mut obj = serde_json::Map::new();
    for (k, (size, mtime, info)) in map {
        let code: i64 = match info.status {
            SigStatus::Verified => 0,
            SigStatus::NoSignature => 1,
            SigStatus::Invalid(c) => c as i64,
            _ => continue,
        };
        let src = match info.source {
            SigSource::Embedded => 1,
            SigSource::Catalog => 2,
            SigSource::None => 3,
            SigSource::Unknown => 0,
        };
        obj.insert(k.clone(), serde_json::json!([size, mtime, code, src, info.signer, info.checked_ms]));
    }
    drop(guard);
    let _ = std::fs::write(cache_file(), serde_json::Value::Object(obj).to_string());
}
