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
    /// A file of an installed MSIX / Store package: covered by the package signature
    /// (AppxSignature.p7x), which Windows verified at install time; the package folder is
    /// writable only by the system.
    Package,
    None,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct SigInfo {
    pub status: SigStatus,
    pub source: SigSource,
    /// Signer subject from the verified chain (not the version resource's CompanyName).
    pub signer: String,
    /// Verified leaf is a Microsoft publisher AND chains to a trusted Microsoft root CA.
    pub ms_chain: bool,
    pub checked_ms: i64,
}

impl SigInfo {
    pub fn not_checked() -> SigInfo {
        SigInfo { status: SigStatus::NotChecked, source: SigSource::Unknown, signer: String::new(), ms_chain: false, checked_ms: 0 }
    }
    pub fn verified(&self) -> bool {
        self.status == SigStatus::Verified
    }
    pub fn microsoft(&self) -> bool {
        self.verified() && self.ms_chain
    }
    /// Definitely unsigned or broken (NotChecked / Error are unknown, not "unsigned").
    pub fn bad(&self) -> bool {
        matches!(self.status, SigStatus::NoSignature | SigStatus::Invalid(_))
    }
    pub fn describe(&self) -> String {
        match &self.status {
            SigStatus::NotChecked => "Not checked".into(),
            SigStatus::Verified => {
                let src = match self.source {
                    SigSource::Catalog => "catalog",
                    SigSource::Package => "Store package",
                    _ => "embedded",
                };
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

/// Maximum age of a cached signature verification (14 days).
const CACHE_TTL_MS: i64 = 14 * 86_400_000;

/// Cached by path + size + last write time (a changed file or expired cache entry is verified
/// again). Entries loaded from disk are marked `from_disk = true` so Microsoft claims in
/// user-writable folders are always re-verified live at least once per session.
static CACHE: Mutex<Option<HashMap<String, (u64, i64, SigInfo, bool)>>> = Mutex::new(None);

/// Cached by path + size + last write time (a changed file is verified again).
pub fn verify_cached(path: &str) -> SigInfo {
    if path.is_empty() {
        return SigInfo::not_checked();
    }
    let key = path.to_lowercase();
    let now = super::util::now_ms();
    let Some((size, mtime)) = super::util::file_meta(path) else {
        return SigInfo { status: SigStatus::Error("file not accessible".into()), source: SigSource::Unknown, signer: String::new(), ms_chain: false, checked_ms: now };
    };
    if let Some(map) = CACHE.lock().as_ref() {
        if let Some((s, m, info, from_disk)) = map.get(&key) {
            let fresh = info.checked_ms > 0 && now.saturating_sub(info.checked_ms) < CACHE_TTL_MS;
            let suspicious_disk_claim = *from_disk && info.microsoft() && super::util::user_writable(&key);
            if *s == size && *m == mtime && fresh && !suspicious_disk_claim {
                return info.clone();
            }
        }
    }
    let info = verify(path);
    CACHE.lock().get_or_insert_with(HashMap::new).insert(key, (size, mtime, info.clone(), false));
    DIRTY.store(true, std::sync::atomic::Ordering::Relaxed);
    info
}

/// The cached result only (no verification).
pub fn peek(path: &str) -> Option<SigInfo> {
    CACHE.lock().as_ref()?.get(&path.to_lowercase()).map(|e| e.2.clone())
}

pub fn verify(path: &str) -> SigInfo {
    let now = super::util::now_ms();
    let (code, signer, ms_chain) = verify_embedded(path);
    if code == 0 {
        return SigInfo { status: SigStatus::Verified, source: SigSource::Embedded, signer, ms_chain, checked_ms: now };
    }
    if code == TRUST_E_NOSIGNATURE || code == TRUST_E_SUBJECT_FORM_UNKNOWN || code == TRUST_E_PROVIDER_UNKNOWN {
        match verify_catalog(path) {
            Some((0, signer, ms_chain)) => SigInfo { status: SigStatus::Verified, source: SigSource::Catalog, signer, ms_chain, checked_ms: now },
            Some((c, _, _)) => SigInfo { status: SigStatus::Invalid(c), source: SigSource::Catalog, signer: String::new(), ms_chain: false, checked_ms: now },
            None => match package_signer(path) {
                // The package signature was verified by Windows at install; a Microsoft
                // publisher there is a Microsoft-signed component.
                Some(signer) => {
                    let ms = signer.to_lowercase().starts_with("microsoft");
                    SigInfo { status: SigStatus::Verified, source: SigSource::Package, signer, ms_chain: ms, checked_ms: now }
                }
                None => SigInfo { status: SigStatus::NoSignature, source: SigSource::None, signer: String::new(), ms_chain: false, checked_ms: now },
            },
        }
    } else {
        SigInfo { status: SigStatus::Invalid(code), source: SigSource::Embedded, signer: String::new(), ms_chain: false, checked_ms: now }
    }
}

/// For a file inside `Program Files\WindowsApps\<package>\` (with the package signature
/// AppxSignature.p7x) or `Windows\SystemApps\<package>\`: the publisher (CN) from the package
/// manifest. Only the system can write to these folders.
fn package_signer(path: &str) -> Option<String> {
    let pl = path.to_lowercase();
    let d = super::util::dirs();
    let roots: Vec<String> = d.program_files.iter().map(|pf| format!(r"{pf}\windowsapps\")).chain(std::iter::once(format!(r"{}\systemapps\", d.windows))).collect();
    let root = roots.iter().find(|r| pl.starts_with(r.as_str()))?;
    let rest = &path[root.len()..];
    let pkg = rest.split('\\').next().filter(|p| !p.is_empty())?;
    let pkg_dir = std::path::Path::new(&path[..root.len()]).join(pkg);
    if root.contains("windowsapps") && !pkg_dir.join("AppxSignature.p7x").is_file() {
        return None;
    }
    let manifest = std::fs::read_to_string(pkg_dir.join("AppxManifest.xml")).ok()?;
    let i = manifest.find("<Identity")?;
    let tag = &manifest[i..i + manifest[i..].find('>')?];
    let j = tag.find("Publisher=\"")? + 11;
    let publisher = &tag[j..j + tag[j..].find('"')?];
    let cn = publisher.split(',').find_map(|p| p.trim().strip_prefix("CN=")).unwrap_or(publisher);
    Some(cn.trim().to_string())
}

pub(crate) fn is_microsoft_chain(leaf: &str, root: &str) -> bool {
    let leaf_l = leaf.trim().to_ascii_lowercase();
    let root_l = root.trim().to_ascii_lowercase();
    let leaf_ok = (leaf_l == "microsoft corporation" || leaf_l.starts_with("microsoft ")) && !leaf_l.contains("test");
    let root_ok = root_l.starts_with("microsoft ") && (root_l.contains("root") || root_l.contains("authority")) && !root_l.contains("test");
    leaf_ok && root_ok
}

unsafe fn cert_simple_name(cert: *const windows::Win32::Security::Cryptography::CERT_CONTEXT) -> String {
    use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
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

unsafe fn signer_of(state: HANDLE) -> (String, bool) {
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return (String::new(), false);
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
    if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
        return (String::new(), false);
    }
    let chain = std::slice::from_raw_parts((*sgnr).pasCertChain, (*sgnr).csCertChain as usize);
    let leaf = cert_simple_name(chain[0].pCert);
    let root = cert_simple_name(chain[chain.len() - 1].pCert);
    let ms = is_microsoft_chain(&leaf, &root);
    (leaf, ms)
}

fn run_trust(data: &mut WINTRUST_DATA) -> (u32, String, bool) {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let r = WinVerifyTrust(HWND(-1isize as *mut _), &mut action, data as *mut _ as *mut c_void) as u32;
        let (signer, ms) = if r == 0 { signer_of(data.hWVTStateData) } else { (String::new(), false) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(HWND(-1isize as *mut _), &mut action, data as *mut _ as *mut c_void);
        (r, signer, ms)
    }
}

fn verify_embedded(path: &str) -> (u32, String, bool) {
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
fn verify_catalog(path: &str) -> Option<(u32, String, bool)> {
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
    super::util::data_dir().join("signature_cache.dat")
}

static DIRTY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Loads DPAPI-sealed verified results of earlier runs (path + size + write time). Tampered or
/// unsealed files are discarded and rebuilt fresh.
pub fn load_disk() {
    // Clean up any legacy plaintext signature_cache.json from older versions.
    let legacy = super::util::data_dir().join("signature_cache.json");
    if legacy.exists() {
        let _ = std::fs::remove_file(legacy);
    }
    let Ok(raw) = std::fs::read(cache_file()) else { return };
    let bytes = match super::util::open_cache("sig-cache", &raw) {
        Ok(b) => b,
        Err(tampered) => {
            if tampered {
                super::quarantine::audit("CACHE_TAMPERED", "signature_cache.dat failed DPAPI verification; rebuilding");
            }
            return;
        }
    };
    let Some(v) = serde_json::from_slice::<serde_json::Value>(&bytes).ok() else { return };
    let Some(obj) = v.as_object() else { return };
    let now = super::util::now_ms();
    let mut map = HashMap::new();
    for (k, e) in obj {
        let a = |i: usize| e.get(i);
        let size = a(0).and_then(|x| x.as_u64()).unwrap_or(0);
        let mtime = a(1).and_then(|x| x.as_i64()).unwrap_or(0);
        let code = a(2).and_then(|x| x.as_i64()).unwrap_or(-1);
        let status = match code {
            0 => SigStatus::Verified,
            // Store-package files were "not signed" before package signatures were checked.
            1 if k.contains(r"\windowsapps\") || k.contains(r"\systemapps\") => continue,
            1 => SigStatus::NoSignature,
            c if c > 1 => SigStatus::Invalid(c as u32),
            _ => continue,
        };
        let source = match a(3).and_then(|x| x.as_u64()) {
            Some(1) => SigSource::Embedded,
            Some(2) => SigSource::Catalog,
            Some(3) => SigSource::None,
            Some(4) => SigSource::Package,
            _ => SigSource::Unknown,
        };
        let signer = a(4).and_then(|x| x.as_str()).unwrap_or_default().to_string();
        let checked = a(5).and_then(|x| x.as_i64()).unwrap_or(0);
        let ms_chain = a(6).and_then(|x| x.as_bool()).unwrap_or(false);
        if checked <= 0 || now.saturating_sub(checked) >= CACHE_TTL_MS {
            continue;
        }
        map.insert(k.clone(), (size, mtime, SigInfo { status, source, signer, ms_chain, checked_ms: checked }, true));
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
    for (k, (size, mtime, info, _)) in map {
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
            SigSource::Package => 4,
            SigSource::Unknown => 0,
        };
        obj.insert(k.clone(), serde_json::json!([size, mtime, code, src, info.signer, info.checked_ms, info.ms_chain]));
    }
    drop(guard);
    let plain = serde_json::Value::Object(obj).to_string();
    if let Ok(sealed) = super::util::seal_cache("sig-cache", plain.as_bytes()) {
        let _ = std::fs::write(cache_file(), sealed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microsoft_chain_validation() {
        assert!(is_microsoft_chain("Microsoft Windows", "Microsoft Root Certificate Authority 2010"));
        assert!(is_microsoft_chain("Microsoft Corporation", "Microsoft Root Certificate Authority 2011"));
        assert!(is_microsoft_chain("Microsoft Windows Publisher", "Microsoft Root Authority"));
        // Reject look-alike prefix, rogue roots, and test roots.
        assert!(!is_microsoft_chain("Microsoftware Inc", "Microsoft Root Certificate Authority 2010"));
        assert!(!is_microsoft_chain("Microsoft Windows", "Rogue Local Root CA"));
        assert!(!is_microsoft_chain("Microsoft Windows", "Microsoft Testing Root Certificate Authority 2010"));
        assert!(!is_microsoft_chain("Microsoft Test Signing", "Microsoft Root Certificate Authority 2010"));
    }

    #[test]
    fn real_windows_binaries_verify_as_microsoft() {
        let s32 = &super::super::util::dirs().system32;
        for bin in ["svchost.exe", "cmd.exe", "notepad.exe", r"WindowsPowerShell\v1.0\powershell.exe"] {
            let p = format!(r"{s32}\{bin}");
            if std::path::Path::new(&p).exists() {
                let info = verify(&p);
                assert!(info.verified(), "{p} should verify, got: {:?}", info);
                assert!(info.microsoft(), "{p} should be Microsoft-chained, got: {:?}", info);
            }
        }
    }
}
