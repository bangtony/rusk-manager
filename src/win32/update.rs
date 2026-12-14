//! Self-update from the GitHub releases of `bangtony/rusk-manager` (WinHTTP, no extra crates).
//!
//! Install swaps files in place: a running exe / loaded DLL can be renamed, so each target is
//! moved to `<name>.old` and the downloaded `<name>.new` takes its name. `.old` files are deleted
//! on the next start (`cleanup_old`), or later if another app still has the DLL loaded.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, w};
use windows::Win32::Networking::WinHttp::*;

use super::fs::to_wide_null;

const API_HOST: &str = "api.github.com";
const LATEST: &str = "/repos/bangtony/rusk-manager/releases/latest";
const AGENT: &str = "Rusk-Manager-Updater";
/// Release assets that are installed next to the exe (others are ignored).
const EXE_ASSET: &str = "rusk-manager.exe";

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Update loop test: an exe named like `Rusk Manager test update.exe` always finds an update,
/// downloads the real release, then installs a copy of itself (so the loop goes on). It runs as
/// its own instance (`_testupdate`): own settings and process, no registry integration.
pub fn test_mode() -> bool {
    static TEST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TEST.get_or_init(|| {
        std::env::current_exe().ok().and_then(|p| p.file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase())).is_some_and(|s| s.contains("test update"))
    })
}

/// The version updates compare against. Test instances may pretend to be older with
/// `RUSK_UPDATE_TEST=<version>` (hidden-desktop tests of the update flow).
fn installed_version() -> String {
    if test_mode() {
        return "0.0.0".into();
    }
    if !super::instance::instance_suffix().is_empty() {
        if let Some(v) = std::env::var("RUSK_UPDATE_TEST").ok().filter(|v| !parse_version(v).is_empty()) {
            return v;
        }
    }
    current_version().to_string()
}

#[derive(Clone, Debug)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: String,
    pub assets: Vec<Asset>,
}

fn parse_version(v: &str) -> Vec<u64> {
    v.trim().trim_start_matches(['v', 'V']).split(['.', '-', '+']).map_while(|p| p.parse::<u64>().ok()).collect()
}

/// `a > b` by numeric components ("0.1.10" > "0.1.9").
pub fn is_newer(a: &str, b: &str) -> bool {
    let (mut x, mut y) = (parse_version(a), parse_version(b));
    let n = x.len().max(y.len());
    x.resize(n, 0);
    y.resize(n, 0);
    x > y
}

struct Handle(*mut c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn split_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    Some((host.to_string(), format!("/{path}")))
}

/// GET `https://host/path`; calls `chunk` with each piece of the body and the total length
/// (0 when unknown). Follows redirects (GitHub asset downloads redirect to their CDN).
fn get(host: &str, path: &str, accept: &str, mut chunk: impl FnMut(&[u8], u64) -> Result<(), String>) -> Result<(), String> {
    let err = |what: &str| format!("{what} failed ({})", windows::core::Error::from_win32().code().0);
    unsafe {
        let agent = to_wide_null(AGENT);
        let session = Handle(WinHttpOpen(PCWSTR(agent.as_ptr()), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0));
        if session.0.is_null() {
            return Err(err("Connection"));
        }
        let _ = WinHttpSetTimeouts(session.0, 15_000, 15_000, 30_000, 30_000);
        let host_w = to_wide_null(host);
        let connect = Handle(WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), 443, 0));
        if connect.0.is_null() {
            return Err(err("Connection"));
        }
        let path_w = to_wide_null(path);
        let request = Handle(WinHttpOpenRequest(connect.0, w!("GET"), PCWSTR(path_w.as_ptr()), PCWSTR::null(), PCWSTR::null(), std::ptr::null(), WINHTTP_FLAG_SECURE));
        if request.0.is_null() {
            return Err(err("Request"));
        }
        let headers: Vec<u16> = format!("Accept: {accept}\r\n").encode_utf16().collect();
        let _ = WinHttpAddRequestHeaders(request.0, &headers, WINHTTP_ADDREQ_FLAG_ADD);
        WinHttpSendRequest(request.0, None, None, 0, 0, 0).map_err(|_| err("Request"))?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut()).map_err(|_| err("Response"))?;
        let mut status = 0u32;
        let mut len = 4u32;
        let _ = WinHttpQueryHeaders(request.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, PCWSTR::null(), Some(&mut status as *mut u32 as *mut c_void), &mut len, std::ptr::null_mut());
        if status == 404 {
            return Err("No releases on GitHub yet".into());
        }
        if status != 200 {
            return Err(format!("Server answered {status}"));
        }
        let mut total = 0u64;
        let mut len = 8u32;
        let _ = WinHttpQueryHeaders(request.0, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER64, PCWSTR::null(), Some(&mut total as *mut u64 as *mut c_void), &mut len, std::ptr::null_mut());
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            WinHttpReadData(request.0, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut read).map_err(|_| err("Download"))?;
            if read == 0 {
                break;
            }
            chunk(&buf[..read as usize], total)?;
        }
    }
    Ok(())
}

/// The latest release, if it is newer than this build.
pub fn check() -> Result<Option<Release>, String> {
    let mut body = Vec::new();
    get(API_HOST, LATEST, "application/vnd.github+json", |c, _| {
        body.extend_from_slice(c);
        Ok(())
    })?;
    let json: serde_json::Value = serde_json::from_slice(&body).map_err(|_| "Unexpected answer from GitHub".to_string())?;
    let version = json["tag_name"].as_str().unwrap_or_default().trim_start_matches(['v', 'V']).to_string();
    let assets: Vec<Asset> = json["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let name = x["name"].as_str()?.to_string();
                    if name.contains(['\\', '/', '\0']) || name.contains("..") {
                        return None;
                    }
                    let lower = name.to_ascii_lowercase();
                    (lower == EXE_ASSET || (lower.ends_with(".dll") && !test_mode())).then(|| Asset { name, url: x["browser_download_url"].as_str().unwrap_or_default().to_string(), size: x["size"].as_u64().unwrap_or(0) })
                })
                .collect()
        })
        .unwrap_or_default();
    if version.is_empty() || !is_newer(&version, &installed_version()) {
        return Ok(None);
    }
    if !assets.iter().any(|a| a.name.eq_ignore_ascii_case(EXE_ASSET)) {
        return Ok(None);
    }
    Ok(Some(Release { version, assets }))
}

fn exe_path() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| e.to_string())
}

fn target_for(asset: &Asset, exe: &Path) -> PathBuf {
    if asset.name.eq_ignore_ascii_case(EXE_ASSET) {
        exe.to_path_buf()
    } else {
        exe.with_file_name(&asset.name)
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Downloads every asset to `<target>.new` next to its target; `progress` gets 0.0..=1.0.
pub fn download(release: &Release, mut progress: impl FnMut(f32)) -> Result<(), String> {
    let exe = exe_path()?;
    let total: u64 = release.assets.iter().map(|a| a.size).sum::<u64>().max(1);
    let mut done = 0u64;
    for asset in &release.assets {
        let staged = with_suffix(&target_for(asset, &exe), ".new");
        let (host, path) = split_url(&asset.url).ok_or("Bad download address")?;
        let host_l = host.to_ascii_lowercase();
        if host_l != "github.com" && !host_l.ends_with(".githubusercontent.com") {
            return Err("Refused download from unexpected host".into());
        }
        const MAX_ASSET: u64 = 256 * 1024 * 1024;
        if asset.size > MAX_ASSET {
            return Err(format!("{} exceeds maximum update size", asset.name));
        }
        let mut data = Vec::with_capacity((asset.size as usize).min(MAX_ASSET as usize));
        get(&host, &path, "application/octet-stream", |c, _| {
            if data.len() as u64 + c.len() as u64 > MAX_ASSET {
                return Err("Update download exceeded size limit".into());
            }
            data.extend_from_slice(c);
            done += c.len() as u64;
            progress((done as f32 / total as f32).min(1.0));
            Ok(())
        })?;
        if (asset.size != 0 && data.len() as u64 != asset.size) || !data.starts_with(b"MZ") {
            return Err(format!("{} is damaged, try again", asset.name));
        }
        std::fs::write(&staged, &data).map_err(|e| format!("Cannot write {}: {e}", staged.display()))?;
        if test_mode() && asset.name.eq_ignore_ascii_case(EXE_ASSET) {
            std::fs::copy(&exe, &staged).map_err(|e| format!("Cannot write {}: {e}", staged.display()))?;
        }
    }
    progress(1.0);
    Ok(())
}

/// Puts the downloaded `.new` files in place (old ones become `.old`); rolls back on failure.
pub fn install(release: &Release) -> Result<(), String> {
    let exe = exe_path()?;
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut placed: Vec<PathBuf> = Vec::new();
    let rollback = |moved: &[(PathBuf, PathBuf)], placed: &[PathBuf]| {
        for p in placed {
            let _ = std::fs::remove_file(p);
        }
        for (target, old) in moved.iter().rev() {
            let _ = std::fs::rename(old, target);
        }
    };
    for asset in &release.assets {
        let target = target_for(asset, &exe);
        let staged = with_suffix(&target, ".new");
        if target.exists() {
            let mut old = with_suffix(&target, ".old");
            if old.exists() && std::fs::remove_file(&old).is_err() {
                // Still loaded somewhere (a DLL in another app): use a fresh name.
                old = with_suffix(&target, &format!(".{}.old", std::process::id()));
            }
            if let Err(e) = std::fs::rename(&target, &old) {
                rollback(&moved, &placed);
                return Err(format!("Cannot replace {}: {e}", target.display()));
            }
            moved.push((target.clone(), old));
        }
        if let Err(e) = std::fs::rename(&staged, &target) {
            rollback(&moved, &placed);
            return Err(format!("Cannot install {}: {e}", target.display()));
        }
        placed.push(target);
    }
    Ok(())
}

/// Removes `.old` / `.new` leftovers of earlier updates next to the exe (skips files in use).
pub fn cleanup_old() {
    let Ok(exe) = exe_path() else { return };
    let Some(dir) = exe.parent() else { return };
    let stem = exe.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let Ok(read) = std::fs::read_dir(dir) else { return };
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let ours = name.starts_with(&stem) || name.starts_with("rexplorer_dialogs.dll");
        if ours && (name.ends_with(".old") || name.ends_with(".new")) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Starts the freshly installed exe once this process has exited (`--wait-pid`).
/// `background`: start again without a window (the update was installed in the background).
pub fn relaunch(background: bool) -> Result<(), String> {
    let exe = exe_path()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--wait-pid").arg(std::process::id().to_string());
    if background {
        cmd.arg("--background");
    }
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// `--wait-pid <pid>`: waits (up to 15 s) for the updating process to exit before starting.
pub fn wait_for_previous() {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    let args: Vec<String> = std::env::args().collect();
    let Some(pid) = args.iter().position(|a| a == "--wait-pid").and_then(|i| args.get(i + 1)).and_then(|p| p.parse::<u32>().ok()) else { return };
    unsafe {
        if let Ok(h) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            WaitForSingleObject(h, 15_000);
            let _ = CloseHandle(h);
        }
    }
}
