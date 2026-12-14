//! Settings > Windows > Replace Task Manager: like Process Explorer, Rusk Manager registers itself
//! as the "Debugger" of taskmgr.exe (Image File Execution Options), so Ctrl+Shift+Esc, the taskbar
//! menu and Ctrl+Alt+Del start it instead. The key is under HKLM: writing it needs administrator
//! rights, so the change runs in an elevated copy (`--replace-taskmgr on|off`, one UAC prompt).
//! Test instances (`RUSK_INSTANCE`) never touch it.

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HWND, WAIT_OBJECT_0};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
};

use super::fs::to_wide_null;

const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe";

fn is_test_instance() -> bool {
    !super::instance::instance_suffix().is_empty()
}

fn exe_path() -> String {
    std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
}

fn debugger_value() -> Option<String> {
    let key = to_wide_null(IFEO);
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), w!("Debugger"), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, None, Some(buf.as_mut_ptr() as *mut _), Some(&mut size)).ok().ok()?;
    }
    Some(super::fs::from_wide(&buf))
}

/// Task Manager currently opens this Rusk Manager.
pub fn replace_enabled() -> bool {
    let exe = exe_path().to_ascii_lowercase();
    debugger_value().is_some_and(|v| !exe.is_empty() && v.to_ascii_lowercase().contains(&exe))
}

/// Writes or removes the Debugger value (needs administrator rights).
fn write_replace(on: bool) -> Result<(), String> {
    let key = to_wide_null(IFEO);
    let mut hkey = HKEY::default();
    unsafe {
        let r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), 0, PCWSTR::null(), REG_OPTION_NON_VOLATILE, KEY_WRITE | KEY_WOW64_64KEY, None, &mut hkey, None);
        if r != ERROR_SUCCESS {
            return Err(format!("Registry error {}", r.0));
        }
        let result = if on {
            let value = to_wide_null(&format!("\"{}\"", exe_path()));
            let bytes = std::slice::from_raw_parts(value.as_ptr() as *const u8, value.len() * 2);
            RegSetValueExW(hkey, w!("Debugger"), 0, REG_SZ, Some(bytes))
        } else {
            // Remove only our own value.
            if replace_enabled() {
                RegDeleteValueW(hkey, w!("Debugger"))
            } else {
                ERROR_SUCCESS
            }
        };
        let _ = RegCloseKey(hkey);
        if result != ERROR_SUCCESS {
            return Err(format!("Registry error {}", result.0));
        }
    }
    Ok(())
}

/// `--replace-taskmgr on|off` (the elevated copy). Returns the exit code.
pub fn run_cli(on: bool) -> i32 {
    match write_replace(on) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Turns the replacement on or off: directly when already elevated, otherwise through an
/// elevated copy of Rusk Manager (UAC prompt). Blocks until done; call it off the UI thread.
pub fn set_replace(owner: isize, on: bool) -> Result<(), String> {
    if is_test_instance() {
        return Ok(());
    }
    if write_replace(on).is_ok() {
        return Ok(());
    }
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let exe = to_wide_null(&exe_path());
    let params = to_wide_null(if on { "--replace-taskmgr on" } else { "--replace-taskmgr off" });
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: HWND(owner as *mut _),
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe {
        ShellExecuteExW(&mut info).map_err(|_| "Administrator permission was not given".to_string())?;
        if info.hProcess.is_invalid() {
            return Err("Could not start the elevated helper".into());
        }
        let mut code = 1u32;
        if WaitForSingleObject(info.hProcess, 30_000) == WAIT_OBJECT_0 {
            let _ = GetExitCodeProcess(info.hProcess, &mut code);
        }
        let _ = CloseHandle(info.hProcess);
        if code == 0 {
            Ok(())
        } else {
            Err("The registry could not be changed".into())
        }
    }
}

/// Background protection starts with Windows while Rusk Manager replaces Task Manager:
/// `HKCU\...\Run\Rusk Manager = "<exe>" --background` (removed when the replacement is off).
pub fn sync_autostart() {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_SET_VALUE, RegOpenKeyExW};
    if is_test_instance() {
        return;
    }
    let want = replace_enabled();
    let run = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let mut hkey = HKEY::default();
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(run.as_ptr()), 0, KEY_SET_VALUE, &mut hkey) != ERROR_SUCCESS {
            return;
        }
        if want {
            let value = to_wide_null(&format!("\"{}\" --background", exe_path()));
            let bytes = std::slice::from_raw_parts(value.as_ptr() as *const u8, value.len() * 2);
            let _ = RegSetValueExW(hkey, w!("Rusk Manager"), 0, REG_SZ, Some(bytes));
        } else {
            let _ = RegDeleteValueW(hkey, w!("Rusk Manager"));
        }
        let _ = RegCloseKey(hkey);
    }
}
