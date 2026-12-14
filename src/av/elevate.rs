//! Actions that need administrator rights run in an elevated copy of Rusk Manager (one UAC
//! prompt), with a narrow command set — never a generic "run anything" (guide §21.1, §33.1).

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HWND, WAIT_OBJECT_0};

use super::persistence::{Entry, Removal};
use crate::win32::fs::to_wide_null;

/// Quotes one argument according to Windows `CommandLineToArgvW` rules (handles embedded quotes
/// and trailing backslashes cleanly).
pub(crate) fn quote(a: &str) -> String {
    if !a.is_empty() && !a.chars().any(|c| c == ' ' || c == '\t' || c == '"' || c == '\n' || c == '\r') {
        return a.to_string();
    }
    let mut out = String::with_capacity(a.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in a.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..backslashes * 2 + 1 {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            c => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn run(args: &[&str]) -> Result<(), String> {
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    if !crate::win32::instance::instance_suffix().is_empty() {
        return Err("Test instances don't elevate".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.to_string_lossy().to_string();
    let exe_w = to_wide_null(&exe);
    let params = to_wide_null(&args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: HWND::default(),
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe_w.as_ptr()),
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
        if WaitForSingleObject(info.hProcess, 60_000) == WAIT_OBJECT_0 {
            let _ = GetExitCodeProcess(info.hProcess, &mut code);
        }
        let _ = CloseHandle(info.hProcess);
        if code == 0 { Ok(()) } else { Err(format!("The elevated action failed (code {code})")) }
    }
}

pub fn remove(e: &Entry) -> Result<String, String> {
    match &e.removal {
        Removal::RegValue { root, path, name, view } => run(&["--av-remove-value", &root.to_string(), &view.to_string(), path, name]).map(|_| format!("Deleted {path}\\{name} (elevated)")),
        Removal::Service(name) => run(&["--av-disable-service", name]).map(|_| format!("Service {name} disabled (elevated)")),
        Removal::Task(name) => run(&["--av-disable-task", name]).map(|_| format!("Task {name} disabled (elevated)")),
        Removal::File(p) => run(&["--av-quarantine", p]).map(|_| format!("{p} quarantined (elevated)")),
        Removal::DefenderExclusion(k, v) => run(&["--av-remove-exclusion", k, v]).map(|_| format!("Defender exclusion {v} removed (elevated)")),
        Removal::None => Err("This entry can't be removed from here".into()),
    }
}

/// The elevated side (`rusk-manager.exe --av-… args`). Returns the exit code.
pub fn cli(args: &[String]) -> Option<i32> {
    let i = args.iter().position(|a| a.starts_with("--av-"))?;
    let cmd = args[i].as_str();
    let a = |k: usize| args.get(i + k).cloned().unwrap_or_default();
    let mk = |kind: &'static str, removal: Removal| {
        let mut e = Entry { id: String::new(), kind, location: String::new(), name: String::new(), command: String::new(), target: String::new(), extra_target: None, enabled: true, technique: "", removal, change: "", first_seen_ms: 0, signer: String::new(), finding: None };
        e.name = kind.into();
        e
    };
    let r = match cmd {
        "--av-remove-value" => super::persistence::remove(&mk("Registry", Removal::RegValue { root: a(1).parse().unwrap_or(1), view: a(2).parse().unwrap_or(64), path: a(3), name: a(4) })).map(|_| ()),
        "--av-disable-service" => super::persistence::remove(&mk("Service", Removal::Service(a(1)))).map(|_| ()),
        "--av-remove-exclusion" => super::persistence::remove(&mk("Defender exclusion", Removal::DefenderExclusion(a(1), a(2)))).map(|_| ()),
        "--av-disable-task" => super::persistence::remove(&mk("Task", Removal::Task(a(1)))).map(|_| ()),
        "--av-qjob" => {
            unsafe {
                let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED);
            }
            return Some(super::quarantine::run_job(&a(1), &a(2), &a(3)));
        }
        "--av-quarantine" => {
            unsafe {
                let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED);
            }
            super::quarantine::quarantine_file(&a(1), &["USER_ACTION".into()], "User action (elevated)").map(|_| ())
        }
        _ => return None,
    };
    Some(if r.is_ok() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_handles_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote("simple"), "simple");
        assert_eq!(quote(r"C:\Program Files\App\"), r#""C:\Program Files\App\\""#);
        assert_eq!(quote(r#"a "b" c"#), r#""a \"b\" c""#);
        assert_eq!(quote(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote(""), "\"\"");
    }
}
