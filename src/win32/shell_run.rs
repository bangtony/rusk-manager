//! "Run new task" (the shell's Run dialog) and opening URIs / folders.

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use super::fs::to_wide_null;

/// shell32 ordinal 61: `RunFileDlg(hwnd, icon, directory, title, description, flags)`.
pub fn run_dialog(hwnd: isize) {
    type RunFileDlg = unsafe extern "system" fn(HWND, isize, PCWSTR, PCWSTR, PCWSTR, u32);
    unsafe {
        let Ok(lib) = LoadLibraryW(w!("shell32.dll")) else { return };
        let Some(f) = GetProcAddress(lib, windows::core::PCSTR(61 as *const u8)) else { return };
        let f: RunFileDlg = std::mem::transmute(f);
        f(
            HWND(hwnd as *mut _),
            0,
            PCWSTR::null(),
            w!("Create new task"),
            w!("Type the name of a program, folder, document, or Internet resource, and Windows will open it for you."),
            0,
        );
    }
}

pub fn open(target: &str) {
    let t = to_wide_null(target);
    unsafe {
        ShellExecuteW(HWND::default(), w!("open"), PCWSTR(t.as_ptr()), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL);
    }
}

/// The folder window with the file selected ("Open file location"): File Rexplorer when it is
/// the default file manager (its Directory verb), otherwise File Explorer. Both take
/// `/select,"<path>"`.
pub fn reveal(path: &str) {
    let args = to_wide_null(&format!("/select,\"{path}\""));
    let exe = file_rexplorer_exe().unwrap_or_else(|| "explorer.exe".to_string());
    let exe = to_wide_null(&exe);
    unsafe {
        ShellExecuteW(HWND::default(), w!("open"), PCWSTR(exe.as_ptr()), PCWSTR(args.as_ptr()), PCWSTR::null(), SW_SHOWNORMAL);
    }
}

fn classes_value(key: &str) -> Option<String> {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
    let key = to_wide_null(&format!(r"Software\Classes\{key}"));
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    unsafe { RegGetValueW(HKEY_CURRENT_USER, PCWSTR(key.as_ptr()), PCWSTR::null(), RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr() as *mut _), Some(&mut size)).ok().ok()? };
    Some(super::fs::from_wide(&buf))
}

/// File Rexplorer's exe when Options > Default file manager is on.
fn file_rexplorer_exe() -> Option<String> {
    if classes_value(r"Directory\shell")?.as_str() != "FileRexplorer" {
        return None;
    }
    let command = classes_value(r"Directory\shell\FileRexplorer\command")?;
    let exe = command.strip_prefix('"')?.split('"').next()?.to_string();
    std::path::Path::new(&exe).is_file().then_some(exe)
}

/// The file's Properties sheet.
pub fn properties(path: &str) {
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOW};
    let file = to_wide_null(path);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_INVOKEIDLIST,
        lpVerb: w!("properties"),
        lpFile: PCWSTR(file.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe {
        let _ = ShellExecuteExW(&mut info);
    }
}

/// A simple information message box owned by the window.
pub fn message(hwnd: isize, title: &str, text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};
    let t = to_wide_null(title);
    let m = to_wide_null(text);
    unsafe {
        MessageBoxW(HWND(hwnd as *mut _), PCWSTR(m.as_ptr()), PCWSTR(t.as_ptr()), MB_OK | MB_ICONINFORMATION);
    }
}

/// "Always on top".
pub fn set_topmost(hwnd: isize, on: bool) {
    use windows::Win32::UI::WindowsAndMessaging::{SetWindowPos, HWND_NOTOPMOST, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE};
    unsafe {
        let _ = SetWindowPos(HWND(hwnd as *mut _), if on { HWND_TOPMOST } else { HWND_NOTOPMOST }, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }
}

/// "Minimize on use": Task Manager minimizes itself after "Switch to".
pub fn minimize(hwnd: isize) {
    use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_MINIMIZE};
    unsafe {
        let _ = ShowWindow(HWND(hwnd as *mut _), SW_MINIMIZE);
    }
}

/// A Yes / No question (Efficiency mode confirmation). Returns true for Yes.
pub fn ask(hwnd: isize, title: &str, text: &str) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDOK, MB_ICONWARNING, MB_OKCANCEL};
    let t = to_wide_null(title);
    let m = to_wide_null(text);
    unsafe { MessageBoxW(HWND(hwnd as *mut _), PCWSTR(m.as_ptr()), PCWSTR(t.as_ptr()), MB_OKCANCEL | MB_ICONWARNING) == IDOK }
}

/// "Scan with Microsoft Defender": a custom scan of one file in a console window that shows the
/// result.
pub fn defender_scan(path: &str) {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let mpcmd = format!(r"{pf}\Windows Defender\MpCmdRun.exe");
    let args = to_wide_null(&format!("/k \"\"{mpcmd}\" -Scan -ScanType 3 -File \"{path}\"\""));
    unsafe {
        ShellExecuteW(HWND::default(), w!("open"), w!("cmd.exe"), PCWSTR(args.as_ptr()), PCWSTR::null(), SW_SHOWNORMAL);
    }
}

/// Folder picker (IFileOpenDialog, FOS_PICKFOLDERS); blocks, call it off the UI thread.
pub fn pick_folder(owner: isize, title: &str) -> Option<String> {
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
    use windows::Win32::UI::Shell::{FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, SIGDN_FILESYSPATH};
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let result = (|| {
            let dlg: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let opts = dlg.GetOptions().ok()?;
            dlg.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM).ok()?;
            let t = to_wide_null(title);
            let _ = dlg.SetTitle(PCWSTR(t.as_ptr()));
            dlg.Show(HWND(owner as *mut _)).ok()?;
            let item = dlg.GetResult().ok()?;
            let p = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let s = p.to_string().ok();
            CoTaskMemFree(Some(p.0 as *const _));
            s
        })();
        CoUninitialize();
        result
    }
}

/// File picker with multi-select (IFileOpenDialog); blocks, call it off the UI thread.
pub fn pick_files(owner: isize, title: &str) -> Vec<String> {
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
    use windows::Win32::UI::Shell::{FileOpenDialog, IFileOpenDialog, FOS_ALLOWMULTISELECT, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, SIGDN_FILESYSPATH};
    let mut out = Vec::new();
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let _ = (|| -> Option<()> {
            let dlg: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let opts = dlg.GetOptions().ok()?;
            dlg.SetOptions(opts | FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM).ok()?;
            let t = to_wide_null(title);
            let _ = dlg.SetTitle(PCWSTR(t.as_ptr()));
            dlg.Show(HWND(owner as *mut _)).ok()?;
            let items = dlg.GetResults().ok()?;
            for i in 0..items.GetCount().ok()? {
                let item = items.GetItemAt(i).ok()?;
                let p = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
                if let Ok(s) = p.to_string() {
                    out.push(s);
                }
                CoTaskMemFree(Some(p.0 as *const _));
            }
            Some(())
        })();
        CoUninitialize();
    }
    out
}
