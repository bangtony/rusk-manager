//! Windows services (Service Control Manager).

use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_STATE_ALL, SERVICE_WIN32,
};

#[derive(Clone, Debug)]
pub struct Service {
    pub name: String,
    pub display: String,
    pub pid: u32,
    pub state: u32,
    /// The svchost group (`-k <group>`) of a shared service, else empty (Task Manager's "Group").
    pub group: String,
}

impl Service {
    pub fn status(&self) -> &'static str {
        match self.state {
            4 => "Running",
            1 => "Stopped",
            2 => "Starting",
            3 => "Stopping",
            7 => "Paused",
            _ => "",
        }
    }
}

/// Services with their svchost group (one config query each: for the Services page).
pub fn services_with_groups() -> Vec<Service> {
    let mut list = services();
    for s in &mut list {
        s.group = service_group(&s.name).unwrap_or_default();
    }
    list
}

pub fn services() -> Vec<Service> {
    let mut out = Vec::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else { return out };
        let mut needed = 0u32;
        let mut count = 0u32;
        let mut resume = 0u32;
        let _ = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, None, &mut needed, &mut count, Some(&mut resume), PCWSTR::null());
        let mut buf = vec![0u8; needed as usize + 4096];
        resume = 0;
        if EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, Some(&mut buf), &mut needed, &mut count, Some(&mut resume), PCWSTR::null()).is_ok() {
            let items = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
            for it in items {
                out.push(Service {
                    name: it.lpServiceName.to_string().unwrap_or_default(),
                    display: it.lpDisplayName.to_string().unwrap_or_default(),
                    pid: it.ServiceStatusProcess.dwProcessId,
                    state: it.ServiceStatusProcess.dwCurrentState.0,
                    group: String::new(),
                });
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    out
}

/// Task Manager's names for svchost processes: "Service Host: <service>" when the process hosts
/// one service, "Service Host: <group> (<count>)" when it hosts several (group from `-k`).
pub fn host_titles() -> std::collections::HashMap<u32, String> {
    use std::collections::HashMap;
    let mut by_pid: HashMap<u32, Vec<Service>> = HashMap::new();
    for s in services().into_iter().filter(|s| s.pid != 0) {
        by_pid.entry(s.pid).or_default().push(s);
    }
    by_pid
        .into_iter()
        .map(|(pid, list)| {
            let title = if list.len() == 1 {
                format!("Service Host: {}", list[0].display)
            } else {
                let group = service_group(&list[0].name).unwrap_or_default();
                format!("Service Host: {} ({})", group_title(&group), list.len())
            };
            (pid, title)
        })
        .collect()
}

fn group_title(group: &str) -> String {
    match group.to_ascii_lowercase().as_str() {
        "netsvcs" | "localsystem" => "Local System".into(),
        "localsystemnetworkrestricted" => "Local System (Network Restricted)".into(),
        "localservice" => "Local Service".into(),
        "localservicenetworkrestricted" => "Local Service (Network Restricted)".into(),
        "localservicenonetwork" | "localservicenonetworkfirewall" => "Local Service (No Network)".into(),
        "localserviceandnoimpersonation" => "Local Service (No Impersonation)".into(),
        "networkservice" => "Network Service".into(),
        "networkservicenetworkrestricted" => "Network Service (Network Restricted)".into(),
        "dcomlaunch" => "DCOM Server Process Launcher".into(),
        "rpcss" => "Remote Procedure Call".into(),
        "unistacksvcgroup" => "Unistack Service Group".into(),
        "" => "Windows Services".into(),
        other => other.to_string(),
    }
}

/// The svchost group of a service (`-k <group>` in its command line).
fn service_group(name: &str) -> Option<String> {
    use windows::Win32::System::Services::{OpenServiceW, QueryServiceConfigW, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG};
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).ok()?;
        let svc = OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_CONFIG);
        let mut result = None;
        if let Ok(svc) = svc {
            let mut buf = vec![0u8; 8192];
            let mut needed = 0u32;
            if QueryServiceConfigW(svc, Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW), buf.len() as u32, &mut needed).is_ok() {
                let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                let path = cfg.lpBinaryPathName.to_string().unwrap_or_default();
                let mut parts = path.split_whitespace();
                while let Some(p) = parts.next() {
                    if p.eq_ignore_ascii_case("-k") {
                        result = parts.next().map(|g| g.to_string());
                        break;
                    }
                }
            }
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
        result
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
}

fn wait_state(svc: windows::Win32::System::Services::SC_HANDLE, want: u32) -> bool {
    use windows::Win32::System::Services::{QueryServiceStatus, SERVICE_STATUS};
    for _ in 0..150 {
        let mut st = SERVICE_STATUS::default();
        unsafe {
            if QueryServiceStatus(svc, &mut st).is_err() {
                return false;
            }
        }
        if st.dwCurrentState.0 == want {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

/// Start / Stop / Restart a service (blocks up to ~15 s per step; call off the UI thread).
/// Without the rights, the same is done by an elevated `sc.exe` (one UAC prompt).
pub fn control(name: &str, action: Action) -> Result<(), String> {
    use windows::Win32::System::Services::{ControlService, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STATUS, SERVICE_STOP};
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let direct = unsafe {
        (|| -> Result<(), (bool, String)> {
            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).map_err(|e| (false, e.message()))?;
            let svc = OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
            let svc = match svc {
                Ok(s) => s,
                Err(e) => {
                    let _ = CloseServiceHandle(scm);
                    return Err((e.code().0 as u32 == 0x80070005, e.message()));
                }
            };
            let mut r = Ok(());
            if matches!(action, Action::Stop | Action::Restart) {
                let mut st = SERVICE_STATUS::default();
                if let Err(e) = ControlService(svc, SERVICE_CONTROL_STOP, &mut st) {
                    r = Err((e.code().0 as u32 == 0x80070005, e.message()));
                } else if !wait_state(svc, 1) {
                    r = Err((false, "The service did not stop in time".into()));
                }
            }
            if r.is_ok() && matches!(action, Action::Start | Action::Restart) {
                if let Err(e) = StartServiceW(svc, None) {
                    r = Err((e.code().0 as u32 == 0x80070005, e.message()));
                } else {
                    wait_state(svc, 4);
                }
            }
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            r
        })()
    };
    match direct {
        Ok(()) => Ok(()),
        Err((true, _)) => elevated_sc(name, action),
        Err((false, e)) => Err(e),
    }
}

fn elevated_sc(name: &str, action: Action) -> Result<(), String> {
    use windows::core::w;
    use windows::Win32::Foundation::{CloseHandle, HWND};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let n = name.replace('"', "");
    let cmd = match action {
        Action::Start => format!("/c sc start \"{n}\""),
        Action::Stop => format!("/c sc stop \"{n}\""),
        Action::Restart => format!("/c sc stop \"{n}\" & ping -n 3 127.0.0.1 >nul & sc start \"{n}\""),
    };
    let params: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: HWND::default(),
        lpVerb: w!("runas"),
        lpFile: w!("cmd.exe"),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe {
        ShellExecuteExW(&mut info).map_err(|_| "Administrator permission was not given".to_string())?;
        let mut code = 1u32;
        if WaitForSingleObject(info.hProcess, 30_000).0 == 0 {
            let _ = GetExitCodeProcess(info.hProcess, &mut code);
        }
        let _ = CloseHandle(info.hProcess);
        if code == 0 { Ok(()) } else { Err(format!("sc.exe failed (code {code})")) }
    }
}
