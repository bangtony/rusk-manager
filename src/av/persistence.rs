//! Persistence scanner (guide §11, §28): every autostart point Windows offers, each entry's target
//! judged (location, signature, look-alike name, script host arguments), plus a baseline / diff
//! (first snapshot is explicitly "not necessarily clean"; New / Modified / Removed are tracked).

use std::collections::{HashMap, HashSet};

use windows::core::{Interface, BSTR, PCWSTR, PWSTR};
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

use super::model::{Family, Finding, Signal, Status, Subject};
use super::sig;
use super::util::{self, command_target, dirs, file_name, open_key, subkeys, user_writable, value, values};
use crate::win32::fs::to_wide_null;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Removal {
    None,
    /// root: 0 = HKCU, 1 = HKLM; view 64 / 32.
    RegValue { root: u8, path: String, name: String, view: u32 },
    File(String),
    /// A service: disable (Start = 4) rather than delete.
    Service(String),
    Task(String),
    /// Microsoft Defender exclusion: (Paths / Processes / Extensions / IpAddresses, value).
    DefenderExclusion(String, String),
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub kind: &'static str,
    pub location: String,
    pub name: String,
    pub command: String,
    pub target: String,
    pub extra_target: Option<String>,
    pub enabled: bool,
    pub technique: &'static str,
    pub removal: Removal,
    /// Baseline state: "New", "Modified", "Unchanged", or "" before a baseline exists.
    pub change: &'static str,
    pub first_seen_ms: i64,
    pub signer: String,
    pub finding: Option<Finding>,
}

impl Entry {
    fn new(kind: &'static str, location: impl Into<String>, name: impl Into<String>, command: impl Into<String>, technique: &'static str, removal: Removal) -> Entry {
        let location = location.into();
        let name = name.into();
        let command = command.into();
        let (target, extra) = if command.is_empty() { (String::new(), None) } else { command_target(&command) };
        Entry {
            id: format!("{kind}|{location}|{name}"),
            kind,
            location,
            name,
            command,
            target,
            extra_target: extra,
            enabled: true,
            technique,
            removal,
            change: "",
            first_seen_ms: 0,
            signer: String::new(),
            finding: None,
        }
    }
    pub fn fingerprint(&self) -> String {
        format!("{}|{}", self.command.to_lowercase(), self.enabled)
    }
}

pub struct Inventory {
    pub entries: Vec<Entry>,
    pub removed: Vec<(String, String)>,
    pub sources: Vec<(&'static str, Status, String)>,
    pub baseline_ms: i64,
    pub scanned_ms: i64,
}

fn hk(root: u8) -> HKEY {
    if root == 0 { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE }
}
fn root_name(root: u8) -> &'static str {
    if root == 0 { "HKCU" } else { "HKLM" }
}

/// StartupApproved: an odd first byte means disabled in Task Manager / Settings.
fn approved_disabled(root: u8, sub: &str, name: &str) -> bool {
    use windows::Win32::System::Registry::RegQueryValueExW;
    let Some(k) = open_key(hk(root), &format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{sub}"), 64) else { return false };
    let w = to_wide_null(name);
    let mut data = [0u8; 16];
    let mut len = data.len() as u32;
    let r = unsafe { RegQueryValueExW(k.0, PCWSTR(w.as_ptr()), None, None, Some(data.as_mut_ptr()), Some(&mut len)) };
    r.is_ok() && len > 0 && data[0] & 1 == 1
}

fn run_keys(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let keys: [(u8, &str, u32, &str); 12] = [
        (0, r"Software\Microsoft\Windows\CurrentVersion\Run", 64, "Run"),
        (0, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 64, ""),
        (0, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", 64, ""),
        (0, r"Software\Microsoft\Windows NT\CurrentVersion\Windows", 64, "load"),
        (1, r"Software\Microsoft\Windows\CurrentVersion\Run", 64, "Run"),
        (1, r"Software\Microsoft\Windows\CurrentVersion\Run", 32, "Run32"),
        (1, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 64, ""),
        (1, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 32, ""),
        (1, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", 64, ""),
        (1, r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx", 64, ""),
        (1, r"Software\Microsoft\Windows\CurrentVersion\RunServices", 64, ""),
        (1, r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce", 64, ""),
    ];
    let mut n = 0;
    for (root, path, view, approved) in keys {
        let Some(k) = open_key(hk(root), path, view) else { continue };
        let loc = format!(r"{}\{}{}", root_name(root), path, if view == 32 { " (32-bit)" } else { "" });
        for (name, data) in values(&k) {
            if approved == "load" && !name.eq_ignore_ascii_case("load") && !name.eq_ignore_ascii_case("run") {
                continue;
            }
            if data.trim().is_empty() {
                continue;
            }
            let mut e = Entry::new("Registry Run", loc.clone(), name.clone(), data, "T1547.001", Removal::RegValue { root, path: path.into(), name: name.clone(), view });
            if !approved.is_empty() && approved != "load" {
                e.enabled = !approved_disabled(root, approved, &name);
            }
            out.push(e);
            n += 1;
        }
    }
    src.push(("Registry Run / RunOnce", Status::Complete, format!("{n} entries")));
}

/// Target of a .lnk (path + arguments) through IShellLinkW.
pub fn shortcut_target(path: &str) -> Option<(String, String)> {
    use windows::Win32::System::Com::{CoCreateInstance, IPersistFile, CLSCTX_INPROC_SERVER, STGM_READ};
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let pf: IPersistFile = link.cast().ok()?;
        let w = to_wide_null(path);
        pf.Load(PCWSTR(w.as_ptr()), STGM_READ).ok()?;
        let mut buf = vec![0u16; 1024];
        let _ = link.GetPath(&mut buf, std::ptr::null_mut(), 0);
        let target = crate::win32::fs::from_wide(&buf);
        let mut args = vec![0u16; 2048];
        let _ = link.GetArguments(&mut args);
        Some((util::expand_env(&target), crate::win32::fs::from_wide(&args)))
    }
}

fn startup_folders(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    use windows::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup};
    let mut n = 0;
    for (id, label) in [(&FOLDERID_Startup, "Startup folder (user)"), (&FOLDERID_CommonStartup, "Startup folder (all users)")] {
        let Some(dir) = util::known_folder(id) else { continue };
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for f in rd.flatten() {
            let p = f.path().to_string_lossy().to_string();
            let name = f.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let cmd = if name.to_lowercase().ends_with(".lnk") {
                match shortcut_target(&p) {
                    Some((t, a)) if !t.is_empty() => format!("\"{t}\" {a}"),
                    _ => format!("\"{p}\""),
                }
            } else {
                format!("\"{p}\"")
            };
            let mut e = Entry::new("Startup folder", label, name.clone(), cmd, "T1547.001", Removal::File(p.clone()));
            e.enabled = !approved_disabled(if label.contains("all") { 1 } else { 0 }, "StartupFolder", &name);
            out.push(e);
            n += 1;
        }
    }
    src.push(("Startup folders", Status::Complete, format!("{n} entries")));
}

fn winlogon(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    for root in [1u8, 0u8] {
        let Some(k) = open_key(hk(root), path, 64) else { continue };
        for name in ["Shell", "Userinit", "Taskman", "AppSetup", "VmApplet"] {
            if let Some(v) = value(&k, name) {
                if v.trim().is_empty() {
                    continue;
                }
                let mut e = Entry::new("Winlogon", format!(r"{}\{path}", root_name(root)), name, v.clone(), "T1547.004", Removal::None);
                // Userinit may list several programs separated by commas.
                if name == "Userinit" {
                    let first = v.split(',').next().unwrap_or("").to_string();
                    let (t, _) = command_target(&first);
                    e.target = t;
                }
                out.push(e);
            }
        }
        if root == 1 {
            if let Some(gp) = open_key(hk(1), &format!(r"{path}\GPExtensions"), 64) {
                let _ = gp;
            }
        }
    }
    src.push(("Winlogon Shell / Userinit", Status::Complete, String::new()));
}

fn ifeo(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let mut n = 0;
    for view in [64u32, 32] {
        let Some(k) = open_key(HKEY_LOCAL_MACHINE, base, view) else { continue };
        for sub in subkeys(&k) {
            let Some(sk) = open_key(HKEY_LOCAL_MACHINE, &format!(r"{base}\{sub}"), view) else { continue };
            if let Some(dbg) = value(&sk, "Debugger").filter(|d| !d.trim().is_empty()) {
                out.push(Entry::new("Image File Execution Options", format!(r"HKLM\{base}\{sub}"), format!("{sub} → Debugger"), dbg, "T1546.012", Removal::RegValue { root: 1, path: format!(r"{base}\{sub}"), name: "Debugger".into(), view }));
                n += 1;
            }
            if value(&sk, "GlobalFlag").and_then(|g| g.parse::<u32>().ok()).is_some_and(|g| g & 0x200 != 0) {
                let spe = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{sub}");
                if let Some(mon) = open_key(HKEY_LOCAL_MACHINE, &spe, view).and_then(|k| value(&k, "MonitorProcess")) {
                    out.push(Entry::new("Image File Execution Options", format!(r"HKLM\{spe}"), format!("{sub} → MonitorProcess (silent exit)"), mon, "T1546.012", Removal::RegValue { root: 1, path: spe, name: "MonitorProcess".into(), view }));
                    n += 1;
                }
            }
        }
    }
    src.push(("Image File Execution Options", Status::Complete, format!("{n} debuggers")));
}

fn appinit(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    for view in [64u32, 32] {
        let Some(k) = open_key(HKEY_LOCAL_MACHINE, path, view) else { continue };
        let dlls = value(&k, "AppInit_DLLs").unwrap_or_default();
        let load = value(&k, "LoadAppInit_DLLs").as_deref() == Some("1");
        for dll in dlls.split([',', ' ']).filter(|d| !d.trim().is_empty()) {
            let mut e = Entry::new("AppInit DLLs", format!(r"HKLM\{path}{}", if view == 32 { " (32-bit)" } else { "" }), "AppInit_DLLs", format!("\"{dll}\""), "T1546.010", Removal::None);
            e.enabled = load;
            out.push(e);
        }
    }
    src.push(("AppInit DLLs", Status::Complete, String::new()));
}

fn services(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let base = r"SYSTEM\CurrentControlSet\Services";
    let Some(k) = open_key(HKEY_LOCAL_MACHINE, base, 64) else {
        src.push(("Services and drivers", Status::Failed, String::new()));
        return;
    };
    let mut n = 0;
    for name in subkeys(&k) {
        let Some(sk) = open_key(HKEY_LOCAL_MACHINE, &format!(r"{base}\{name}"), 64) else { continue };
        let Some(image) = value(&sk, "ImagePath") else { continue };
        let start: u32 = value(&sk, "Start").and_then(|s| s.parse().ok()).unwrap_or(3);
        let kind: u32 = value(&sk, "Type").and_then(|s| s.parse().ok()).unwrap_or(0);
        if start > 2 {
            continue; // manual / disabled: not an autostart point
        }
        let driver = kind & 0x3 != 0;
        let display = value(&sk, "DisplayName").unwrap_or_default();
        let label = if display.is_empty() || display.starts_with('@') { name.clone() } else { format!("{display} ({name})") };
        // svchost-hosted services: the DLL is the real target.
        let service_dll = open_key(HKEY_LOCAL_MACHINE, &format!(r"{base}\{name}\Parameters"), 64).and_then(|p| value(&p, "ServiceDll"));
        let mut e = Entry::new(if driver { "Driver" } else { "Service" }, format!(r"HKLM\{base}\{name}"), label, image.clone(), if driver { "T1543.003" } else { "T1543.003" }, Removal::Service(name.clone()));
        if let Some(dll) = service_dll {
            let dll = util::expand_env(&dll);
            e.extra_target = Some(dll);
        }
        if driver && !image.contains('\\') && !image.contains('/') {
            e.target = format!(r"{}\drivers\{}", dirs().system32, image);
        }
        out.push(e);
        n += 1;
    }
    src.push(("Services and drivers (automatic)", Status::Complete, format!("{n} entries")));
}

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let i = xml.find(&open)? + open.len();
    let j = xml[i..].find(&close)? + i;
    Some(xml[i..j].replace("&amp;", "&").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&apos;", "'").trim().to_string())
}

fn tasks(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let root = format!(r"{}\Tasks", dirs().system32);
    let mut n = 0;
    let mut denied = 0;
    let mut stack = vec![std::path::PathBuf::from(&root)];
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => {
                denied += 1;
                continue;
            }
        };
        for f in rd.flatten() {
            let p = f.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                denied += 1;
                continue;
            };
            let xml = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
                String::from_utf16_lossy(&bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
            } else {
                String::from_utf8_lossy(&bytes).to_string()
            };
            let task_name = p.strip_prefix(&root).map(|r| format!(r"\{}", r.to_string_lossy())).unwrap_or_default();
            let enabled = !xml.contains("<Enabled>false</Enabled>") || xml.find("<Settings>").zip(xml.find("<Enabled>false</Enabled>")).is_some_and(|(s, e)| e < s);
            let hidden = xml.contains("<Hidden>true</Hidden>");
            let triggers: Vec<&str> = ["LogonTrigger", "BootTrigger", "TimeTrigger", "CalendarTrigger", "IdleTrigger", "EventTrigger", "RegistrationTrigger", "SessionStateChangeTrigger"].into_iter().filter(|t| xml.contains(&format!("<{t}"))).collect();
            let mut cmds = Vec::new();
            let mut rest = xml.as_str();
            while let Some(i) = rest.find("<Exec>") {
                let block_end = rest[i..].find("</Exec>").map(|j| i + j).unwrap_or(rest.len());
                let block = &rest[i..block_end];
                if let Some(c) = xml_tag(block, "Command") {
                    let a = xml_tag(block, "Arguments").unwrap_or_default();
                    cmds.push(if c.starts_with('"') { format!("{c} {a}") } else { format!("\"{c}\" {a}") });
                }
                rest = &rest[block_end..];
                if rest.len() < 7 {
                    break;
                }
                rest = &rest[7..];
            }
            for c in cmds {
                let mut e = Entry::new("Scheduled task", format!("Task Scheduler ({})", if triggers.is_empty() { "on demand".to_string() } else { triggers.join(", ") }), format!("{task_name}{}", if hidden { " (hidden)" } else { "" }), c, "T1053.005", Removal::Task(task_name.clone()));
                e.enabled = enabled;
                out.push(e);
                n += 1;
            }
        }
    }
    let status = if denied > 0 { Status::Partial } else { Status::Complete };
    src.push(("Scheduled tasks", status, if denied > 0 { format!("{n} tasks; {denied} folders/files need administrator rights") } else { format!("{n} tasks") }));
}

fn wmi(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    use windows::Win32::System::Com::{CoCreateInstance, CoSetProxyBlanket, CLSCTX_INPROC_SERVER, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE};
    use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
    use windows::core::VARIANT;
    use windows::Win32::System::Variant::VariantToStringAlloc;
    use windows::Win32::System::Wmi::{IEnumWbemClassObject, IWbemClassObject, IWbemLocator, WbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE};
    let result: Result<usize, String> = (|| unsafe {
        let loc: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).map_err(|e| e.message())?;
        let svc = loc.ConnectServer(&BSTR::from(r"ROOT\subscription"), &BSTR::new(), &BSTR::new(), &BSTR::new(), 0, &BSTR::new(), None).map_err(|e| e.message())?;
        let _ = CoSetProxyBlanket(&svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, PCWSTR::null(), RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE);
        let get = |o: &IWbemClassObject, name: &str| -> String {
            let w = to_wide_null(name);
            let mut v = VARIANT::default();
            if o.Get(PCWSTR(w.as_ptr()), 0, &mut v, None, None).is_err() {
                return String::new();
            }
            let s = VariantToStringAlloc(&v).ok().and_then(|p| {
                let s = p.to_string().ok();
                windows::Win32::System::Com::CoTaskMemFree(Some(p.0 as *const _));
                s
            });
            s.unwrap_or_default()
        };
        let mut n = 0;
        for (class, fields, kind) in [
            ("CommandLineEventConsumer", ["Name", "CommandLineTemplate", "ExecutablePath"], "WMI consumer (command line)"),
            ("ActiveScriptEventConsumer", ["Name", "ScriptText", "ScriptFileName"], "WMI consumer (script)"),
            ("__EventFilter", ["Name", "Query", "QueryLanguage"], "WMI event filter"),
        ] {
            let q = format!("SELECT * FROM {class}");
            let en: IEnumWbemClassObject = match svc.ExecQuery(&BSTR::from("WQL"), &BSTR::from(q.as_str()), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None) {
                Ok(e) => e,
                Err(_) => continue,
            };
            loop {
                let mut objs = [None];
                let mut got = 0u32;
                if en.Next(WBEM_INFINITE, &mut objs, &mut got).is_err() || got == 0 {
                    break;
                }
                let Some(o) = objs[0].take() else { break };
                let name = get(&o, fields[0]);
                let a = get(&o, fields[1]);
                let b = get(&o, fields[2]);
                let cmd = if class == "CommandLineEventConsumer" { if a.is_empty() { b.clone() } else { a.clone() } } else if class == "ActiveScriptEventConsumer" { if b.is_empty() { String::new() } else { format!("\"{b}\"") } } else { String::new() };
                let mut e = Entry::new(kind, r"WMI ROOT\subscription", name, cmd, "T1546.003", Removal::None);
                if class != "CommandLineEventConsumer" {
                    e.target = String::new();
                    e.extra_target = None;
                    e.command = if class == "ActiveScriptEventConsumer" { format!("{}{}", if b.is_empty() { "" } else { "file: " }, if b.is_empty() { a.chars().take(400).collect::<String>() } else { b }) } else { a };
                }
                // The standard SCM event log filter ships with Windows.
                if !(class == "__EventFilter" && e.name == "SCM Event Log Filter") {
                    out.push(e);
                    n += 1;
                }
            }
        }
        Ok(n)
    })();
    match result {
        Ok(n) => src.push(("WMI event subscriptions", Status::Complete, format!("{n} entries"))),
        Err(e) => src.push(("WMI event subscriptions", Status::Failed, e)),
    }
}

fn bits(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    use windows::Win32::Networking::BackgroundIntelligentTransferService::{BackgroundCopyManager, IBackgroundCopyJob2, IBackgroundCopyManager, BG_JOB_ENUM_ALL_USERS};
    use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_LOCAL_SERVER};
    let result: Result<usize, String> = (|| unsafe {
        let mgr: IBackgroundCopyManager = CoCreateInstance(&BackgroundCopyManager, None, CLSCTX_LOCAL_SERVER).map_err(|e| e.message())?;
        let en = mgr.EnumJobs(BG_JOB_ENUM_ALL_USERS).or_else(|_| mgr.EnumJobs(0)).map_err(|e| e.message())?;
        let mut n = 0;
        loop {
            let mut jobs = [None];
            let mut got = 0u32;
            if en.Next(&mut jobs, &mut got).is_err() || got == 0 {
                break;
            }
            let Some(job) = jobs[0].take() else { break };
            let name = job.GetDisplayName().ok().map(|p| {
                let s = p.to_string().unwrap_or_default();
                CoTaskMemFree(Some(p.0 as *const _));
                s
            }).unwrap_or_default();
            if let Ok(j2) = job.cast::<IBackgroundCopyJob2>() {
                let mut prog = PWSTR::null();
                let mut params = PWSTR::null();
                if j2.GetNotifyCmdLine(&mut prog, &mut params).is_ok() && !prog.is_null() {
                    let p = prog.to_string().unwrap_or_default();
                    let a = if params.is_null() { String::new() } else { params.to_string().unwrap_or_default() };
                    CoTaskMemFree(Some(prog.0 as *const _));
                    if !params.is_null() {
                        CoTaskMemFree(Some(params.0 as *const _));
                    }
                    if !p.is_empty() {
                        out.push(Entry::new("BITS job", "Background Intelligent Transfer Service", name.clone(), format!("\"{p}\" {a}"), "T1197", Removal::None));
                        n += 1;
                    }
                }
            }
        }
        Ok(n)
    })();
    match result {
        Ok(n) => src.push(("BITS jobs (notify command)", Status::Complete, format!("{n} entries"))),
        Err(e) => src.push(("BITS jobs (notify command)", Status::Failed, e)),
    }
}

/// COM servers registered per user that override a machine-wide class (classic COM hijack).
fn com_hijack(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let base = r"Software\Classes\CLSID";
    let Some(k) = open_key(HKEY_CURRENT_USER, base, 64) else {
        src.push(("Per-user COM servers", Status::Complete, "none".into()));
        return;
    };
    let mut n = 0;
    for clsid in subkeys(&k) {
        for server in ["InprocServer32", "LocalServer32"] {
            let Some(sk) = open_key(HKEY_CURRENT_USER, &format!(r"{base}\{clsid}\{server}"), 64) else { continue };
            let Some(dll) = value(&sk, "").filter(|d| !d.trim().is_empty()) else { continue };
            let machine = open_key(HKEY_LOCAL_MACHINE, &format!(r"SOFTWARE\Classes\CLSID\{clsid}"), 64).is_some();
            let mut e = Entry::new(if machine { "COM override (per user)" } else { "COM server (per user)" }, format!(r"HKCU\{base}\{clsid}\{server}"), clsid.clone(), if dll.starts_with('"') { dll } else { format!("\"{dll}\"") }, "T1546.015", Removal::None);
            e.enabled = machine;
            out.push(e);
            n += 1;
        }
    }
    src.push(("Per-user COM servers", Status::Complete, format!("{n} entries")));
}

fn browser_extensions(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let roaming = std::env::var("APPDATA").unwrap_or_default();
    let mut n = 0;
    for (browser, root) in [
        ("Chrome", format!(r"{local}\Google\Chrome\User Data")),
        ("Edge", format!(r"{local}\Microsoft\Edge\User Data")),
        ("Brave", format!(r"{local}\BraveSoftware\Brave-Browser\User Data")),
        ("Opera", format!(r"{roaming}\Opera Software\Opera Stable")),
        ("Vivaldi", format!(r"{local}\Vivaldi\User Data")),
    ] {
        let Ok(profiles) = std::fs::read_dir(&root) else { continue };
        let mut dirs_: Vec<std::path::PathBuf> = profiles.flatten().map(|d| d.path()).filter(|p| p.join("Extensions").is_dir()).collect();
        if std::path::Path::new(&root).join("Extensions").is_dir() {
            dirs_.push(std::path::PathBuf::from(&root));
        }
        for prof in dirs_ {
            let Ok(exts) = std::fs::read_dir(prof.join("Extensions")) else { continue };
            for ext in exts.flatten() {
                let id = ext.file_name().to_string_lossy().to_string();
                if id == "Temp" {
                    continue;
                }
                let Some(ver) = std::fs::read_dir(ext.path()).ok().and_then(|v| v.flatten().map(|d| d.path()).find(|p| p.join("manifest.json").is_file())) else { continue };
                let Some(m) = std::fs::read(ver.join("manifest.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) else { continue };
                let mut name = m.get("name").and_then(|v| v.as_str()).unwrap_or(&id).to_string();
                if name.starts_with("__MSG_") {
                    let key = name.trim_start_matches("__MSG_").trim_end_matches("__").to_string();
                    let msg = ["en", "en_US"].iter().find_map(|l| std::fs::read(ver.join("_locales").join(l).join("messages.json")).ok()).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
                    if let Some(msg) = msg {
                        if let Some(obj) = msg.as_object() {
                            if let Some((_, v)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(&key)) {
                                if let Some(s) = v.get("message").and_then(|s| s.as_str()) {
                                    name = s.to_string();
                                }
                            }
                        }
                    }
                }
                let mut perms: Vec<String> = Vec::new();
                for k in ["permissions", "host_permissions", "optional_permissions"] {
                    if let Some(a) = m.get(k).and_then(|v| v.as_array()) {
                        perms.extend(a.iter().filter_map(|x| x.as_str()).map(String::from));
                    }
                }
                let risky: Vec<&str> = ["<all_urls>", "webRequest", "webRequestBlocking", "proxy", "nativeMessaging", "debugger", "cookies", "management", "clipboardRead", "desktopCapture", "declarativeNetRequest", "*://*/*"]
                    .into_iter()
                    .filter(|r| perms.iter().any(|p| p == r))
                    .collect();
                let prof_name = prof.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                let mut e = Entry::new("Browser extension", format!("{browser} — {prof_name}"), format!("{name} ({id})"), String::new(), "T1176", Removal::None);
                e.command = if risky.is_empty() { format!("{} permission(s)", perms.len()) } else { format!("Powerful permissions: {}", risky.join(", ")) };
                e.target = ver.to_string_lossy().to_string();
                out.push(e);
                n += 1;
            }
        }
    }
    // Policy force-installed extensions.
    for root in [0u8, 1u8] {
        for (b, path) in [("Chrome", r"Software\Policies\Google\Chrome\ExtensionInstallForcelist"), ("Edge", r"Software\Policies\Microsoft\Edge\ExtensionInstallForcelist")] {
            if let Some(k) = open_key(hk(root), path, 64) {
                for (name, v) in values(&k) {
                    let mut e = Entry::new("Browser policy", format!(r"{}\{path}", root_name(root)), format!("{b} force-installed extension {name}"), String::new(), "T1176", Removal::RegValue { root, path: path.into(), name: name.clone(), view: 64 });
                    e.command = v;
                    out.push(e);
                    n += 1;
                }
            }
        }
    }
    // Firefox: extension files per profile.
    if let Ok(profiles) = std::fs::read_dir(format!(r"{roaming}\Mozilla\Firefox\Profiles")) {
        for prof in profiles.flatten() {
            if let Ok(exts) = std::fs::read_dir(prof.path().join("extensions")) {
                for x in exts.flatten() {
                    let name = x.file_name().to_string_lossy().to_string();
                    let mut e = Entry::new("Browser extension", format!("Firefox — {}", prof.file_name().to_string_lossy()), name, String::new(), "T1176", Removal::None);
                    e.target = x.path().to_string_lossy().to_string();
                    out.push(e);
                    n += 1;
                }
            }
        }
    }
    src.push(("Browser extensions and policies", Status::Complete, format!("{n} entries")));
}

fn network_config(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let hosts = format!(r"{}\drivers\etc\hosts", dirs().system32);
    let mut n = 0;
    match std::fs::read_to_string(&hosts) {
        Ok(text) => {
            for line in text.lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                if l.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = l.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                for host in &parts[1..] {
                    if matches!(*host, "localhost" | "localhost.localdomain" | "ip6-localhost") {
                        continue;
                    }
                    let mut e = Entry::new("Hosts file", hosts.clone(), host.to_string(), String::new(), "T1565.001", Removal::None);
                    e.command = format!("{} → {}", host, parts[0]);
                    out.push(e);
                    n += 1;
                }
            }
        }
        Err(_) => src.push(("Hosts file", Status::AccessDenied, String::new())),
    }
    if let Some(k) = open_key(HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 64) {
        if value(&k, "ProxyEnable").as_deref() == Some("1") {
            let mut e = Entry::new("Proxy", r"HKCU\...\Internet Settings", "ProxyServer", String::new(), "T1090", Removal::RegValue { root: 0, path: r"Software\Microsoft\Windows\CurrentVersion\Internet Settings".into(), name: "ProxyEnable".into(), view: 64 });
            e.command = value(&k, "ProxyServer").unwrap_or_default();
            out.push(e);
            n += 1;
        }
        if let Some(pac) = value(&k, "AutoConfigURL").filter(|v| !v.is_empty()) {
            let mut e = Entry::new("Proxy", r"HKCU\...\Internet Settings", "AutoConfigURL (PAC)", String::new(), "T1090", Removal::RegValue { root: 0, path: r"Software\Microsoft\Windows\CurrentVersion\Internet Settings".into(), name: "AutoConfigURL".into(), view: 64 });
            e.command = pac;
            out.push(e);
            n += 1;
        }
    }
    src.push(("Hosts file and proxy", Status::Complete, format!("{n} entries")));
}

fn defender_exclusions(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let mut n = 0;
    let mut readable = false;
    for base in [r"SOFTWARE\Microsoft\Windows Defender\Exclusions", r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"] {
        for kind in ["Paths", "Processes", "Extensions", "IpAddresses"] {
            let path = format!(r"{base}\{kind}");
            let Some(k) = open_key(HKEY_LOCAL_MACHINE, &path, 64) else { continue };
            readable = true;
            for (name, _) in values(&k) {
                let policy = base.contains("Policies");
                let mut e = Entry::new("Defender exclusion", format!(r"HKLM\{path}"), name.clone(), String::new(), "T1562.001", if policy { Removal::None } else { Removal::DefenderExclusion(kind.to_string(), name.clone()) });
                e.command = format!("{kind}: {name}");
                if kind == "Paths" || kind == "Processes" {
                    e.target = name.to_lowercase();
                }
                out.push(e);
                n += 1;
            }
        }
    }
    let status = if readable || util::is_admin() { Status::Complete } else { Status::AccessDenied };
    src.push(("Microsoft Defender exclusions", status, if status == Status::AccessDenied { "Needs administrator rights".into() } else { format!("{n} exclusions") }));
}

fn root_certs(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertGetCertificateContextProperty, CertGetNameStringW, CertOpenStore, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS,
        CERT_QUERY_ENCODING_TYPE, CERT_SHA1_HASH_PROP_ID, CERT_STORE_PROV_SYSTEM_REGISTRY_W, CERT_STORE_READONLY_FLAG, HCRYPTPROV_LEGACY,
    };
    let mut n = 0;
    for (flag, label) in [(0x0001_0000u32, "Current user"), (0x0002_0000u32, "Local machine")] {
        let name = to_wide_null("Root");
        unsafe {
            let Ok(store) = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, CERT_QUERY_ENCODING_TYPE(0), HCRYPTPROV_LEGACY::default(), CERT_OPEN_STORE_FLAGS(flag | CERT_STORE_READONLY_FLAG.0), Some(name.as_ptr() as *const _)) else { continue };
            let mut ctx = CertEnumCertificatesInStore(store, None);
            while !ctx.is_null() {
                let mut buf = vec![0u16; 256];
                let len = CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
                let subject = if len > 1 { String::from_utf16_lossy(&buf[..len as usize - 1]) } else { String::new() };
                let mut hash = [0u8; 20];
                let mut hl = 20u32;
                let thumb = if CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, Some(hash.as_mut_ptr() as *mut _), &mut hl).is_ok() { hash.iter().map(|b| format!("{b:02X}")).collect::<String>() } else { String::new() };
                let mut e = Entry::new("Root certificate", format!("{label} Root store"), subject.clone(), String::new(), "T1553.004", Removal::None);
                e.id = format!("Root certificate|{label}|{thumb}");
                e.command = format!("Thumbprint {thumb}");
                out.push(e);
                n += 1;
                ctx = CertEnumCertificatesInStore(store, Some(ctx));
            }
            let _ = CertCloseStore(store, 0);
        }
    }
    src.push(("Trusted root certificates", Status::Complete, format!("{n} certificates")));
}

fn local_admins(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    use windows::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH};
    use windows::Win32::Security::{AllocateAndInitializeSid, FreeSid, LookupAccountSidW, PSID, SECURITY_NT_AUTHORITY, SID_NAME_USE};
    let mut group = String::from("Administrators");
    unsafe {
        let mut sid = PSID::default();
        if AllocateAndInitializeSid(&SECURITY_NT_AUTHORITY, 2, 32, 544, 0, 0, 0, 0, 0, 0, &mut sid).is_ok() {
            let mut name = vec![0u16; 256];
            let mut dom = vec![0u16; 256];
            let (mut nl, mut dl) = (256u32, 256u32);
            let mut u = SID_NAME_USE::default();
            if LookupAccountSidW(PCWSTR::null(), sid, PWSTR(name.as_mut_ptr()), &mut nl, PWSTR(dom.as_mut_ptr()), &mut dl, &mut u).is_ok() {
                group = String::from_utf16_lossy(&name[..nl as usize]);
            }
            let _ = FreeSid(sid);
        }
        let gw = to_wide_null(&group);
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        let r = NetLocalGroupGetMembers(PCWSTR::null(), PCWSTR(gw.as_ptr()), 2, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, None);
        if r == 0 && !buf.is_null() {
            let items = std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_2, read as usize);
            for it in items {
                let name = it.lgrmi2_domainandname.to_string().unwrap_or_default();
                let mut e = Entry::new("Local administrator", format!("Local group {group}"), name.clone(), String::new(), "T1098", Removal::None);
                e.command = name;
                out.push(e);
            }
            let _ = NetApiBufferFree(Some(buf as *const _));
            src.push(("Local administrators", Status::Complete, format!("{read} members")));
        } else {
            src.push(("Local administrators", Status::Failed, format!("NetLocalGroupGetMembers error {r}")));
        }
    }
}

fn misc_points(out: &mut Vec<Entry>, src: &mut Vec<(&'static str, Status, String)>) {
    let mut n = 0;
    // Active Setup.
    let base = r"SOFTWARE\Microsoft\Active Setup\Installed Components";
    if let Some(k) = open_key(HKEY_LOCAL_MACHINE, base, 64) {
        for sub in subkeys(&k) {
            if let Some(sk) = open_key(HKEY_LOCAL_MACHINE, &format!(r"{base}\{sub}"), 64) {
                if let Some(stub) = value(&sk, "StubPath").filter(|s| !s.trim().is_empty()) {
                    let name = value(&sk, "").filter(|s| !s.is_empty()).unwrap_or(sub.clone());
                    out.push(Entry::new("Active Setup", format!(r"HKLM\{base}\{sub}"), name, stub, "T1547.014", Removal::None));
                    n += 1;
                }
            }
        }
    }
    // LSA packages: only non-default names.
    let lsa = r"SYSTEM\CurrentControlSet\Control\Lsa";
    const LSA_DEFAULT: [&str; 14] = ["msv1_0", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "scecli", "rassfm", "\"\"", "livessp", "wsauth", "mshspkg"];
    if let Some(k) = open_key(HKEY_LOCAL_MACHINE, lsa, 64) {
        for v in ["Authentication Packages", "Security Packages", "Notification Packages"] {
            for pkg in value(&k, v).unwrap_or_default().split("; ") {
                let p = pkg.trim().to_lowercase();
                if p.is_empty() || LSA_DEFAULT.contains(&p.as_str()) {
                    continue;
                }
                let dll = format!(r"{}\{}.dll", dirs().system32, pkg.trim());
                out.push(Entry::new("LSA package", format!(r"HKLM\{lsa}"), format!("{v}: {pkg}"), format!("\"{dll}\""), "T1547.002", Removal::None));
                n += 1;
            }
        }
    }
    // Print monitors (non-default).
    let mons = r"SYSTEM\CurrentControlSet\Control\Print\Monitors";
    const MON_DEFAULT: [&str; 8] = ["localspl.dll", "tcpmon.dll", "usbmon.dll", "wsdmon.dll", "appmon.dll", "fxsmon.dll", "pjlmon.dll", "monitor.dll"];
    if let Some(k) = open_key(HKEY_LOCAL_MACHINE, mons, 64) {
        for sub in subkeys(&k) {
            if let Some(d) = open_key(HKEY_LOCAL_MACHINE, &format!(r"{mons}\{sub}"), 64).and_then(|sk| value(&sk, "Driver")) {
                if MON_DEFAULT.contains(&d.to_lowercase().as_str()) {
                    continue;
                }
                let full = if d.contains('\\') { d.clone() } else { format!(r"{}\{}", dirs().system32, d) };
                out.push(Entry::new("Print monitor", format!(r"HKLM\{mons}\{sub}"), sub.clone(), format!("\"{full}\""), "T1547.010", Removal::None));
                n += 1;
            }
        }
    }
    // Netsh helpers (non-default: outside System32).
    if let Some(k) = open_key(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\NetSh", 64) {
        for (name, dll) in values(&k) {
            if dll.contains('\\') {
                out.push(Entry::new("Netsh helper", r"HKLM\SOFTWARE\Microsoft\NetSh", name, format!("\"{dll}\""), "T1546.007", Removal::None));
                n += 1;
            }
        }
    }
    // Office startup folders.
    let roaming = std::env::var("APPDATA").unwrap_or_default();
    for (app, dir) in [("Word", format!(r"{roaming}\Microsoft\Word\STARTUP")), ("Excel", format!(r"{roaming}\Microsoft\Excel\XLSTART"))] {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for f in rd.flatten() {
                let p = f.path().to_string_lossy().to_string();
                out.push(Entry::new("Office startup", format!("{app} startup folder"), f.file_name().to_string_lossy().to_string(), format!("\"{p}\""), "T1137", Removal::File(p)));
                n += 1;
            }
        }
    }
    src.push(("Active Setup, LSA, print monitors, netsh, Office", Status::Complete, format!("{n} entries")));
}

const IMPORTANT_DOMAINS: [&str; 16] = [
    "microsoft", "windowsupdate", "windows.com", "live.com", "google", "bing", "office", "defender", "kaspersky", "eset", "avast", "malwarebytes", "virustotal", "github", "mozilla", "apple",
];

/// Judges one entry (its target file and the kind of autostart point).
fn judge(e: &mut Entry, own_exe: &str) {
    if e.kind == "Image File Execution Options" && !own_exe.is_empty() && e.command.to_lowercase().contains(&own_exe.to_lowercase()) {
        e.signer = "Rusk Manager (Settings > Replace Task Manager)".into();
        return;
    }
    let mut signals: Vec<Signal> = Vec::new();
    let mut limits = Vec::new();
    let tl = e.target.to_lowercase();
    let mut sig_info = None;
    let exists = !tl.is_empty() && std::path::Path::new(&e.target).exists();
    if !tl.is_empty() && matches!(e.kind, "Registry Run" | "Startup folder" | "Scheduled task" | "Service" | "Driver" | "Winlogon" | "Image File Execution Options" | "AppInit DLLs" | "BITS job" | "COM override (per user)" | "COM server (per user)" | "Active Setup" | "LSA package" | "Print monitor" | "Netsh helper" | "WMI consumer (command line)") {
        if exists {
            let s = sig::verify_cached(&e.target);
            e.signer = s.describe();
            sig_info = Some(s);
        } else if !e.target.contains('\\') {
            limits.push("Target could not be resolved to a file".to_string());
        } else {
            signals.push(Signal::new("PERSIST_TARGET_MISSING", Family::Persistence, 5, "The autostart target does not exist (orphaned entry)", util::redact(&e.target)));
        }
    }
    let sig_bad = sig_info.as_ref().is_some_and(|s| s.bad());
    let sig_ok = sig_info.as_ref().is_some_and(|s| s.verified());
    if exists && user_writable(&tl) && sig_bad {
        // Per-user apps (AppData\Local\Programs…) often autostart unsigned: that alone is only
        // context; an unusual place or a file without any version information weighs more.
        let ver = super::procinfo2::version_info(&e.target);
        let no_meta = ver.company.is_empty() && ver.description.is_empty() && ver.product.is_empty();
        let unusual = util::risky_location(&tl).is_some() || no_meta;
        let (w, title) = if unusual { (30, "Autostarts an unsigned program without version information or from an unusual place") } else { (10, "Autostarts an unsigned program from a user folder") };
        signals.push(Signal::new("PERSIST_USER_WRITABLE_UNSIGNED", Family::Persistence, w, title, util::redact(&e.target)).t(e.technique));
    }
    if let Some(kind) = (!tl.is_empty()).then(|| util::risky_location(&tl)).flatten() {
        signals.push(Signal::new("PERSIST_RISKY_LOCATION", Family::Location, 10, format!("Target is in {kind}"), util::redact(&e.target)));
    }
    if !tl.is_empty() {
        signals.extend(super::procrules::name_signals(file_name(&e.target), &tl, sig_info.as_ref()));
    }
    // Script hosts / LOLBins in the command.
    let tname = file_name(&tl).to_string();
    if ["powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wscript.exe", "cscript.exe", "cmd.exe"].contains(&tname.as_str()) {
        let c = super::procrules::normalize_cmd(&e.command);
        let remote = c.contains("http:") || c.contains("https:") || c.contains("ftp:") || c.contains(r"\\");
        let enc = c.contains(" -enc") || c.contains(" -ec ") || c.contains(" -e ") || c.contains("encodedcommand") || c.contains("frombase64string");
        let dl_exec = (c.contains("downloadstring") || c.contains("invoke-webrequest") || c.contains("net.webclient")) && (c.contains("iex") || c.contains("invoke-expression"));
        let user = c.contains(r"\appdata\") || c.contains(r"\temp\") || c.contains(r"\users\public\") || c.contains(r"\programdata\") && !c.contains(r"\programdata\microsoft\");
        if remote || enc || dl_exec || user {
            signals.push(Signal::new("PERSIST_SCRIPT_HOST", Family::Behavior, 30, format!("Autostart runs {tname} with {}", if remote { "a remote address" } else if enc || dl_exec { "encoded / download-and-run commands" } else { "a script from a user folder" }), util::redact(&e.command.chars().take(300).collect::<String>())).t("T1059"));
        }
        if let Some(dll) = &e.extra_target {
            let dl = dll.to_lowercase();
            if user_writable(&dl) && std::path::Path::new(dll).exists() && sig::verify_cached(dll).bad() {
                signals.push(Signal::new("PERSIST_UNSIGNED_DLL", Family::Persistence, 30, "Autostart loads an unsigned DLL from a user folder", util::redact(dll)).t("T1218.011"));
            }
        }
    }
    // Kind-specific rules.
    match e.kind {
        "Winlogon" => {
            let v = e.command.to_lowercase();
            let ok = match e.name.as_str() {
                "Shell" => v.trim() == "explorer.exe" || v.trim() == format!(r"{}\explorer.exe", dirs().windows),
                "Userinit" => v.split(',').filter(|s| !s.trim().is_empty()).all(|s| s.trim().ends_with("userinit.exe")),
                "VmApplet" => v.contains("systempropertiesperformance.exe"),
                "AppSetup" => v.trim().is_empty() || v.contains("usrlogon.cmd"),
                "Taskman" => false,
                _ => true,
            };
            if !ok {
                signals.push(Signal::new("PERSIST_WINLOGON_MODIFIED", Family::Persistence, 40, format!("Winlogon {} was changed", e.name), util::redact(&e.command)).t("T1547.004"));
            }
        }
        "Image File Execution Options" => {
            let ours = !own_exe.is_empty() && e.command.to_lowercase().contains(&own_exe.to_lowercase());
            if !ours {
                let w = if sig_ok { 15 } else { 40 };
                signals.push(Signal::new("PERSIST_IFEO_DEBUGGER", Family::Persistence, w, "A program is set to start instead of another one (IFEO debugger)", util::redact(&e.command)).t("T1546.012"));
            }
        }
        "AppInit DLLs" => signals.push(Signal::new("PERSIST_APPINIT", Family::Persistence, if e.enabled { 35 } else { 15 }, "A DLL is injected into every GUI process (AppInit_DLLs)", util::redact(&e.command)).t("T1546.010")),
        "WMI consumer (command line)" | "WMI consumer (script)" => signals.push(Signal::new("PERSIST_WMI_CONSUMER", Family::Persistence, 35, "WMI permanent event consumer runs code on a trigger", util::redact(&e.command.chars().take(300).collect::<String>())).t("T1546.003")),
        "BITS job" => signals.push(Signal::new("PERSIST_BITS_NOTIFY", Family::Persistence, if sig_ok && !user_writable(&tl) { 10 } else { 30 }, "A BITS job runs a command when it completes", util::redact(&e.command)).t("T1197")),
        "COM override (per user)" if exists && user_writable(&tl) && !sig_ok => {
            signals.push(Signal::new("PERSIST_COM_HIJACK", Family::Persistence, 35, "A per-user COM server overrides a Windows class with an unsigned DLL from a user folder", util::redact(&e.target)).t("T1546.015"));
        }
        "Hosts file" => {
            let host = e.name.to_lowercase();
            if IMPORTANT_DOMAINS.iter().any(|d| host.contains(d)) {
                signals.push(Signal::new("CONFIG_HOSTS_REDIRECT", Family::Persistence, 35, "The hosts file redirects an important domain", e.command.clone()).t("T1565.001"));
            }
        }
        "Defender exclusion" => {
            let t = e.name.to_lowercase();
            let broad = t.len() <= 3 || t == ".exe" || t == "exe" || t.ends_with(":\\") || user_writable(&t) || t.contains(r"\temp") || t.contains(r"\users\public");
            signals.push(Signal::new("CONFIG_DEFENDER_EXCLUSION", Family::Persistence, if broad { 35 } else { 15 }, if broad { "Broad Microsoft Defender exclusion" } else { "Microsoft Defender exclusion" }, e.command.clone()).t("T1562.001"));
        }
        "LSA package" | "Print monitor" | "Netsh helper" => {
            signals.push(Signal::new("PERSIST_SYSTEM_DLL_HOOK", Family::Persistence, if sig_ok { 10 } else { 35 }, format!("Non-default {} DLL", e.kind.to_lowercase()), util::redact(&e.command)).t(e.technique));
        }
        "Browser extension" | "Browser policy" => {
            if e.command.starts_with("Powerful permissions") && e.command.contains("nativeMessaging") || e.command.contains("proxy") && e.command.contains("<all_urls>") {
                signals.push(Signal::new("BROWSER_POWERFUL_EXTENSION", Family::Behavior, 10, "Extension with proxy / native messaging / all-sites access", e.command.clone()).t("T1176"));
            }
            if e.kind == "Browser policy" {
                signals.push(Signal::new("BROWSER_FORCED_EXTENSION", Family::Persistence, 20, "Extension force-installed by policy", e.command.clone()).t("T1176"));
            }
        }
        "Proxy" => signals.push(Signal::new("CONFIG_PROXY", Family::Network, 10, "A system proxy / PAC file is configured", e.command.clone()).t("T1090")),
        _ => {}
    }
    if !signals.is_empty() && matches!(e.change, "New" | "Modified") {
        signals.push(Signal::new("PERSIST_CHANGED_SINCE_BASELINE", Family::Location, 5, format!("{} since the baseline", e.change), String::new()));
    }
    if e.kind == "Root certificate" && e.change == "New" {
        signals.push(Signal::new("CONFIG_NEW_ROOT_CERT", Family::Persistence, 20, "A trusted root certificate was added since the baseline", e.command.clone()).t("T1553.004"));
    }
    if e.kind == "Local administrator" && e.change == "New" {
        signals.push(Signal::new("CONFIG_NEW_ADMIN", Family::Persistence, 30, "A new local administrator since the baseline", e.command.clone()).t("T1098"));
    }
    if !signals.is_empty() || !limits.is_empty() {
        let f = Finding::new(Subject::Persistence(e.id.clone()), format!("{}: {}", e.kind, e.name), e.target.clone(), signals, limits);
        if f.score > 0 {
            e.finding = Some(f);
        }
    }
}

fn baseline_file() -> std::path::PathBuf {
    util::data_dir().join("persistence_baseline.dat")
}

fn legacy_baseline_file() -> std::path::PathBuf {
    util::data_dir().join("persistence_baseline.json")
}

fn save_baseline_raw(bytes: &[u8]) {
    if let Ok(sealed) = util::seal_cache("persistence-baseline", bytes) {
        let _ = std::fs::write(baseline_file(), sealed);
        let legacy = legacy_baseline_file();
        if legacy.exists() {
            let _ = std::fs::remove_file(legacy);
        }
    }
}

fn load_baseline() -> Option<serde_json::Value> {
    let sealed_path = baseline_file();
    let legacy_path = legacy_baseline_file();
    if let Ok(raw) = std::fs::read(&sealed_path) {
        if legacy_path.exists() {
            let _ = std::fs::remove_file(&legacy_path);
            super::quarantine::audit("CONFIG_TAMPERED", "Unexpected legacy persistence_baseline.json alongside sealed .dat; removed");
        }
        return match util::open_cache("persistence-baseline", &raw) {
            Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes).ok(),
            Err(tampered) => {
                if tampered {
                    super::quarantine::audit("CONFIG_TAMPERED", "persistence_baseline.dat failed DPAPI verification; rebuilding baseline");
                }
                None
            }
        };
    }
    if let Ok(bytes) = std::fs::read(&legacy_path) {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            save_baseline_raw(&bytes);
            super::quarantine::audit("BASELINE_MIGRATED", "Sealed persistence baseline with DPAPI");
            return Some(v);
        }
    }
    None
}

pub fn reset_baseline(entries: &[Entry]) {
    let now = util::now_ms();
    let map: serde_json::Map<String, serde_json::Value> = entries.iter().map(|e| (e.id.clone(), serde_json::json!([e.fingerprint(), e.first_seen_ms.max(now), e.kind, e.name]))).collect();
    let v = serde_json::json!({ "created": now, "note": "First snapshot: not necessarily clean", "entries": map });
    save_baseline_raw(v.to_string().as_bytes());
}

/// Full inventory (COM must be initialized on this thread).
pub fn scan() -> Inventory {
    let mut entries = Vec::new();
    let mut src = Vec::new();
    run_keys(&mut entries, &mut src);
    startup_folders(&mut entries, &mut src);
    winlogon(&mut entries, &mut src);
    ifeo(&mut entries, &mut src);
    appinit(&mut entries, &mut src);
    services(&mut entries, &mut src);
    tasks(&mut entries, &mut src);
    wmi(&mut entries, &mut src);
    bits(&mut entries, &mut src);
    com_hijack(&mut entries, &mut src);
    browser_extensions(&mut entries, &mut src);
    network_config(&mut entries, &mut src);
    defender_exclusions(&mut entries, &mut src);
    root_certs(&mut entries, &mut src);
    local_admins(&mut entries, &mut src);
    misc_points(&mut entries, &mut src);
    // Unique IDs (two values with the same name in different views).
    let mut seen: HashMap<String, usize> = HashMap::new();
    for e in &mut entries {
        let c = seen.entry(e.id.clone()).or_insert(0);
        *c += 1;
        if *c > 1 {
            e.id = format!("{}#{}", e.id, c);
        }
    }
    // Baseline / diff.
    let now = util::now_ms();
    let base = load_baseline();
    let mut removed = Vec::new();
    let baseline_ms;
    match &base {
        Some(b) => {
            baseline_ms = b.get("created").and_then(|v| v.as_i64()).unwrap_or(0);
            let old = b.get("entries").and_then(|v| v.as_object()).cloned().unwrap_or_default();
            let ids: HashSet<String> = entries.iter().map(|e| e.id.clone()).collect();
            for e in &mut entries {
                match old.get(&e.id) {
                    None => {
                        e.change = "New";
                        e.first_seen_ms = now;
                    }
                    Some(v) => {
                        e.first_seen_ms = v.get(1).and_then(|x| x.as_i64()).unwrap_or(baseline_ms);
                        e.change = if v.get(0).and_then(|x| x.as_str()) == Some(e.fingerprint().as_str()) { "Unchanged" } else { "Modified" };
                    }
                }
            }
            for (id, v) in &old {
                if !ids.contains(id) {
                    let kind = v.get(2).and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let name = v.get(3).and_then(|x| x.as_str()).unwrap_or(id).to_string();
                    removed.push((kind, name));
                }
            }
        }
        None => {
            for e in &mut entries {
                e.first_seen_ms = now;
            }
            reset_baseline(&entries);
            baseline_ms = now;
        }
    }
    let own = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    for e in &mut entries {
        judge(e, &own);
    }
    Inventory { entries, removed, sources: src, baseline_ms, scanned_ms: now }
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Restricts registry removals (especially via elevated CLI) to known persistence / policy keys.
pub(crate) fn allowed_reg_removal(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') || path.contains("..") {
        return false;
    }
    let p = path.trim_matches('\\').to_ascii_lowercase();
    const EXACT: [&str; 10] = [
        r"software\microsoft\windows\currentversion\run",
        r"software\microsoft\windows\currentversion\runonce",
        r"software\microsoft\windows\currentversion\policies\explorer\run",
        r"software\microsoft\windows nt\currentversion\windows",
        r"software\microsoft\windows\currentversion\runonceex",
        r"software\microsoft\windows\currentversion\runservices",
        r"software\microsoft\windows\currentversion\runservicesonce",
        r"software\policies\google\chrome\extensioninstallforcelist",
        r"software\policies\microsoft\edge\extensioninstallforcelist",
        r"software\microsoft\windows\currentversion\internet settings",
    ];
    if EXACT.contains(&p.as_str()) {
        return true;
    }
    const PREFIXES: [&str; 2] = [
        r"software\microsoft\windows nt\currentversion\image file execution options\",
        r"software\microsoft\windows nt\currentversion\silentprocessexit\",
    ];
    PREFIXES.iter().any(|pre| p.starts_with(pre) && p.len() > pre.len() && !p[pre.len()..].contains('\\'))
}

pub(crate) fn valid_service_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && name != "." && name != ".." && !name.contains(['\\', '/', '\0'])
}

pub(crate) fn valid_task_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 512 && !name.starts_with(['/', '-']) && !name.contains(['\0', '\r', '\n'])
}

/// Runs `Remove-MpPreference` or `Add-MpPreference` via an environment variable (zero shell/quote
/// interpolation — immune to ASCII and Unicode curly-quote PowerShell injection).
fn run_mp_preference(cmdlet: &str, kind: &str, value: &str) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    let param = match kind {
        "Paths" => "-ExclusionPath",
        "Processes" => "-ExclusionProcess",
        "Extensions" => "-ExclusionExtension",
        "IpAddresses" => "-ExclusionIpAddress",
        _ => return Err(format!("Unknown Defender exclusion type: {kind}")),
    };
    if value.is_empty() || value.contains('\0') {
        return Err("Invalid Defender exclusion value".into());
    }
    let ps = util::system_exe(r"WindowsPowerShell\v1.0\powershell.exe");
    let script = format!("{cmdlet} {param} $env:RUSK_DEFENDER_VALUE");
    std::process::Command::new(ps)
        .creation_flags(CREATE_NO_WINDOW)
        .env("RUSK_DEFENDER_VALUE", value)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())
}

fn run_schtasks(name: &str, enable: bool) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    if !valid_task_name(name) {
        return Err("Invalid scheduled task name".into());
    }
    let exe = util::system_exe("schtasks.exe");
    std::process::Command::new(exe)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/Change", "/TN", name, if enable { "/ENABLE" } else { "/DISABLE" }])
        .output()
        .map_err(|e| e.to_string())
}

/// Removes / disables one entry (backup of the value is returned for the audit log).
pub fn remove(e: &Entry) -> Result<String, String> {
    use windows::Win32::System::Registry::{RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD};
    match &e.removal {
        Removal::None => Err("This entry can't be removed from here".into()),
        Removal::RegValue { root, path, name, view } => unsafe {
            if !allowed_reg_removal(path) {
                return Err("Refused: registry path is outside allowed persistence keys".into());
            }
            let w = to_wide_null(path);
            let mut h = HKEY::default();
            let access = KEY_SET_VALUE | if *view == 32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
            let r = RegOpenKeyExW(hk(*root), PCWSTR(w.as_ptr()), 0, access, &mut h);
            if r.is_err() {
                return Err(format!("Registry access denied ({})", r.0));
            }
            let n = to_wide_null(name);
            let r = RegDeleteValueW(h, PCWSTR(n.as_ptr()));
            let _ = RegCloseKey(h);
            if r.is_err() { Err(format!("Could not delete the value ({})", r.0)) } else { Ok(format!(r"Deleted {}\{}\{} = {}", root_name(*root), path, name, e.command)) }
        },
        Removal::File(p) => {
            // Startup items go to the quarantine rather than being deleted.
            super::quarantine::quarantine_file(p, &["PERSISTENCE_REMOVED".into()], "Startup item removed").map(|id| format!("Moved {p} to quarantine ({id})"))
        }
        Removal::Service(name) => unsafe {
            if !valid_service_name(name) {
                return Err("Invalid service name".into());
            }
            let path = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
            let w = to_wide_null(&path);
            let mut h = HKEY::default();
            let r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(w.as_ptr()), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut h);
            if r.is_err() {
                return Err("Administrator rights are needed to disable a service".into());
            }
            let v: u32 = 4;
            let r = RegSetValueExW(h, windows::core::w!("Start"), 0, REG_DWORD, Some(&v.to_le_bytes()));
            let _ = RegCloseKey(h);
            if r.is_err() { Err("Could not disable the service".into()) } else { Ok(format!("Service {name} set to Disabled (Start = 4)")) }
        },
        Removal::DefenderExclusion(kind, v) => {
            let out = run_mp_preference("Remove-MpPreference", kind, v)?;
            if out.status.success() { Ok(format!("Defender exclusion removed: {kind} {v}")) } else { Err(format!("Could not remove the exclusion: {}", String::from_utf8_lossy(&out.stderr).trim())) }
        }
        Removal::Task(name) => {
            let out = run_schtasks(name, false)?;
            if out.status.success() { Ok(format!("Scheduled task {name} disabled")) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
        }
    }
}

// ---------------------------------------------------------------- quarantine integration

/// A removal the elevated quarantine job can carry.
pub fn removal_to_json(e: &Entry) -> serde_json::Value {
    let label = format!("{}: {}", e.kind, e.name);
    match &e.removal {
        Removal::RegValue { root, path, name, view } => serde_json::json!({"kind": "reg", "root": root, "path": path, "name": name, "view": view, "label": label}),
        Removal::Service(n) => serde_json::json!({"kind": "service", "name": n, "label": label}),
        Removal::Task(n) => serde_json::json!({"kind": "task", "name": n, "label": label}),
        Removal::File(p) => serde_json::json!({"kind": "file", "path": p, "label": label}),
        Removal::DefenderExclusion(k, v) => serde_json::json!({"kind": "defender", "type": k, "value": v, "label": label}),
        Removal::None => serde_json::json!({"kind": "none", "label": label}),
    }
}

fn raw_value(root: u8, path: &str, name: &str, view: u32) -> Option<(u32, Vec<u8>)> {
    use windows::Win32::System::Registry::{RegQueryValueExW, REG_VALUE_TYPE};
    let k = open_key(hk(root), path, view)?;
    let w = to_wide_null(name);
    let mut kind = REG_VALUE_TYPE::default();
    let mut data = vec![0u8; 65536];
    let mut len = data.len() as u32;
    let r = unsafe { RegQueryValueExW(k.0, PCWSTR(w.as_ptr()), None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut len)) };
    r.is_ok().then(|| {
        data.truncate(len as usize);
        (kind.0, data)
    })
}

/// Removes one autostart entry and returns a backup (and, for a startup file, its content).
pub fn backup_and_remove(v: &serde_json::Value) -> Result<(serde_json::Value, Option<(String, Vec<u8>)>), String> {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let label = s("label");
    let mk = |removal: Removal| {
        let mut e = Entry::new("Autostart", "", label.clone(), "", "", removal);
        e.command.clear();
        e
    };
    match s("kind").as_str() {
        "reg" => {
            let (root, view, path, name) = (n("root") as u8, n("view") as u32, s("path"), s("name"));
            let (kind, data) = raw_value(root, &path, &name, view).ok_or("Value not found")?;
            remove(&mk(Removal::RegValue { root, path: path.clone(), name: name.clone(), view }))?;
            Ok((serde_json::json!({"kind": "reg", "root": root, "view": view, "path": path, "name": name, "type": kind, "data": data.iter().map(|b| format!("{b:02x}")).collect::<String>(), "label": label}), None))
        }
        "service" => {
            let name = s("name");
            if !valid_service_name(&name) {
                return Err("Invalid service name".into());
            }
            let start = open_key(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{name}"), 64).and_then(|k| value(&k, "Start")).unwrap_or_else(|| "2".into());
            remove(&mk(Removal::Service(name.clone())))?;
            Ok((serde_json::json!({"kind": "service", "name": name, "start": start, "label": label}), None))
        }
        "task" => {
            let name = s("name");
            remove(&mk(Removal::Task(name.clone())))?;
            Ok((serde_json::json!({"kind": "task", "name": name, "label": label}), None))
        }
        "file" => {
            let p = s("path");
            if util::is_reparse_point(std::path::Path::new(&p), true) {
                return Err("Refused: startup file path contains a symbolic link / reparse point".into());
            }
            if let Some(why) = super::quarantine::protected(&p) {
                return Err(format!("Refused: {why}"));
            }
            let data = std::fs::read(&p).map_err(|e| e.to_string())?;
            std::fs::remove_file(&p).map_err(|e| e.to_string())?;
            Ok((serde_json::json!({"kind": "file", "path": p, "label": label}), Some((p, data))))
        }
        "defender" => {
            let (t, val) = (s("type"), s("value"));
            remove(&mk(Removal::DefenderExclusion(t.clone(), val.clone())))?;
            Ok((serde_json::json!({"kind": "defender", "type": t, "value": val, "label": label}), None))
        }
        _ => Err(format!("{label}: can't be removed automatically")),
    }
}

/// Puts a removed autostart entry back (quarantine restore).
pub fn restore_backup(b: &serde_json::Value) -> Result<(), String> {
    use windows::Win32::System::Registry::{RegCloseKey, RegCreateKeyExW, RegSetValueExW, KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, REG_VALUE_TYPE};
    let s = |k: &str| b.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let n = |k: &str| b.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    match s("kind").as_str() {
        "reg" => unsafe {
            let reg_path = s("path");
            if !allowed_reg_removal(&reg_path) {
                return Err("Refused: registry path is outside allowed persistence keys".into());
            }
            let path = to_wide_null(&reg_path);
            let name = to_wide_null(&s("name"));
            let data = util::hex_decode(&s("data")).ok_or("Corrupted registry backup data")?;
            let mut h = HKEY::default();
            let access = KEY_SET_VALUE | if n("view") == 32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
            RegCreateKeyExW(hk(n("root") as u8), PCWSTR(path.as_ptr()), 0, PCWSTR::null(), REG_OPTION_NON_VOLATILE, access, None, &mut h, None).ok().map_err(|e| e.message())?;
            let r = RegSetValueExW(h, PCWSTR(name.as_ptr()), 0, REG_VALUE_TYPE(n("type") as u32), Some(&data));
            let _ = RegCloseKey(h);
            r.ok().map_err(|e| e.message())
        },
        "service" => unsafe {
            let name = s("name");
            if !valid_service_name(&name) {
                return Err("Invalid service name".into());
            }
            let path = to_wide_null(&format!(r"SYSTEM\CurrentControlSet\Services\{name}"));
            let mut h = HKEY::default();
            RegCreateKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(path.as_ptr()), 0, PCWSTR::null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_WOW64_64KEY, None, &mut h, None).ok().map_err(|e| e.message())?;
            let v: u32 = s("start").parse().unwrap_or(2);
            let r = RegSetValueExW(h, windows::core::w!("Start"), 0, windows::Win32::System::Registry::REG_DWORD, Some(&v.to_le_bytes()));
            let _ = RegCloseKey(h);
            r.ok().map_err(|e| e.message())
        },
        "task" => {
            let out = run_schtasks(&s("name"), true)?;
            if out.status.success() { Ok(()) } else { Err("schtasks failed".into()) }
        }
        "defender" => {
            let out = run_mp_preference("Add-MpPreference", &s("type"), &s("value"))?;
            if out.status.success() { Ok(()) } else { Err("Add-MpPreference failed".into()) }
        }
        _ => Ok(()), // startup files come back from the container
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_validators() {
        assert!(allowed_reg_removal(r"Software\Microsoft\Windows\CurrentVersion\Run"));
        assert!(allowed_reg_removal(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\evil.exe"));
        assert!(!allowed_reg_removal(r"SYSTEM\CurrentControlSet\Control\Lsa"));
        assert!(!allowed_reg_removal(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\..\Lsa"));
        assert!(!allowed_reg_removal(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\a\b"));

        assert!(valid_service_name("MyService_1"));
        assert!(!valid_service_name(r"..\..\Control\Lsa"));
        assert!(!valid_service_name("foo/bar"));
        assert!(!valid_service_name(""));

        assert!(valid_task_name(r"\Microsoft\Windows\MyTask"));
        assert!(!valid_task_name("/F"));
        assert!(!valid_task_name("-flag"));
        assert!(!valid_task_name("bad\nname"));
    }
}
