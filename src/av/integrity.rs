//! Driver and boot integrity from user mode (guide §14) and security posture checks (§28.14):
//! loaded kernel drivers with their signatures, Secure Boot, VBS / HVCI, test signing, Defender,
//! firewall, UAC, SmartScreen. A compromised kernel can lie to user mode: the page says so.

use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

use super::model::{Family, Finding, Signal, Subject};
use super::sig;
use super::util::{self, dirs, reg};

#[derive(Clone, Debug)]
pub struct Driver {
    pub path: String,
    pub signer: String,
    pub finding: Option<Finding>,
}

#[derive(Clone, Debug)]
pub struct Posture {
    pub name: &'static str,
    pub state: String,
    /// true = good, false = weakened, None = unknown.
    pub good: Option<bool>,
    pub note: &'static str,
}

pub fn drivers() -> Vec<Driver> {
    use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
    let mut bases = vec![std::ptr::null_mut::<core::ffi::c_void>(); 2048];
    let mut needed = 0u32;
    unsafe {
        if EnumDeviceDrivers(bases.as_mut_ptr(), (bases.len() * std::mem::size_of::<usize>()) as u32, &mut needed).is_err() {
            return Vec::new();
        }
    }
    let count = (needed as usize / std::mem::size_of::<usize>()).min(bases.len());
    let d = dirs();
    let mut out = Vec::new();
    for &base in &bases[..count] {
        let mut buf = vec![0u16; 1024];
        let n = unsafe { GetDeviceDriverFileNameW(base, &mut buf) };
        if n == 0 {
            continue;
        }
        let raw = String::from_utf16_lossy(&buf[..n as usize]);
        let lower = raw.to_lowercase();
        // Crash dump stack copies (dump_*.sys) exist only in memory.
        if util::file_name(&lower).starts_with("dump_") {
            continue;
        }
        let path = if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
            format!(r"{}\{}", d.windows, rest)
        } else if lower.starts_with(r"\??\") {
            raw[4..].to_string()
        } else if lower.starts_with(r"\windows\") {
            format!("{}{}", d.system_drive, raw)
        } else if !raw.contains('\\') {
            format!(r"{}\drivers\{}", d.system32, raw)
        } else {
            raw.clone()
        };
        let s = sig::verify_cached(&path);
        let pl = path.to_lowercase();
        let mut signals = Vec::new();
        let in_normal = util::under(&pl, &format!(r"{}\drivers", d.system32)) || util::under(&pl, &format!(r"{}\driverstore", d.system32)) || util::under(&pl, &d.system32);
        if s.bad() {
            signals.push(Signal::new("DRIVER_UNSIGNED", Family::Integrity, 40, "Loaded kernel driver without a valid signature", s.describe()).t("T1014"));
        }
        if !in_normal {
            signals.push(Signal::new("DRIVER_UNUSUAL_PATH", Family::Integrity, if util::user_writable(&pl) { 40 } else { 15 }, "Kernel driver loaded from outside the Windows driver folders", util::redact(&path)).t("T1014"));
        }
        if !std::path::Path::new(&path).exists() {
            signals.push(Signal::new("DRIVER_FILE_MISSING", Family::Integrity, 20, "Driver file not found on disk (hidden or removed after loading)", util::redact(&path)).t("T1014"));
        }
        let finding = (!signals.is_empty()).then(|| Finding::new(Subject::Driver(path.clone()), util::file_name(&path).to_string(), path.clone(), signals, Vec::new()));
        out.push(Driver { signer: s.describe(), path, finding });
    }
    out
}

fn dword(path: &str, name: &str) -> Option<u32> {
    reg(HKEY_LOCAL_MACHINE, path, name).and_then(|v| v.parse().ok())
}

pub fn posture() -> Vec<Posture> {
    let mut out = Vec::new();
    let sb = dword(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
    out.push(Posture { name: "Secure Boot", state: match sb { Some(1) => "On".into(), Some(_) => "Off".into(), None => "Not supported / unknown".into() }, good: sb.map(|v| v == 1), note: "Blocks unsigned boot loaders (bootkits)" });
    let hvci = dword(r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled");
    out.push(Posture { name: "Memory integrity (HVCI)", state: match hvci { Some(1) => "On".into(), Some(_) => "Off".into(), None => "Off / unknown".into() }, good: Some(hvci == Some(1)), note: "Blocks vulnerable or unsigned kernel code" });
    let vbs = dword(r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity");
    out.push(Posture { name: "Virtualization-based security", state: match vbs { Some(1) => "Enabled".into(), Some(_) => "Disabled".into(), None => "Not configured".into() }, good: vbs.map(|v| v == 1), note: "Isolates credentials and code integrity checks" });
    let lsa_ppl = dword(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
    out.push(Posture { name: "LSA protection", state: match lsa_ppl { Some(1) | Some(2) => "On".into(), _ => "Off".into() }, good: Some(matches!(lsa_ppl, Some(1) | Some(2))), note: "Makes credential dumping from lsass harder" });
    let opts = reg(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control", "SystemStartOptions").unwrap_or_default().to_uppercase();
    let test = opts.contains("TESTSIGNING");
    let nointegrity = opts.contains("DISABLE_INTEGRITY_CHECKS") || opts.contains("NOINTEGRITYCHECKS");
    out.push(Posture { name: "Driver signature enforcement", state: if nointegrity { "Integrity checks disabled".into() } else if test { "Test signing mode".into() } else { "Enforced".into() }, good: Some(!test && !nointegrity), note: "Test signing lets any self-signed driver load" });
    out.push(Posture { name: "Kernel debugging", state: if opts.contains("DEBUG") { "On".into() } else { "Off".into() }, good: Some(!opts.contains("DEBUG")), note: "Boot option; unusual on a normal PC" });
    // Defender.
    let rtp_off = dword(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1) || dword(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1);
    let av_off = dword(r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware") == Some(1);
    let tamper = dword(r"SOFTWARE\Microsoft\Windows Defender\Features", "TamperProtection");
    out.push(Posture { name: "Microsoft Defender real-time protection", state: if av_off { "Disabled by policy".into() } else if rtp_off { "Off".into() } else { "On (or another antivirus is registered)".into() }, good: Some(!av_off && !rtp_off), note: "Rusk Manager does not replace an antivirus" });
    out.push(Posture { name: "Defender tamper protection", state: match tamper { Some(5) => "On".into(), Some(4) | Some(0) => "Off".into(), Some(v) => format!("State {v}"), None => "Unknown".into() }, good: match tamper { Some(5) => Some(true), Some(0) | Some(4) => Some(false), _ => None }, note: "Stops malware from switching Defender off" });
    // Firewall profiles.
    for (profile, label) in [("DomainProfile", "Firewall (domain)"), ("StandardProfile", "Firewall (private)"), ("PublicProfile", "Firewall (public)")] {
        let v = dword(&format!(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}"), "EnableFirewall");
        let p = dword(&format!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{profile}"), "EnableFirewall");
        let on = p.or(v);
        out.push(Posture { name: label, state: match on { Some(1) => "On".into(), Some(_) => "Off".into(), None => "Unknown".into() }, good: on.map(|v| v == 1), note: "" });
    }
    let lua = dword(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
    let consent = dword(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin");
    out.push(Posture { name: "User Account Control", state: match (lua, consent) { (Some(0), _) => "Off".into(), (_, Some(0)) => "On, never notify".into(), (_, Some(v)) => format!("On (level {v})"), _ => "On".into() }, good: Some(lua != Some(0) && consent != Some(0)), note: "Silent elevation helps malware" });
    let ss = reg(HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen").or_else(|| reg(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled"));
    out.push(Posture { name: "SmartScreen for apps", state: match ss.as_deref() { Some("0") | Some("Off") => "Off".into(), Some(v) => format!("On ({v})"), None => "Default (on)".into() }, good: Some(!matches!(ss.as_deref(), Some("0") | Some("Off"))), note: "Warns before running unknown downloads" });
    let rdp = dword(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
    out.push(Posture { name: "Remote Desktop", state: match rdp { Some(0) => "Allowed".into(), _ => "Not allowed".into() }, good: Some(rdp != Some(0)), note: "Open RDP is a common way in" });
    let wdigest = dword(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential");
    out.push(Posture { name: "WDigest cleartext credentials", state: if wdigest == Some(1) { "Enabled (weak)".into() } else { "Disabled".into() }, good: Some(wdigest != Some(1)), note: "UseLogonCredential=1 caches plaintext passwords in LSASS memory" });
    let aie_lm = dword(r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated") == Some(1);
    let aie_cu = reg(HKEY_CURRENT_USER, r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated").and_then(|v| v.parse::<u32>().ok()) == Some(1);
    let aie = aie_lm && aie_cu;
    out.push(Posture { name: "MSI AlwaysInstallElevated", state: if aie { "Enabled (privilege escalation risk)".into() } else { "Off".into() }, good: Some(!aie), note: "Lets any user run MSI packages as SYSTEM" });
    out
}

/// Weakened posture items as host findings.
pub fn posture_findings(items: &[Posture]) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in items {
        if p.good != Some(false) {
            continue;
        }
        let (rule, w, t) = match p.name {
            "Driver signature enforcement" => ("POSTURE_DSE_WEAKENED", 40, "T1553.006"),
            "Microsoft Defender real-time protection" => ("POSTURE_DEFENDER_OFF", 30, "T1562.001"),
            "Defender tamper protection" => ("POSTURE_TAMPER_OFF", 15, "T1562.001"),
            "User Account Control" => ("POSTURE_UAC_WEAK", 20, "T1548.002"),
            "WDigest cleartext credentials" => ("POSTURE_WDIGEST_CLEARTEXT", 30, "T1003.001"),
            "MSI AlwaysInstallElevated" => ("POSTURE_ALWAYS_INSTALL_ELEVATED", 25, "T1548"),
            n if n.starts_with("Firewall") => ("POSTURE_FIREWALL_OFF", 20, "T1562.004"),
            _ => continue,
        };
        out.push(Finding::new(Subject::Host, p.name.to_string(), String::new(), vec![Signal::new(rule, Family::Integrity, w, format!("{}: {}", p.name, p.state), p.note.to_string()).t(t)], Vec::new()));
    }
    out
}
