//! The threat reference catalog (guide §35–37): MITRE ATT&CK software (842 records with aliases,
//! platforms and techniques) and the Malpedia source IDs (3855), from the 2026-12-14 snapshot.
//! It is reference metadata: names are indexed for search and enrichment, and a name match is
//! only a weak reputation hint, never a verdict (a sample can be renamed, a name can be generic).

use std::collections::HashMap;
use std::sync::OnceLock;

const DATA: &str = include_str!("catalog.tsv");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Mitre,
    Malpedia,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub source: Source,
    pub id: String,
    /// "malware" / "tool" (MITRE source type), or the Malpedia platform prefix.
    pub kind: String,
    pub name: String,
    pub aliases: Vec<String>,
    pub platforms: Vec<String>,
    pub techniques: Vec<String>,
    /// Documented masquerading / injection / hiding techniques (the catalog's selection).
    pub selected: Vec<String>,
}

impl Entry {
    pub fn url(&self) -> String {
        match self.source {
            Source::Mitre => format!("https://attack.mitre.org/software/{}/", self.id),
            Source::Malpedia => format!("https://malpedia.caad.fkie.fraunhofer.de/details/{}", self.id),
        }
    }
    pub fn windows(&self) -> bool {
        match self.source {
            Source::Mitre => self.platforms.iter().any(|p| p.eq_ignore_ascii_case("windows")),
            Source::Malpedia => matches!(self.kind.as_str(), "win" | "ps1" | "js" | "vbs" | "py" | "jar"),
        }
    }
}

pub struct Catalog {
    pub entries: Vec<Entry>,
    pub techniques: HashMap<String, String>,
    pub sources: Vec<String>,
    index: HashMap<String, Vec<usize>>,
}

/// Normalized name for matching: lowercase letters and digits only.
pub fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_lowercase()).collect()
}

/// Names that are ordinary Windows binaries, generic words or legitimate products: a process
/// with such a name says nothing about the catalog entry.
const GENERIC: &[&str] = &[
    "agent", "update", "updater", "client", "server", "service", "services", "host", "explorer", "system", "windows", "svchost", "launcher", "installer", "helper",
    "loader", "cmd", "net", "at", "ping", "reg", "powershell", "rundll32", "regsvr32", "certutil", "bitsadmin", "schtasks", "wmic", "tor", "netsh", "ipconfig", "systeminfo",
    "tasklist", "whoami", "expand", "ftp", "esentutl", "netstat", "nltest", "route", "wevtutil", "xcopy", "forfiles", "arp", "dsquery", "route", "query", "msiexec", "mshta",
    "regedit", "taskkill", "sc", "vssadmin", "wscript", "cscript", "notepad", "chrome", "firefox", "teams", "zoom", "steam", "discord", "telegram", "skype", "dropbox",
    "onedrive", "outlook", "excel", "word", "office", "java", "python", "node", "git", "ssh", "putty", "winrar", "7zip", "anydesk", "teamviewer", "vnc", "rdp", "remote",
    "shell", "backdoor", "trojan", "virus", "worm", "miner", "bot", "rat", "stealer", "spy", "keylogger", "ransomware", "dropper", "downloader",
];

impl Catalog {
    fn load() -> Catalog {
        let mut entries = Vec::new();
        let mut techniques = HashMap::new();
        let mut sources = Vec::new();
        for line in DATA.lines() {
            if let Some(rest) = line.strip_prefix("# source ") {
                sources.push(rest.to_string());
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f.first().copied() {
                Some("M") if f.len() >= 7 => {
                    let split = |s: &str, sep: char| s.split(sep).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect::<Vec<_>>();
                    entries.push(Entry {
                        source: Source::Mitre,
                        id: f[1].into(),
                        kind: f[2].into(),
                        name: f[3].into(),
                        aliases: split(f[4], '|'),
                        platforms: split(f[5], '|'),
                        techniques: split(f[6], ','),
                        selected: f.get(7).map(|s| split(s, ',')).unwrap_or_default(),
                    });
                }
                Some("P") if f.len() >= 2 => {
                    let id = f[1].to_string();
                    let (prefix, name) = id.split_once('.').unwrap_or(("", id.as_str()));
                    entries.push(Entry {
                        source: Source::Malpedia,
                        kind: prefix.into(),
                        name: name.replace('_', " "),
                        aliases: Vec::new(),
                        platforms: Vec::new(),
                        techniques: Vec::new(),
                        selected: Vec::new(),
                        id,
                    });
                }
                Some("T") if f.len() >= 3 => {
                    techniques.insert(f[1].to_string(), f[2].to_string());
                }
                _ => {}
            }
        }
        let mut index: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            let mut keys: Vec<String> = std::iter::once(e.name.as_str()).chain(e.aliases.iter().map(String::as_str)).map(norm).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                if !k.is_empty() {
                    index.entry(k).or_default().push(i);
                }
            }
        }
        Catalog { entries, techniques, sources, index }
    }

    /// Entries whose name or alias equals `name` (normalized).
    pub fn exact(&self, name: &str) -> Vec<&Entry> {
        self.index.get(&norm(name)).map(|v| v.iter().map(|&i| &self.entries[i]).collect()).unwrap_or_default()
    }

    /// Substring search over names, aliases and IDs (Security > Catalog).
    pub fn search(&self, q: &str, limit: usize) -> Vec<&Entry> {
        let q = q.trim().to_lowercase();
        let nq = norm(&q);
        let mut out: Vec<&Entry> = Vec::new();
        for e in &self.entries {
            if q.is_empty()
                || e.id.to_lowercase().contains(&q)
                || norm(&e.name).contains(&nq) && !nq.is_empty()
                || e.aliases.iter().any(|a| norm(a).contains(&nq) && !nq.is_empty())
                || e.techniques.iter().any(|t| t.eq_ignore_ascii_case(&q))
            {
                out.push(e);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    pub fn technique_name(&self, id: &str) -> Option<&str> {
        self.techniques.get(id).map(String::as_str).or_else(|| builtin_technique(id))
    }

    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let mitre = self.entries.iter().filter(|e| e.source == Source::Mitre).count();
        let mal = self.entries.iter().filter(|e| e.source == Source::Mitre && e.kind == "malware" && e.windows()).count();
        let pedia = self.entries.len() - mitre;
        let pedia_win = self.entries.iter().filter(|e| e.source == Source::Malpedia && e.kind == "win").count();
        (mitre, mal, pedia, pedia_win)
    }
}

pub fn get() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(Catalog::load)
}

/// A process / file name that equals a catalog name: a weak reputation hint (guide §35.1: no
/// automatic name → family mapping). Generic names and short names are skipped.
pub fn name_hint(stem: &str) -> Option<(&'static Entry, bool)> {
    let n = norm(stem);
    if n.chars().count() < 5 || GENERIC.contains(&n.as_str()) {
        return None;
    }
    let cat = get();
    let hits = cat.exact(stem);
    // Prefer a MITRE malware record, then a Windows Malpedia ID, then a tool.
    let pick = hits
        .iter()
        .find(|e| e.source == Source::Mitre && e.kind == "malware" && e.windows())
        .or_else(|| hits.iter().find(|e| e.source == Source::Malpedia && e.kind == "win"))
        .or_else(|| hits.iter().find(|e| e.source == Source::Mitre && e.kind == "tool" && e.windows()))?;
    let tool = pick.source == Source::Mitre && pick.kind == "tool";
    Some((*pick, tool))
}

fn builtin_technique(id: &str) -> Option<&'static str> {
    Some(match id {
        "T1036" => "Masquerading",
        "T1036.003" => "Rename Legitimate Utilities",
        "T1036.005" => "Match Legitimate Resource Name or Location",
        "T1036.007" => "Double File Extension",
        "T1036.002" => "Right-to-Left Override",
        "T1036.001" => "Invalid Code Signature",
        "T1055" => "Process Injection",
        "T1055.012" => "Process Hollowing",
        "T1059" => "Command and Scripting Interpreter",
        "T1059.001" => "PowerShell",
        "T1059.005" => "Visual Basic",
        "T1059.007" => "JavaScript",
        "T1218" => "System Binary Proxy Execution",
        "T1218.001" => "Compiled HTML File",
        "T1218.005" => "Mshta",
        "T1218.007" => "Msiexec",
        "T1218.010" => "Regsvr32",
        "T1218.011" => "Rundll32",
        "T1202" => "Indirect Command Execution",
        "T1021.002" => "SMB/Windows Admin Shares",
        "T1027.009" => "Embedded Payloads",
        "T1490" => "Inhibit System Recovery",
        "T1548" => "Abuse Elevation Control Mechanism",
        "T1105" => "Ingress Tool Transfer",
        "T1547" => "Boot or Logon Autostart Execution",
        "T1547.001" => "Registry Run Keys / Startup Folder",
        "T1547.004" => "Winlogon Helper DLL",
        "T1546.012" => "Image File Execution Options Injection",
        "T1546.010" => "AppInit DLLs",
        "T1546.015" => "Component Object Model Hijacking",
        "T1546.003" => "WMI Event Subscription",
        "T1543.003" => "Windows Service",
        "T1053.005" => "Scheduled Task",
        "T1197" => "BITS Jobs",
        "T1176" => "Browser Extensions",
        "T1562.001" => "Disable or Modify Tools",
        "T1562.004" => "Disable or Modify System Firewall",
        "T1553.004" => "Install Root Certificate",
        "T1565" => "Data Manipulation",
        "T1486" => "Data Encrypted for Impact",
        "T1496" => "Resource Hijacking",
        "T1003" => "OS Credential Dumping",
        "T1003.001" => "LSASS Memory",
        "T1071" => "Application Layer Protocol",
        "T1571" => "Non-Standard Port",
        "T1090" => "Proxy",
        "T1204" => "User Execution",
        "T1204.002" => "Malicious File",
        "T1564.004" => "NTFS File Attributes",
        "T1574.001" => "DLL Search Order Hijacking",
        "T1574.002" => "DLL Side-Loading",
        "T1014" => "Rootkit",
        "T1542" => "Pre-OS Boot",
        "T1137" => "Office Application Startup",
        "T1112" => "Modify Registry",
        "T1098" => "Account Manipulation",
        "T1136.001" => "Local Account",
        "T1497" => "Virtualization/Sandbox Evasion",
        "T1622" => "Debugger Evasion",
        "T1027" => "Obfuscated Files or Information",
        "T1140" => "Deobfuscate/Decode Files or Information",
        _ => return None,
    })
}
