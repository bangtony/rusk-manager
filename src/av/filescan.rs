//! File scanner (guide §9, §32): Quick / Full / Custom scans with a manifest, resource limits,
//! cancellation and explicit per-file states (scanned, unstable, access denied, too large,
//! unsupported, excluded). Each file: SHA-256 + local indicators, real type vs extension, PE
//! analysis, signature, Mark-of-the-Web, script / LNK / URL / ZIP analysis and byte signatures.
//! Nothing is ever executed or extracted to disk.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;

use super::model::{Category, Family, Finding, Signal, Subject};
use super::sig;
use super::util::{self, dirs};

pub const MAX_CONTENT: u64 = 64 * 1024 * 1024;
pub const MAX_HASH: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Quick,
    Full,
    Custom,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Quick => "Quick scan",
            Mode::Full => "Full scan",
            Mode::Custom => "Custom scan",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    Scanned,
    Unstable,
    AccessDenied,
    TooLarge,
    Unsupported,
    Excluded,
    Error,
}

impl FileState {
    pub fn label(self) -> &'static str {
        match self {
            FileState::Scanned => "Scanned",
            FileState::Unstable => "Changed while reading",
            FileState::AccessDenied => "Access denied",
            FileState::TooLarge => "Too large (partial)",
            FileState::Unsupported => "Content not supported",
            FileState::Excluded => "Excluded",
            FileState::Error => "Error",
        }
    }
}

#[derive(Clone, Debug)]
pub struct FileResult {
    pub path: String,
    pub size: u64,
    pub kind: &'static str,
    pub state: FileState,
    pub sha256: String,
    pub signer: String,
    pub note: String,
    pub finding: Option<Finding>,
}

#[derive(Default)]
pub struct Progress {
    pub seen: AtomicU64,
    pub scanned: AtomicU64,
    pub flagged: AtomicU64,
    pub incomplete: AtomicU64,
    pub bytes: AtomicU64,
    pub cancel: AtomicBool,
    pub done: AtomicBool,
    pub current: Mutex<String>,
}

pub struct Job {
    pub id: String,
    pub mode: Mode,
    pub roots: Vec<String>,
    pub started_ms: i64,
    pub finished_ms: i64,
    pub progress: Arc<Progress>,
    /// Flagged and incomplete files (clean files are only counted).
    pub results: Vec<FileResult>,
    pub cancelled: bool,
    pub limits: String,
}

// ---------------------------------------------------------------- byte signatures

pub struct Rule {
    pub name: String,
    pub category: Category,
    pub weight: u32,
    pub technique: &'static str,
    pub min: usize,
    pub patterns: Vec<Vec<u8>>,
    /// Command text that only means something in scripts (binaries of Windows and security
    /// products legitimately contain these strings).
    pub scripts_only: bool,
}

/// Built-in patterns are stored reversed, so Rusk Manager's own executable doesn't contain the
/// strings it looks for (antivirus engines would otherwise flag it, e.g. for the EICAR string).
fn rev(v: &[&str]) -> Vec<Vec<u8>> {
    v.iter().map(|x| x.bytes().rev().collect()).collect()
}

pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn builtin_rules() -> Vec<Rule> {
    let r = |name: &str, category: Category, weight: u32, technique: &'static str, min: usize, scripts_only: bool, p: &[&str]| Rule { name: name.into(), category, weight, technique, min, patterns: rev(p), scripts_only };
    vec![
        r("EICAR test file (harmless test, not a virus)", Category::ConfirmedMalware, 100, "", 1, false, &[r#"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X"#]),
        r("Cryptocurrency miner", Category::PotentiallyUnwanted, 35, "T1496", 2, false, &[r#"//:pct+mutarts"#, r#"//:lss+mutarts"#, r#"level-etanod--"#, r#"thginotpyrc"#, r#"tnih-sdaerht-xam-upc--"#]),
        r("Credential dumping tool (Mimikatz family)", Category::DualUseTool, 45, "T1003.001", 2, false, &[r#"sdrowssapnogol::aslrukes"#, r#"iwiklitneg"#, r#"mas::pmudasl"#, r#"nedlog::sorebrek"#]),
        r("Post-exploitation beacon strings", Category::SuspiciousActivity, 40, "T1071", 2, false, &[r#"redaoLevitcelfeR"#, r#"lld.nocaeb"#, r#"lld.46x.nocaeb"#]),
        r("Browser / wallet data stealer strings", Category::SuspiciousActivity, 30, "T1555.003", 3, false, &[r#"ataD nigoL\tluafeD\ataD resU\emorhC\elgooG\"#, r#"tad.tellaw"#, r#"tellaw.sudoxe\sudoxE"#, r#"atadt\potkseD margeleT\"#, r#"stellaw\murtcelE\"#]),
        r("Ransom note text", Category::SuspiciousActivity, 35, "T1486", 1, false, &[r#"detpyrcne neeb evah selif ruoy"#, r#"detpyrcne neeb evah selif ruoY"#, r#"DETPYRCNE ERA SELIF RUOY"#, r#"detpyrcne era selif ruoy lla"#, r#"selif ruoy tpyrced oT"#]),
        r("Shadow copy deletion", Category::SuspiciousActivity, 40, "T1490", 1, false, &[r#"swodahs eteled nimdassv"#, r#"swodahs eteled exe.nimdassv"#, r#"eteled ypocwodahs cimw"#, r#"on delbaneyrevocer }tluafed{ tes/ tidedcb"#]),
        r("AMSI bypass", Category::SuspiciousActivity, 40, "T1562.001", 1, true, &[r#"deliaFtinIisma"#, r#"slitUismA"#]),
        r("Defender tampering commands", Category::SuspiciousActivity, 35, "T1562.001", 1, true, &[r#"htaPnoisulcxE- ecnereferPpM-ddA"#, r#"gnirotinoMemitlaeRelbasiD- ecnereferPpM-teS"#, r#"noitcetorPVAOIelbasiD- ecnereferPpM-teS"#]),
        r("RAT configuration strings", Category::SuspiciousActivity, 40, "T1219", 2, false, &[r#"TARjn"#, r#"|'|'|"#, r#"TARcnysA"#, r#"tneilC.rasauQ"#, r#"taRcD"#, r#"tneilC eroConaN"#, r#"TARmoneV"#]),
        r("Autorun installation from script", Category::SuspiciousActivity, 20, "T1547.001", 1, true, &[r#"v/ "nuR\noisreVtnerruC"#, r#"v/ nuR\noisreVtnerruC"#, r#"etaerc/ sksathcs"#, r#"ksaTdeludehcS-retsigeR"#]),
    ]
}

/// Rules = built-in + `rules.txt` in the data folder ("name|category|weight|min|pattern;pattern",
/// a pattern starting with "hex:" is hex bytes).
pub fn load_rules() -> Vec<Rule> {
    let mut rules = builtin_rules();
    if let Ok(text) = std::fs::read_to_string(util::data_dir().join("rules.txt")) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.splitn(5, '|').collect();
            if f.len() < 5 {
                continue;
            }
            let category = match f[1].to_lowercase().as_str() {
                "malware" => Category::ConfirmedMalware,
                "pua" => Category::PotentiallyUnwanted,
                "dualuse" => Category::DualUseTool,
                _ => Category::SuspiciousActivity,
            };
            let patterns: Vec<Vec<u8>> = f[4]
                .split(';')
                .filter(|p| !p.is_empty())
                .filter_map(|p| if let Some(h) = p.strip_prefix("hex:") { (0..h.len() / 2).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()).collect() } else { Some(p.as_bytes().to_vec()) })
                .collect();
            if patterns.is_empty() {
                continue;
            }
            rules.push(Rule { name: format!("{} (user rule)", f[0]), category, weight: f[2].parse().unwrap_or(30).min(100), technique: "", min: f[3].parse().unwrap_or(1).max(1), patterns, scripts_only: false });
        }
    }
    rules
}

/// Local indicators: SHA-256 → label (built-in EICAR + `iocs.txt` lines "sha256 label").
pub fn load_iocs() -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert(EICAR_SHA256.to_string(), "EICAR test file".to_string());
    if let Ok(text) = std::fs::read_to_string(util::data_dir().join("iocs.txt")) {
        for line in text.lines() {
            let mut it = line.trim().splitn(2, char::is_whitespace);
            if let Some(h) = it.next().filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())) {
                m.insert(h.to_lowercase(), it.next().unwrap_or("user indicator").trim().to_string());
            }
        }
    }
    m
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    // Horspool.
    let n = needle.len();
    let mut skip = [n; 256];
    for (i, &b) in needle[..n - 1].iter().enumerate() {
        skip[b as usize] = n - 1 - i;
    }
    let mut i = 0;
    while i + n <= hay.len() {
        if hay[i + n - 1] == needle[n - 1] && &hay[i..i + n] == needle {
            return true;
        }
        i += skip[hay[i + n - 1] as usize];
    }
    false
}

fn wide(p: &[u8]) -> Vec<u8> {
    p.iter().flat_map(|&b| [b, 0]).collect()
}

fn rule_hits(data: &[u8], rules: &[Rule], script: bool) -> Vec<Signal> {
    let mut out = Vec::new();
    for r in rules.iter().filter(|r| script || !r.scripts_only) {
        let hits: Vec<&Vec<u8>> = r.patterns.iter().filter(|p| find(data, p) || (p.len() >= 6 && find(data, &wide(p)))).collect();
        if hits.len() >= r.min.min(r.patterns.len()) {
            let shown: Vec<String> = hits.iter().take(4).map(|p| String::from_utf8_lossy(p).chars().take(40).collect()).collect();
            let _ = &shown;
            let mut s = Signal::new("FILE_SIGNATURE_MATCH", if r.category == Category::ConfirmedMalware { Family::Reputation } else { Family::File }, r.weight, format!("Content matches: {}", r.name), format!("{} of {} patterns: {}", hits.len(), r.patterns.len(), shown.join(", "))).cat(r.category);
            if !r.technique.is_empty() {
                s = s.t(r.technique);
            }
            out.push(s);
        }
    }
    out
}

// ---------------------------------------------------------------- per-file analysis

fn detect(head: &[u8], ext: &str) -> &'static str {
    let starts = |m: &[u8]| head.starts_with(m);
    if starts(b"MZ") {
        return "PE executable";
    }
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") {
        return match ext {
            "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" => "Office document (OOXML)",
            "jar" => "Java archive",
            "apk" => "Android package",
            _ => "ZIP archive",
        };
    }
    if starts(b"Rar!") {
        return "RAR archive";
    }
    if starts(b"7z\xBC\xAF\x27\x1C") {
        return "7-Zip archive";
    }
    if starts(b"%PDF") {
        return "PDF document";
    }
    if starts(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return if ext == "msi" { "Windows Installer" } else { "OLE document (legacy Office / MSI)" };
    }
    if starts(b"L\0\0\0\x01\x14\x02\0") {
        return "Shortcut (LNK)";
    }
    if starts(b"{\\rtf") {
        return "RTF document";
    }
    if head.len() > 0x8006 && &head[0x8001..0x8006] == b"CD001" {
        return "Disk image (ISO)";
    }
    if starts(b"\x7FELF") {
        return "ELF executable";
    }
    if starts(b"\xCA\xFE\xBA\xBE") {
        return "Java class";
    }
    match ext {
        "ps1" | "psm1" | "psd1" => "PowerShell script",
        "js" | "jse" => "JScript",
        "vbs" | "vbe" => "VBScript",
        "wsf" | "wsh" => "Windows Script File",
        "bat" | "cmd" => "Batch script",
        "hta" => "HTML application",
        "url" => "Internet shortcut",
        "py" | "pyw" => "Python script",
        "img" | "vhd" | "vhdx" | "iso" => "Disk image",
        "scr" | "exe" | "dll" | "sys" | "com" | "cpl" | "ocx" => "Executable (not a PE file)",
        _ => "Other",
    }
}

const EXEC_EXTS: [&str; 10] = ["exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "mui"];
const SCAN_EXTS: [&str; 44] = [
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "pif", "msi", "msp", "ps1", "psm1", "js", "jse", "vbs", "vbe", "wsf", "bat", "cmd", "hta", "lnk", "url", "zip", "rar",
    "7z", "iso", "img", "vhd", "vhdx", "jar", "docm", "xlsm", "pptm", "doc", "xls", "rtf", "pdf", "py", "pyw", "appx", "msix", "reg", "chm",
];

/// Worth opening: by extension, or any file in Quick scan locations.
pub fn interesting(path_lower: &str, all: bool) -> bool {
    let ext = path_lower.rsplit('.').next().unwrap_or("");
    all || SCAN_EXTS.contains(&ext) || path_lower.rsplitn(3, '.').count() == 3
}

fn text_of(data: &[u8]) -> String {
    if data.len() >= 2 && data[0] == 0xFF && data[1] == 0xFE {
        String::from_utf16_lossy(&data[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else if data.len() >= 2 && data[0] == 0xFE && data[1] == 0xFF {
        String::from_utf16_lossy(&data[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(data).to_string()
    }
}

fn script_signals(kind: &str, text: &str) -> Vec<Signal> {
    let t = text.to_lowercase();
    let mut out = Vec::new();
    let mut add = |rule: &'static str, w: u32, title: &str, ev: String, tech: &'static str| out.push(Signal::new(rule, Family::Behavior, w, title.to_string(), ev).t(tech));
    let count = |k: &str| t.matches(k).count();
    let dl = ["downloadstring", "downloadfile", "invoke-webrequest", "net.webclient", "msxml2.xmlhttp", "winhttp.winhttprequest", "start-bitstransfer", "urldownloadtofile", "bitsadmin /transfer", "certutil -urlcache", "curl ", "wget ", "adodb.stream"].iter().filter(|k| t.contains(**k)).count();
    let exec = ["iex", "invoke-expression", "wscript.shell", "shell.application", ".run(", "shellexecute", "start-process", "createobject(\"wscript.shell\")", "eval(", "execute(", "executeglobal", "savetofile"].iter().filter(|k| t.contains(**k)).count();
    if dl > 0 && exec > 0 {
        add("SCRIPT_DOWNLOAD_EXECUTE", 35, "Script downloads and runs/writes code", format!("{dl} download and {exec} execute constructs"), "T1105");
    }
    let decode = t.contains("frombase64string") || t.contains("-encodedcommand") || t.contains(" -enc ") || t.contains(" -ec ");
    let run = ["iex", "invoke-expression", "[reflection.assembly]::load", "assembly.load", "eval(", "execute("].iter().any(|k| t.contains(k));
    if decode && run {
        add("SCRIPT_ENCODED_PAYLOAD", 20, "Script decodes an encoded payload", String::new(), "T1140");
    }
    if (t.contains("executionpolicy bypass") || t.contains("-ep bypass") || t.contains("-exec bypass")) && (t.contains("-w hidden") || t.contains("-w 1") || t.contains("-windowstyle hidden")) {
        add("SCRIPT_HIDDEN_BYPASS", 20, "Script launches hidden PowerShell with execution policy bypass", String::new(), "T1059.001");
    }
    let longest_b64 = text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')).map(str::len).max().unwrap_or(0);
    if longest_b64 > 2000 {
        add("SCRIPT_LARGE_BLOB", 15, "Script carries a large encoded blob", format!("{longest_b64} characters"), "T1027");
    }
    // Character-code tricks per 10 KB (minified libraries are long but not built from char codes).
    let obf = count("[char]") + count("chr(") + count("chrw(") + count("string.fromcharcode");
    let density = obf as f32 * 10_240.0 / t.len().max(1) as f32;
    if obf > 40 && density > 15.0 {
        add("SCRIPT_OBFUSCATED", 20, "Heavily obfuscated script", format!("{obf} obfuscation constructs"), "T1027");
    }
    if t.contains("vssadmin") && t.contains("delete") || t.contains("shadowcopy delete") {
        add("SCRIPT_SHADOW_DELETE", 40, "Script deletes shadow copies", String::new(), "T1490");
    }
    if t.contains("currentversion\\run") || t.contains("schtasks") && t.contains("/create") || t.contains("register-scheduledtask") || t.contains("\\startup\\") {
        add("SCRIPT_PERSISTENCE", 20, "Script installs an autostart entry", String::new(), "T1547.001");
    }
    if t.contains("add-mppreference") || t.contains("set-mppreference") || t.contains("amsiutils") || t.contains("amsiinitfailed") {
        add("SCRIPT_DEFENSE_EVASION", 35, "Script tampers with Microsoft Defender / AMSI", String::new(), "T1562.001");
    }
    if kind == "Batch script" && (t.contains("attrib +h") || t.contains("attrib +s +h")) {
        add("SCRIPT_HIDES_FILES", 10, "Script hides files", String::new(), "T1564.001");
    }
    out
}

fn zip_signals(data: &[u8], file_len: u64) -> (Vec<Signal>, Vec<String>) {
    let mut out = Vec::new();
    let mut limits = vec!["Compressed content was listed, not decompressed or scanned".to_string()];
    // End of central directory.
    let tail = &data[data.len().saturating_sub(65_557)..];
    let Some(eocd) = (0..tail.len().saturating_sub(21)).rev().find(|&i| tail[i..].starts_with(b"PK\x05\x06")) else {
        limits.push("Central directory not found (damaged or truncated archive)".into());
        return (out, limits);
    };
    let base = data.len() - tail.len();
    let rd16 = |o: usize| data.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize).unwrap_or(0);
    let rd32 = |o: usize| data.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64).unwrap_or(0);
    let e = base + eocd;
    let count = rd16(e + 10);
    let cd_off = rd32(e + 16) as usize;
    let mut p = cd_off;
    let (mut total_unc, mut encrypted, mut execs, mut doubles, mut traversals) = (0u64, 0usize, Vec::new(), Vec::new(), Vec::new());
    for _ in 0..count.min(20000) {
        if data.get(p..p + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let flags = rd16(p + 8);
        let unc = rd32(p + 24);
        let nlen = rd16(p + 28);
        let xlen = rd16(p + 30);
        let clen = rd16(p + 32);
        let name = data.get(p + 46..p + 46 + nlen).map(|b| String::from_utf8_lossy(b).to_string()).unwrap_or_default();
        total_unc += unc;
        if flags & 1 != 0 {
            encrypted += 1;
        }
        let ln = name.to_lowercase();
        if ln.contains("../") || ln.contains("..\\") || ln.starts_with('/') || ln.starts_with('\\') || ln.as_bytes().get(1) == Some(&b':') {
            traversals.push(name.clone());
        }
        let ext = ln.rsplit('.').next().unwrap_or("");
        if ["exe", "scr", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "bat", "cmd", "ps1", "iso", "img", "msi", "dll", "cpl"].contains(&ext) {
            execs.push(name.clone());
        }
        let parts: Vec<&str> = ln.rsplitn(3, '.').collect();
        if parts.len() == 3 && ["exe", "scr", "js", "vbs", "lnk", "bat", "cmd", "hta"].contains(&parts[0]) && DOC.contains(&parts[1]) {
            doubles.push(name.clone());
        }
        p += 46 + nlen + xlen + clen;
    }
    if !traversals.is_empty() {
        out.push(Signal::new("ARCHIVE_PATH_TRAVERSAL", Family::Behavior, 35, "Archive entry uses path traversal (Zip Slip)", traversals.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).t("T1204.002"));
    }
    if !execs.is_empty() {
        out.push(Signal::new("ARCHIVE_EXECUTABLE_INSIDE", Family::File, 10, format!("Archive contains {} executable / script file(s)", execs.len()), execs.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).t("T1204.002"));
    }
    if !doubles.is_empty() {
        out.push(Signal::new("ARCHIVE_DOUBLE_EXTENSION", Family::Identity, 25, "Archive contains a file with a double extension", doubles.join(", ")).t("T1036.007"));
    }
    if encrypted > 0 {
        limits.push(format!("{encrypted} encrypted entr{} (password protected): content not visible", if encrypted == 1 { "y" } else { "ies" }));
        if !execs.is_empty() {
            out.push(Signal::new("ARCHIVE_ENCRYPTED_EXECUTABLE", Family::File, 15, "Password-protected archive with executables (hides them from scanners)", String::new()).t("T1027"));
        }
    }
    if file_len > 0 && total_unc / file_len.max(1) > 200 && total_unc > 1 << 30 {
        out.push(Signal::new("ARCHIVE_BOMB", Family::File, 10, "Extreme compression ratio (archive bomb)", format!("{} MB uncompressed", total_unc >> 20)));
    }
    (out, limits)
}

const DOC: [&str; 14] = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt", "rtf", "mp3", "mp4"];

fn pe_signals(pe: &super::pe::Pe, data: &[u8], name_lower: &str, signed: bool, in_win: bool) -> Vec<Signal> {
    let mut out = Vec::new();
    let packers = ["UPX0", "UPX1", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".petite", ".nsp0", ".nsp1", ".MPRESS1", ".enigma1", "pebundle", ".packed"];
    let found: Vec<&str> = pe.sections.iter().filter(|s| packers.iter().any(|p| s.name.eq_ignore_ascii_case(p))).map(|s| s.name.as_str()).collect();
    if !found.is_empty() {
        out.push(Signal::new("PE_PACKER", Family::File, 10, "Packed / protected executable", found.join(", ")).t("T1027.002"));
    }
    let wx: Vec<&str> = pe.sections.iter().filter(|s| s.exec() && s.write()).map(|s| s.name.as_str()).collect();
    if !wx.is_empty() {
        out.push(Signal::new("PE_WRITABLE_CODE", Family::File, 15, "A section is both writable and executable", wx.join(", ")).t("T1027"));
    }
    if let Some(s) = pe.sections.iter().find(|s| pe.entry >= s.vaddr && pe.entry < s.vaddr + s.vsize.max(s.raw_size)) {
        if !s.exec() || pe.sections.last().is_some_and(|l| std::ptr::eq(l, s)) && pe.sections.len() > 2 && !pe.dotnet {
            out.push(Signal::new("PE_ENTRY_ANOMALY", Family::File, 15, "Entry point in a non-code or last section", s.name.clone()).t("T1027.002"));
        }
    } else if pe.entry != 0 && !pe.dll {
        out.push(Signal::new("PE_ENTRY_ANOMALY", Family::File, 15, "Entry point outside every section", format!("RVA 0x{:X}", pe.entry)));
    }
    let hi: Vec<String> = pe.sections.iter().filter(|s| s.exec() && s.entropy > 7.2 && s.raw_size > 4096).map(|s| format!("{} {:.2}", s.name, s.entropy)).collect();
    if !hi.is_empty() {
        out.push(Signal::new("PE_HIGH_ENTROPY_CODE", Family::File, 10, "Compressed or encrypted code (high entropy)", hi.join(", ")).t("T1027"));
    }
    let funcs: Vec<&str> = pe.imports.iter().flat_map(|(_, f)| f.iter().map(String::as_str)).collect();
    let has = |n: &str| funcs.iter().any(|f| f.trim_end_matches(['A', 'W']) == n);
    // Debuggers, browsers' sandboxes and installers import these too: only for unsigned files.
    if !signed && has("VirtualAllocEx") && has("WriteProcessMemory") && (has("CreateRemoteThread") || has("NtCreateThreadEx") || has("QueueUserAPC") || has("SetThreadContext")) {
        out.push(Signal::new("PE_INJECTION_IMPORTS", Family::File, 10, "Imports the classic process-injection API set", "VirtualAllocEx + WriteProcessMemory + remote thread / APC / context".to_string()).t("T1055"));
    }
    if !pe.dotnet && !pe.imports.is_empty() && funcs.len() <= 4 && has("GetProcAddress") && (has("LoadLibrary") || has("LoadLibraryEx")) {
        out.push(Signal::new("PE_MINIMAL_IMPORTS", Family::File, 10, "Resolves its imports at run time (typical of packers / loaders)", format!("{} imported functions", funcs.len())).t("T1027"));
    }
    // (No compile-time check: since Windows 10 the PE timestamp of reproducible builds is a hash.)
    // A real kernel driver imports the kernel; native apps (autochk) and keyboard layouts don't.
    if pe.sys_like() && !in_win && !name_lower.ends_with(".sys") {
        out.push(Signal::new("PE_DRIVER_DISGUISED", Family::File, 20, "A kernel driver with a non-driver extension", String::new()).t("T1036.008"));
    }
    // Large high-entropy unsigned overlay (> 1 MB, entropy > 7.4): often a hidden encrypted payload.
    if !signed && !in_win && pe.overlay > (1 << 20) {
        let ov_start = data.len().saturating_sub(pe.overlay.min(data.len() as u64) as usize);
        let sample = &data[ov_start..data.len().min(ov_start + (512 * 1024))];
        let ent = super::pe::entropy(sample);
        if ent > 7.4 {
            out.push(Signal::new("PE_HIGH_ENTROPY_OVERLAY", Family::File, 10, "Large high-entropy appended overlay on unsigned executable", format!("{} KB, entropy {ent:.2}", pe.overlay >> 10)).t("T1027.009"));
        }
    }
    out
}

impl super::pe::Pe {
    fn sys_like(&self) -> bool {
        self.subsystem == 1 && self.imports.iter().any(|(d, _)| d.eq_ignore_ascii_case("ntoskrnl.exe") || d.eq_ignore_ascii_case("hal.dll"))
    }
}

/// Analyzes one file. Never executes or extracts anything.
pub fn analyze(path: &str, rules: &[Rule], iocs: &HashMap<String, String>, check_signature: bool) -> FileResult {
    let pl = path.to_lowercase();
    let name = util::file_name(&pl).to_string();
    let ext = name.rsplit('.').next().unwrap_or("").to_string();
    let mut res = FileResult { path: path.to_string(), size: 0, kind: "Other", state: FileState::Scanned, sha256: String::new(), signer: String::new(), note: String::new(), finding: None };
    // Rusk Manager itself carries its rule set.
    if std::env::current_exe().is_ok_and(|e| e.to_string_lossy().to_lowercase() == pl) {
        res.note = "Rusk Manager itself (not scanned)".into();
        return res;
    }
    let in_win = util::in_windows(&pl) && !util::under(&pl, &format!(r"{}\temp", dirs().windows));
    let Some((size, _)) = util::file_meta(path) else {
        res.state = FileState::AccessDenied;
        return res;
    };
    res.size = size;
    let mut signals: Vec<Signal> = Vec::new();
    let mut limits: Vec<String> = Vec::new();
    // Hash and indicators.
    match util::sha256(path, MAX_HASH) {
        Ok(h) => {
            if let Some(label) = iocs.get(&h) {
                signals.push(Signal::new("REP_HASH_IOC", Family::Reputation, 100, format!("SHA-256 matches a known file: {label}"), h.clone()).cat(Category::ConfirmedMalware));
            }
            res.sha256 = h;
        }
        Err(e) => {
            if e.contains("unstable") {
                res.state = FileState::Unstable;
            } else if e.contains("limit") {
                res.state = FileState::TooLarge;
            } else {
                res.state = FileState::AccessDenied;
            }
            res.note = e.clone();
            limits.push(format!("Hash: {e}"));
        }
    }
    let data = if size <= MAX_CONTENT {
        util::head(path, size as usize)
    } else {
        limits.push(format!("Only the first {} MB were analyzed", MAX_CONTENT >> 20));
        if res.state == FileState::Scanned {
            res.state = FileState::TooLarge;
        }
        util::head(path, MAX_CONTENT as usize)
    };
    let Some(data) = data else {
        res.state = FileState::AccessDenied;
        return res;
    };
    res.kind = detect(&data, &ext);
    let is_pe = res.kind == "PE executable";
    // Signature first: it decides how much the content heuristics may say.
    let exec_ext = ["exe", "sys", "scr", "com", "cpl", "pif"].contains(&ext.as_str());
    let sig_info = if is_pe && (check_signature || (in_win && exec_ext)) || matches!(res.kind, "PowerShell script" | "Windows Installer") && check_signature { Some(sig::verify_cached(path)) } else { None };
    let ms_signed = sig_info.as_ref().is_some_and(|s| s.microsoft());
    let signed = sig_info.as_ref().is_some_and(|s| s.verified());
    if let Some(s) = &sig_info {
        res.signer = s.describe();
    }
    // An executable disguised as a document / picture / media file. (Backups, .mun resource
    // files and other technical extensions are PE files legitimately.)
    const DISGUISE: [&str; 22] = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "avi", "mov", "wav", "csv", "html", "htm"];
    if is_pe && DISGUISE.contains(&ext.as_str()) {
        signals.push(Signal::new("FILE_TYPE_MISMATCH", Family::Identity, 35, format!("An executable disguised with the .{ext} extension"), name.clone()).t("T1036.008"));
    }
    signals.extend(super::procrules::name_signals(util::file_name(path), &pl, sig_info.as_ref()));
    // Provenance.
    if let Ok(z) = std::fs::read_to_string(format!("{path}:Zone.Identifier")) {
        let zone = z.lines().find_map(|l| l.strip_prefix("ZoneId=")).and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(0);
        if zone >= 3 {
            let url = z.lines().find_map(|l| l.strip_prefix("HostUrl=").or_else(|| l.strip_prefix("ReferrerUrl="))).unwrap_or("").to_string();
            signals.push(Signal::new("FILE_FROM_INTERNET", Family::Location, 5, "Downloaded from the Internet (Mark of the Web)", url).t("T1204.002"));
        }
    }
    if let Some(kind) = util::risky_location(&pl) {
        if matches!(res.kind, "PE executable" | "PowerShell script" | "JScript" | "VBScript" | "Batch script" | "HTML application" | "Windows Script File") {
            signals.push(Signal::new("FILE_RISKY_LOCATION", Family::Location, 10, format!("Executable content in {kind}"), String::new()));
        }
    }
    match res.kind {
        "PE executable" => {
            if !ms_signed {
                match super::pe::parse(&data, size) {
                    Some(pe) => signals.extend(pe_signals(&pe, &data, &name, signed, in_win)),
                    None => signals.push(Signal::new("PE_MALFORMED", Family::File, 10, "Malformed PE headers", String::new())),
                }
            }
            if let Some(s) = &sig_info {
                if in_win && s.bad() && exec_ext {
                    signals.push(Signal::new("FILE_UNSIGNED_IN_WINDOWS", Family::Identity, 25, "Unsigned executable inside the Windows folder", s.describe()).t("T1036.005"));
                }
                if s.bad() && util::user_writable(&pl) {
                    signals.push(Signal::new("SIG_UNTRUSTED_USER_FOLDER", Family::Signature, 10, "Not validly signed, in a user-writable folder", s.describe()));
                } else if matches!(s.status, sig::SigStatus::Invalid(_)) {
                    signals.push(Signal::new("SIG_INVALID", Family::Signature, 20, "Invalid digital signature", s.describe()).t("T1036.001"));
                }
                let v = super::procinfo2::version_info(path);
                if v.company.to_lowercase().contains("microsoft") && s.bad() && !util::in_windows(&pl) {
                    signals.push(Signal::new("FILE_FAKE_MICROSOFT_METADATA", Family::Identity, 30, "Says it is from Microsoft, but has no valid signature", v.company).t("T1036.001"));
                }
            } else {
                limits.push("Signature check skipped (Windows folder, scan policy)".into());
            }
        }
        // Scripts shipped inside the Windows folder (PowerShell modules, system web apps) are
        // Windows components: their content heuristics are not applied.
        "PowerShell script" | "JScript" | "VBScript" | "Batch script" | "HTML application" | "Windows Script File" | "Python script" if !in_win && !signed => {
            let text = text_of(&data[..data.len().min(4 << 20)]);
            signals.extend(script_signals(res.kind, &text));
        }
        "Shortcut (LNK)" => {
            if let Some((t, a)) = super::persistence::shortcut_target(path) {
                let tn = util::file_name(&t).to_lowercase();
                if ["powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "conhost.exe"].contains(&tn.as_str()) && !a.trim().is_empty() {
                    signals.push(Signal::new("LNK_SCRIPT_TARGET", Family::Behavior, 30, format!("Shortcut runs {tn} with arguments"), util::redact(&a.chars().take(300).collect::<String>())).t("T1204.002"));
                }
                if t.starts_with(r"\\") || a.contains(r"\\") && (a.contains("@ssl") || a.contains("davwwwroot")) {
                    signals.push(Signal::new("LNK_REMOTE_TARGET", Family::Behavior, 25, "Shortcut points to a remote SMB / WebDAV share", util::redact(&t)).t("T1021.002"));
                }
                if a.len() > 500 {
                    signals.push(Signal::new("LNK_LONG_ARGUMENTS", Family::Behavior, 15, "Shortcut with very long hidden arguments", format!("{} characters", a.len())).t("T1027"));
                }
                res.note = format!("Target: {t}");
            } else {
                limits.push("Shortcut target could not be read".into());
            }
        }
        "Internet shortcut" => {
            let text = text_of(&data);
            if let Some(url) = text.lines().find_map(|l| l.strip_prefix("URL=")) {
                let u = url.trim().to_lowercase();
                if u.starts_with("file:") || u.starts_with(r"\\") || [".exe", ".hta", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".lnk", ".scr"].iter().any(|e| u.ends_with(e)) || u.contains("search-ms:") {
                    signals.push(Signal::new("URL_RISKY_TARGET", Family::Behavior, 20, "Internet shortcut points to a file share / executable", url.to_string()).t("T1204.001"));
                }
            }
        }
        "ZIP archive" | "Java archive" | "Office document (OOXML)" => {
            let (s, l) = zip_signals(&data, size);
            signals.extend(s);
            limits.extend(l);
            if res.kind == "Office document (OOXML)" && find(&data, b"vbaProject.bin") {
                signals.push(Signal::new("DOC_MACROS", Family::File, 10, "Office document with VBA macros", String::new()).t("T1137"));
            }
        }
        "OLE document (legacy Office / MSI)" => {
            if find(&data, b"_VBA_PROJECT") || find(&data, &wide(b"_VBA_PROJECT")) {
                signals.push(Signal::new("DOC_MACROS", Family::File, 10, "Legacy Office document with VBA macros", String::new()).t("T1137"));
            }
            if [b"AutoOpen".as_slice(), b"Document_Open", b"Workbook_Open", b"Auto_Open"].iter().any(|k| find(&data, k) || find(&data, &wide(k))) {
                signals.push(Signal::new("DOC_AUTO_MACRO", Family::Behavior, 20, "Macro runs automatically when the document opens", String::new()).t("T1204.002"));
            }
        }
        "RAR archive" | "7-Zip archive" | "Disk image (ISO)" | "Disk image" => {
            limits.push(format!("{} content is not unpacked (unsupported format)", res.kind));
            if res.state == FileState::Scanned {
                res.state = FileState::Unsupported;
            }
            if res.kind.starts_with("Disk image") && signals.iter().any(|s| s.rule_id == "FILE_FROM_INTERNET") {
                signals.push(Signal::new("FILE_DOWNLOADED_DISK_IMAGE", Family::File, 10, "Downloaded disk image (can bypass Mark of the Web)", String::new()).t("T1553.005"));
            }
        }
        "PDF document" => {
            if find(&data, b"/JavaScript") || find(&data, b"/JS") {
                signals.push(Signal::new("PDF_JAVASCRIPT", Family::File, 10, "PDF with embedded JavaScript", String::new()));
            }
            if find(&data, b"/Launch") || find(&data, b"/EmbeddedFile") {
                signals.push(Signal::new("PDF_LAUNCH_OR_EMBED", Family::File, 15, "PDF with a launch action or embedded file", String::new()).t("T1204.002"));
            }
        }
        _ => {}
    }
    // Byte rules: not for Microsoft-signed files nor Windows components (they contain these
    // strings legitimately: amsi.dll, Defender, curl…); script-only rules only for scripts.
    let script = matches!(res.kind, "PowerShell script" | "JScript" | "VBScript" | "Batch script" | "HTML application" | "Windows Script File" | "Python script" | "Shortcut (LNK)");
    if !ms_signed && !(in_win && (signed || !is_pe)) {
        signals.extend(rule_hits(&data, rules, script));
    } else if signals.iter().all(|s| s.rule_id != "REP_HASH_IOC") {
        // EICAR / indicator hashes are still checked above for every file.
    }
    if !signals.is_empty() {
        let f = Finding::new(Subject::File(path.to_string()), util::file_name(path).to_string(), path.to_string(), signals, limits.clone());
        if f.score >= 20 {
            res.finding = Some(f);
        }
    }
    if res.note.is_empty() && !limits.is_empty() {
        res.note = limits.join("; ");
    }
    res
}

// ---------------------------------------------------------------- jobs

fn quick_roots() -> Vec<(String, bool)> {
    use windows::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Desktop, FOLDERID_Downloads, FOLDERID_Startup};
    let mut r = Vec::new();
    for id in [&FOLDERID_Downloads, &FOLDERID_Desktop, &FOLDERID_Startup, &FOLDERID_CommonStartup] {
        if let Some(p) = util::known_folder(id) {
            r.push((p, true));
        }
    }
    if let Ok(t) = std::env::var("TEMP") {
        r.push((t, true));
    }
    let d = dirs();
    r.push((format!(r"{}\Temp", d.windows), true));
    r.push((d.public.clone(), true));
    r.push((d.program_data.clone(), false));
    if let Ok(a) = std::env::var("APPDATA") {
        r.push((a, false));
    }
    if let Ok(l) = std::env::var("LOCALAPPDATA") {
        r.push((l, false));
    }
    r.push((format!("{}\\", d.system_drive), false));
    r
}

fn fixed_drives() -> Vec<String> {
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    (0..26).filter(|i| mask & (1 << i) != 0).map(|i| format!("{}:\\", (b'A' + i as u8) as char)).filter(|d| {
        let w = crate::win32::fs::to_wide_null(d);
        unsafe { GetDriveTypeW(windows::core::PCWSTR(w.as_ptr())) == 3 }
    }).collect()
}

pub fn start(mode: Mode, custom: Option<String>, mut extra_files: Vec<String>) -> Arc<Mutex<Job>> {
    let progress = Arc::new(Progress::default());
    // Custom: folders and / or files, one per line.
    let picked: Vec<String> = custom.map(|c| c.lines().map(str::to_string).filter(|l| !l.is_empty()).collect()).unwrap_or_default();
    let roots: Vec<(String, bool)> = match mode {
        Mode::Quick => quick_roots(),
        Mode::Full => fixed_drives().into_iter().map(|d| (d, true)).collect(),
        Mode::Custom => picked.iter().filter(|p| std::path::Path::new(p).is_dir()).map(|c| (c.clone(), true)).collect(),
    };
    if mode == Mode::Custom {
        extra_files.extend(picked.iter().filter(|p| std::path::Path::new(p).is_file()).cloned());
    }
    let shown_roots: Vec<String> = if mode == Mode::Custom { picked.clone() } else { roots.iter().map(|r| r.0.clone()).collect() };
    let now = util::now_ms();
    let job = Arc::new(Mutex::new(Job {
        id: format!("scan-{}", now),
        mode,
        roots: shown_roots,
        started_ms: now,
        finished_ms: 0,
        progress: progress.clone(),
        results: Vec::new(),
        cancelled: false,
        limits: format!("hash ≤ {} MB, content ≤ {} MB, no decompression, reparse points not followed{}", MAX_HASH >> 20, MAX_CONTENT >> 20, if mode == Mode::Full { ", signatures not checked inside the Windows folder" } else { "" }),
    }));
    let j2 = job.clone();
    std::thread::Builder::new()
        .name("av-filescan".into())
        .spawn(move || {
            use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
            unsafe {
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
                let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED);
            }
            let rules = load_rules();
            let iocs = load_iocs();
            let skip_dirs: Vec<String> = vec![util::data_dir().to_string_lossy().to_lowercase(), super::quarantine::dir().to_string_lossy().to_lowercase(), super::quarantine::store_dir(super::quarantine::Store::User).to_string_lossy().to_lowercase(), format!(r"{}\winsxs", dirs().windows), format!(r"{}\system volume information", dirs().system_drive)];
            let mut seen_files = std::collections::HashSet::new();
            let mut handle = |path: String, all: bool, progress: &Progress, job: &Arc<Mutex<Job>>| {
                let pl = path.to_lowercase();
                if !seen_files.insert(pl.clone()) {
                    return;
                }
                progress.seen.fetch_add(1, Ordering::Relaxed);
                if !interesting(&pl, all) {
                    return;
                }
                *progress.current.lock() = path.clone();
                let check_sig = !(mode == Mode::Full && util::in_windows(&pl));
                let r = analyze(&path, &rules, &iocs, check_sig);
                progress.scanned.fetch_add(1, Ordering::Relaxed);
                progress.bytes.fetch_add(r.size, Ordering::Relaxed);
                let flagged = r.finding.is_some();
                let incomplete = r.state != FileState::Scanned;
                if flagged {
                    progress.flagged.fetch_add(1, Ordering::Relaxed);
                }
                if incomplete {
                    progress.incomplete.fetch_add(1, Ordering::Relaxed);
                }
                if flagged || incomplete && r.state != FileState::Unsupported {
                    let mut j = job.lock();
                    if j.results.len() < 20000 {
                        j.results.push(r);
                    }
                }
            };
            // Explicit files first (running images, autostart targets).
            for f in extra_files {
                if progress.cancel.load(Ordering::Relaxed) {
                    break;
                }
                if std::path::Path::new(&f).is_file() {
                    handle(f, true, &progress, &j2);
                }
            }
            for (root, recursive) in roots {
                let mut stack = vec![(std::path::PathBuf::from(&root), 0usize)];
                while let Some((dir, depth)) = stack.pop() {
                    if progress.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let dl = dir.to_string_lossy().to_lowercase();
                    if skip_dirs.iter().any(|s| dl.starts_with(s.as_str())) {
                        continue;
                    }
                    let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                    for e in rd.flatten() {
                        if progress.cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let Ok(md) = e.metadata() else { continue };
                        use std::os::windows::fs::MetadataExt;
                        let reparse = md.file_attributes() & 0x400 != 0;
                        let cloud = md.file_attributes() & (0x0040_0000 | 0x0004_0000) != 0; // recall on data access / offline
                        if md.is_dir() {
                            if recursive && !reparse && depth < 64 {
                                stack.push((e.path(), depth + 1));
                            }
                        } else if cloud {
                            progress.seen.fetch_add(1, Ordering::Relaxed);
                        } else {
                            handle(e.path().to_string_lossy().to_string(), mode == Mode::Custom, &progress, &j2);
                        }
                    }
                }
            }
            let mut j = j2.lock();
            j.cancelled = progress.cancel.load(Ordering::Relaxed);
            j.finished_ms = util::now_ms();
            progress.done.store(true, Ordering::Relaxed);
            progress.current.lock().clear();
            super::engine::ping();
        })
        .ok();
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_ole_vba_macros_detected() {
        // Synthetic OLE header + UTF-16LE "_VBA_PROJECT" + UTF-16LE "AutoOpen".
        let mut data = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec();
        data.extend_from_slice(&wide(b"_VBA_PROJECT"));
        data.extend_from_slice(&wide(b"AutoOpen"));
        assert!(find(&data, &wide(b"_VBA_PROJECT")));
        assert!(find(&data, &wide(b"AutoOpen")));
        assert_eq!(detect(&data, "doc"), "OLE document (legacy Office / MSI)");
        // Verify end-to-end analyze on a temp .doc file.
        let p = std::env::temp_dir().join(format!("rusk-test-ole-{}.doc", util::now_ms()));
        std::fs::write(&p, &data).unwrap();
        let res = analyze(&p.to_string_lossy(), &[], &HashMap::new(), false);
        let _ = std::fs::remove_file(&p);
        let f = res.finding.expect("OLE macro doc should produce a finding");
        assert!(f.signals.iter().any(|s| s.rule_id == "DOC_MACROS"));
        assert!(f.signals.iter().any(|s| s.rule_id == "DOC_AUTO_MACRO"));
    }

    #[test]
    fn zip_slip_detection() {
        // Minimal valid ZIP central directory with entry "../../evil.exe".
        let name = b"../../evil.exe";
        let mut zip = Vec::new();
        // Local file header stub (so detect sees PK\x03\x04)
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&[0u8; 26]);
        let cd_off = zip.len() as u32;
        // Central directory header (46 bytes + name)
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[0u8; 24]); // offsets 4..28
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes()); // nlen at +28
        zip.extend_from_slice(&[0u8; 16]); // xlen, clen, ... up to 46
        zip.extend_from_slice(name);
        let cd_size = (zip.len() as u32) - cd_off;
        // EOCD (22 bytes)
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 6]);
        zip.extend_from_slice(&1u16.to_le_bytes()); // count at +10
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes()); // cd_off at +16
        zip.extend_from_slice(&0u16.to_le_bytes());
        let (sigs, _) = zip_signals(&zip, zip.len() as u64);
        assert!(sigs.iter().any(|s| s.rule_id == "ARCHIVE_PATH_TRAVERSAL"));
    }

    #[test]
    fn text_of_utf16_be_and_le() {
        let le = [0xFFu8, 0xFE, b'A', 0, b'B', 0];
        let be = [0xFEu8, 0xFF, 0, b'A', 0, b'B'];
        assert_eq!(text_of(&le), "AB");
        assert_eq!(text_of(&be), "AB");
    }
}
