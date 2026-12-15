//! The security engine thread (guide §5): collectors feed it (snapshots, foreground changes,
//! scans), it keeps per-file caches, correlates everything per process and publishes the
//! results into `Shared` for the UI. Heavy work (signatures, hashes, scans) never runs on the UI
//! thread; the thread runs below normal priority and does nothing between snapshots.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures::channel::mpsc::UnboundedSender;
use parking_lot::Mutex;

use super::exceptions::{self, Exception, Kind};
use super::filescan::{self, Job, Mode};
use super::integrity::{Driver, Posture};
use super::memscan::MemResult;
use super::model::{Finding, Status};
use super::network::Conn;
use super::persistence::{self, Inventory};
use super::procrules::{self, PathFacts};
use super::quarantine::{self, Item};
use super::resource::{Case, Monitor};
use super::timeline::{Event, Timeline};
use super::{procinfo2, sig, util};
use crate::win32::sys::Snapshot;

pub enum Request {
    Snapshot(Arc<Snapshot>),
    Foreground(bool),
    ScanPersistence,
    ScanIntegrity,
    FileScan(Mode, Option<String>),
    CancelScan,
    MemoryScan(u32, i64),
    /// Re-evaluates the latest snapshot (e.g. right after a memory scan completes).
    Reassess,
    /// Quarantine with the options of the confirmation dialog.
    Quarantine { path: String, rules: Vec<String>, kill: Vec<u32>, remove: Vec<String>, block: bool },
    RemovePersistence(String),
    Restore(quarantine::Store, String, Option<String>),
    DeleteQuarantined(quarantine::Store, String),
    AddException { scope: String, sha256: Option<String>, rule: Option<String>, reason: String },
    RemoveException(String),
    ResetBaseline,
    RansomWatch(bool),
    /// Settings > Security: notifications for High / Critical, automatic quarantine of Critical.
    Protection { notify: bool, auto_quarantine: bool },
    ReadLogs,
    Export,
}

#[derive(Default)]
pub struct Shared {
    /// Process findings after exceptions (suppressed ones are listed separately).
    pub procs: HashMap<(u32, i64), Finding>,
    pub suppressed: HashSet<(u32, i64)>,
    pub procs_total: usize,
    pub procs_partial: usize,
    pub facts_pending: usize,
    pub cmdlines: HashMap<(u32, i64), String>,
    /// Lowercase image path -> (signature, SHA-256 when computed, OriginalFilename).
    pub file_info: HashMap<String, (String, Option<String>, String)>,
    pub persistence: Option<Arc<Inventory>>,
    pub persist_running: bool,
    pub drivers: Vec<Driver>,
    pub posture: Vec<Posture>,
    pub host: Vec<Finding>,
    pub integrity_running: bool,
    pub job: Option<Arc<Mutex<Job>>>,
    pub last_jobs: Vec<(String, i64, u64, u64, u64, bool)>,
    pub conns: Vec<Conn>,
    pub mem: HashMap<(u32, i64), MemResult>,
    pub mem_running: HashSet<(u32, i64)>,
    pub ransom_on: bool,
    pub ransom_folders: Vec<String>,
    pub ransom_alerts: Vec<super::ransom::Alert>,
    pub ransom_overflows: usize,
    pub cases: Vec<Case>,
    pub timeline: Vec<Event>,
    pub channels: Vec<(&'static str, Status, String)>,
    pub quarantine: Vec<Item>,
    pub exceptions: Vec<Exception>,
    pub audit: Vec<String>,
    pub toast: Option<(String, i64)>,
    pub started_ms: i64,
    pub admin: bool,
    /// Windows notifications waiting to be shown by the UI thread: (title, body).
    /// (title, body, image path of the process) — the toast shows the program's own icon.
    pub notices: Vec<(String, String, String)>,
}

#[derive(Clone)]
pub struct Handle {
    pub tx: Sender<Request>,
    pub shared: Arc<Mutex<Shared>>,
}

impl Handle {
    pub fn send(&self, r: Request) {
        let _ = self.tx.send(r);
    }
}

static PING: OnceLock<Mutex<Option<UnboundedSender<()>>>> = OnceLock::new();

/// Wakes the UI (coalesced there).
pub fn ping() {
    if let Some(m) = PING.get() {
        if let Some(tx) = m.lock().as_ref() {
            let _ = tx.unbounded_send(());
        }
    }
}

fn toast(shared: &Arc<Mutex<Shared>>, text: impl Into<String>) {
    shared.lock().toast = Some((text.into(), util::now_ms()));
    ping();
}

pub fn start(ui: UnboundedSender<()>, old_not_virus: Vec<String>, ransom_on: bool) -> Handle {
    let _ = PING.set(Mutex::new(Some(ui)));
    let (tx, rx) = channel::<Request>();
    let shared = Arc::new(Mutex::new(Shared { started_ms: util::now_ms(), admin: util::is_admin(), ransom_on, ..Default::default() }));
    let s2 = shared.clone();
    let tx2 = tx.clone();
    let _ = std::thread::Builder::new().name("av-engine".into()).spawn(move || run(rx, tx2, s2, old_not_virus, ransom_on));
    Handle { tx, shared }
}

/// File facts of earlier runs: lowercase path -> (size, write time, version info, SHA-256).
type DiskFacts = HashMap<String, (u64, i64, super::procinfo2::VersionInfo, Option<String>)>;

fn facts_file() -> std::path::PathBuf {
    util::data_dir().join("facts_cache.dat")
}

fn load_facts() -> DiskFacts {
    let mut m = DiskFacts::new();
    let legacy = util::data_dir().join("facts_cache.json");
    if legacy.exists() {
        let _ = std::fs::remove_file(legacy);
    }
    let Ok(raw) = std::fs::read(facts_file()) else { return m };
    let bytes = match util::open_cache("facts-cache", &raw) {
        Ok(b) => b,
        Err(tampered) => {
            if tampered {
                quarantine::audit("CACHE_TAMPERED", "facts_cache.dat failed DPAPI verification; rebuilding");
            }
            return m;
        }
    };
    let Some(v) = serde_json::from_slice::<serde_json::Value>(&bytes).ok() else { return m };
    for (k, e) in v.as_object().cloned().unwrap_or_default() {
        let s = |i: usize| e.get(i).and_then(|x| x.as_str()).unwrap_or_default().to_string();
        let ver = super::procinfo2::VersionInfo { original: s(2), product: s(3), company: s(4), description: s(5), internal: s(6) };
        let sha = e.get(7).and_then(|x| x.as_str()).map(String::from);
        m.insert(k, (e.get(0).and_then(|x| x.as_u64()).unwrap_or(0), e.get(1).and_then(|x| x.as_i64()).unwrap_or(0), ver, sha));
    }
    m
}

fn save_facts(m: &DiskFacts) {
    let obj: serde_json::Map<String, serde_json::Value> = m.iter().map(|(k, (sz, mt, v, sha))| (k.clone(), serde_json::json!([sz, mt, v.original, v.product, v.company, v.description, v.internal, sha]))).collect();
    let plain = serde_json::Value::Object(obj).to_string();
    if let Ok(sealed) = util::seal_cache("facts-cache", plain.as_bytes()) {
        let _ = std::fs::write(facts_file(), sealed);
    }
}

/// The window is closed: the engine works with longer intervals and smaller time budgets.
fn background() -> bool {
    !crate::win32::sys::UI_VISIBLE.load(std::sync::atomic::Ordering::Relaxed)
}

struct Engine {
    notify: bool,
    auto_quarantine: bool,
    /// Highest severity already announced per process, files already auto-quarantined (never twice),
    /// and processes already auto-memory-scanned (pruned as processes exit).
    announced: HashMap<(u32, i64), super::model::Severity>,
    auto_done: HashSet<String>,
    auto_mem_done: HashSet<(u32, i64)>,
    auto_mem_busy: Arc<AtomicBool>,
    disk_facts: DiskFacts,
    disk_dirty: bool,
    shared: Arc<Mutex<Shared>>,
    tx: Sender<Request>,
    facts: HashMap<String, PathFacts>,
    cmdlines: HashMap<(u32, i64), String>,
    persist_map: HashMap<String, Vec<String>>,
    persist_ver: usize,
    iocs: HashMap<String, String>,
    exceptions: Vec<Exception>,
    monitor: Monitor,
    timeline: Timeline,
    last_net: Option<Instant>,
    last_logs: Option<Instant>,
    net: HashMap<u32, procrules::NetFacts>,
    snap: Option<Arc<Snapshot>>,
    ransom: Option<super::ransom::Watch>,
    queue: VecDeque<String>,
}

fn run(rx: Receiver<Request>, tx: Sender<Request>, shared: Arc<Mutex<Shared>>, old: Vec<String>, ransom_on: bool) {
    unsafe {
        // Background mode: lowest CPU and I/O priority for this thread (games never wait on it).
        use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
        let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED);
    }
    super::sig::load_disk();
    let mut e = Engine {
        notify: true,
        auto_quarantine: true,
        announced: HashMap::new(),
        auto_done: HashSet::new(),
        auto_mem_done: HashSet::new(),
        auto_mem_busy: Arc::new(AtomicBool::new(false)),
        disk_facts: load_facts(),
        disk_dirty: false,
        shared: shared.clone(),
        tx: tx.clone(),
        facts: HashMap::new(),
        cmdlines: HashMap::new(),
        persist_map: HashMap::new(),
        persist_ver: 0,
        iocs: filescan::load_iocs(),
        exceptions: exceptions::migrate(&old),
        monitor: Monitor::new(),
        timeline: Timeline::new(),
        last_net: None,
        last_logs: None,
        net: HashMap::new(),
        snap: None,
        ransom: None,
        queue: VecDeque::new(),
    };
    {
        let mut s = shared.lock();
        s.exceptions = e.exceptions.clone();
        s.quarantine = quarantine::list();
        s.audit = quarantine::audit_lines(200);
    }
    if ransom_on {
        e.set_ransom(true);
    }
    // Inventory scans start a little after launch so they don't compete with the first frames.
    let t = tx.clone();
    let _ = std::thread::Builder::new().name("av-delay".into()).spawn(move || {
        // Inventory scans wait until start-up is over (much longer when starting with Windows).
        std::thread::sleep(Duration::from_secs(if background() { 120 } else { 8 }));
        let _ = t.send(Request::ScanPersistence);
        let _ = t.send(Request::ScanIntegrity);
        let _ = t.send(Request::ReadLogs);
        // Hidden-desktop tests: test instances can start a custom scan without the folder picker.
        if !crate::win32::instance::instance_suffix().is_empty() {
            if let Ok(dir) = std::env::var("RUSK_AV_SCAN") {
                let _ = t.send(Request::FileScan(Mode::Custom, Some(dir)));
            }
        }
    });
    while let Ok(req) = rx.recv() {
        // Only the newest snapshot matters when several queued up.
        let mut req = req;
        if let Request::Snapshot(_) = req {
            while let Ok(next) = rx.try_recv() {
                match next {
                    Request::Snapshot(s) => req = Request::Snapshot(s),
                    other => {
                        e.handle(other);
                    }
                }
            }
        }
        e.handle(req);
    }
}

/// Runs a quarantine job: directly in-process when elevated (or for the user store), otherwise in
/// an elevated helper (one UAC prompt). The job payload is authenticated by its SHA-256 passed in
/// the elevated argv (defeating `%TEMP%` TOCTOU tampering), and the result is written inside the
/// admin-only Machine quarantine store (defeating symlink EoP). If elevation is refused, a
/// quarantine falls back to the per-user store (same encryption, user-only ACL).
fn q_job(mut job: serde_json::Value) -> Result<String, String> {
    let machine = job.get("store").and_then(|x| x.as_str()) == Some("Machine");
    if !machine || util::is_admin() {
        return quarantine::run_job_value(&job);
    }
    let job_id = util::hex_encode(&util::random_bytes(16)?);
    let jobs_dir = util::data_dir().join("jobs");
    std::fs::create_dir_all(&jobs_dir).map_err(|e| e.to_string())?;
    let file = jobs_dir.join(format!("{job_id}.json"));
    if util::is_reparse_point(&file, true) {
        return Err("Refused: job directory contains a symbolic link / reparse point".into());
    }
    let bytes = job.to_string().into_bytes();
    let sha = util::sha256_bytes(&bytes)?;
    {
        use std::io::Write;
        let mut h = std::fs::OpenOptions::new().write(true).create_new(true).open(&file).map_err(|e| e.to_string())?;
        h.write_all(&bytes).map_err(|e| e.to_string())?;
    }
    let f = file.to_string_lossy().to_string();
    let res_path = quarantine::job_result_path(&job_id);
    let r = match super::elevate::run(&["--av-qjob", &f, &sha, &job_id]) {
        Ok(()) | Err(_) if res_path.as_ref().is_some_and(|p| p.exists()) => read_result(res_path.as_ref().unwrap()),
        Err(e) if job.get("op").and_then(|x| x.as_str()) == Some("quarantine") => {
            // No administrator rights: the per-user store still encrypts and locks the copy.
            quarantine::audit("QUARANTINE_USER_STORE", &e);
            job["store"] = serde_json::json!("User");
            quarantine::run_job_value(&job)
        }
        Err(e) => Err(e),
        Ok(()) => Err("The elevated helper gave no result".into()),
    };
    let _ = std::fs::remove_file(&file);
    r
}

fn read_result(p: &std::path::Path) -> Result<String, String> {
    let v = std::fs::read(p).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let _ = std::fs::remove_file(p);
    let v = v.ok_or("No result from the quarantine job")?;
    let msg = v.get("msg").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    if v.get("ok").and_then(|x| x.as_bool()) == Some(true) { Ok(msg) } else { Err(msg) }
}

impl Engine {
    fn handle(&mut self, req: Request) {
        match req {
            Request::Snapshot(s) => self.on_snapshot(s),
            Request::Foreground(fg) => self.monitor.rusk_foreground(fg, util::now_ms()),
            Request::ScanPersistence => self.scan_persistence(),
            Request::ScanIntegrity => self.scan_integrity(),
            Request::FileScan(mode, custom) => self.file_scan(mode, custom),
            Request::CancelScan => {
                if let Some(j) = &self.shared.lock().job {
                    j.lock().progress.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Request::MemoryScan(pid, create) => self.spawn_memscan(pid, create, false),
            Request::Reassess => {
                if let Some(s) = self.snap.clone() {
                    self.assess(&s);
                }
            }
            Request::Quarantine { path, rules, kill, remove, block } => {
                let removals: Vec<serde_json::Value> = {
                    let sh = self.shared.lock();
                    sh.persistence.as_ref().map(|inv| inv.entries.iter().filter(|e| remove.contains(&e.id)).map(persistence::removal_to_json).collect()).unwrap_or_default()
                };
                let job = serde_json::json!({"op": "quarantine", "path": path, "rules": rules, "pids": kill, "removals": removals, "block": block, "store": "Machine"});
                match q_job(job) {
                    Ok(_) => toast(&self.shared, format!("Moved to quarantine: {}", util::file_name(&path))),
                    Err(err) => toast(&self.shared, err),
                }
                self.iocs = filescan::load_iocs();
                self.refresh_lists();
                if !remove.is_empty() {
                    self.scan_persistence();
                }
            }
            Request::RemovePersistence(id) => {
                let entry = self.shared.lock().persistence.as_ref().and_then(|inv| inv.entries.iter().find(|e| e.id == id).cloned());
                if let Some(entry) = entry {
                    let r = match persistence::remove(&entry) {
                        Err(err) if !util::is_admin() => super::elevate::remove(&entry).map_err(|e2| format!("{err}; {e2}")),
                        other => other,
                    };
                    match r {
                        Ok(detail) => {
                            quarantine::audit("PERSISTENCE_REMOVE", &util::redact(&detail));
                            toast(&self.shared, format!("Removed: {}", entry.name));
                        }
                        Err(err) => toast(&self.shared, err),
                    }
                    self.scan_persistence();
                }
            }
            Request::Restore(store, id, to) => {
                let job = serde_json::json!({"op": "restore", "id": id, "store": format!("{store:?}"), "to": to.unwrap_or_default()});
                match q_job(job) {
                    Ok(p) => toast(&self.shared, format!("Restored {}", util::file_name(&p))),
                    Err(err) => toast(&self.shared, err),
                }
                self.iocs = filescan::load_iocs();
                self.refresh_lists();
            }
            Request::DeleteQuarantined(store, id) => {
                let job = serde_json::json!({"op": "delete", "id": id, "store": format!("{store:?}")});
                if let Err(err) = q_job(job) {
                    toast(&self.shared, err);
                }
                self.refresh_lists();
            }
            Request::AddException { scope, sha256, rule, reason } => {
                exceptions::add(&scope, sha256, rule.clone(), if rule.is_some() { Kind::DisableRule } else { Kind::SuppressAlert }, &reason, None);
                self.exceptions = exceptions::load();
                self.refresh_lists();
                if let Some(s) = self.snap.clone() {
                    self.assess(&s);
                }
            }
            Request::RemoveException(id) => {
                exceptions::remove(&id);
                self.exceptions = exceptions::load();
                self.refresh_lists();
                if let Some(s) = self.snap.clone() {
                    self.assess(&s);
                }
            }
            Request::ResetBaseline => {
                let inv = self.shared.lock().persistence.clone();
                if let Some(inv) = inv {
                    persistence::reset_baseline(&inv.entries);
                    quarantine::audit("BASELINE_RESET", &format!("{} entries", inv.entries.len()));
                }
                self.scan_persistence();
            }
            Request::RansomWatch(on) => self.set_ransom(on),
            Request::Protection { notify, auto_quarantine } => {
                self.notify = notify;
                self.auto_quarantine = auto_quarantine;
            }
            Request::ReadLogs => {
                self.timeline.ingest_logs();
                self.last_logs = Some(Instant::now());
                self.publish_timeline();
            }
            Request::Export => {
                let s = self.shared.lock();
                let r = super::report::export(&s, self.snap.as_deref());
                drop(s);
                match r {
                    Ok(p) => {
                        if crate::win32::instance::instance_suffix().is_empty() {
                            crate::win32::shell_run::reveal(&p);
                        }
                        toast(&self.shared, "Report exported");
                    }
                    Err(err) => toast(&self.shared, err),
                }
            }
        }
    }

    fn spawn_memscan(&self, pid: u32, create: i64, auto: bool) {
        if auto && self.auto_mem_busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        {
            let mut s = self.shared.lock();
            if s.mem.contains_key(&(pid, create)) || !s.mem_running.insert((pid, create)) {
                if auto {
                    self.auto_mem_busy.store(false, Ordering::Release);
                }
                return;
            }
        }
        if !auto {
            ping();
        }
        let shared = self.shared.clone();
        let tx = self.tx.clone();
        let busy = self.auto_mem_busy.clone();
        let res = std::thread::Builder::new().name(if auto { "av-auto-memscan" } else { "av-memscan" }.into()).spawn(move || {
            struct BusyGuard(Option<Arc<AtomicBool>>);
            impl Drop for BusyGuard {
                fn drop(&mut self) {
                    if let Some(b) = &self.0 {
                        b.store(false, Ordering::Release);
                    }
                }
            }
            let _guard = BusyGuard(auto.then_some(busy));
            unsafe {
                // Background mode: lowest CPU and I/O priority so games and foreground apps never feel it.
                use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
            }
            let r = super::memscan::scan(pid, create);
            let has_signals = !r.signals.is_empty();
            // Manual scans are always audited; automatic scans write to disk only if memory signals were found.
            if !auto || has_signals {
                quarantine::audit(if auto { "AUTO_MEMORY_SCAN" } else { "MEMORY_SCAN" }, &format!("PID {pid}: {} signal(s){}", r.signals.len(), if r.ok { String::new() } else { format!(" — {}", r.error) }));
            }
            let mut s = shared.lock();
            s.mem_running.remove(&(pid, create));
            s.mem.insert((pid, create), r);
            drop(s);
            if !auto || has_signals {
                let _ = tx.send(Request::Reassess);
            } else {
                ping();
            }
        });
        if res.is_err() {
            self.shared.lock().mem_running.remove(&(pid, create));
            if auto {
                self.auto_mem_busy.store(false, Ordering::Release);
            }
        }
    }

    fn refresh_lists(&mut self) {
        let mut s = self.shared.lock();
        s.quarantine = quarantine::list();
        s.exceptions = self.exceptions.clone();
        s.audit = quarantine::audit_lines(200);
        drop(s);
        ping();
    }

    fn set_ransom(&mut self, on: bool) {
        if let Some(w) = self.ransom.take() {
            w.stop();
        }
        if on {
            let w = super::ransom::start(|| ping());
            self.shared.lock().ransom_folders = w.folders.clone();
            self.ransom = Some(w);
        }
        self.shared.lock().ransom_on = on;
        ping();
    }

    fn scan_persistence(&mut self) {
        if std::mem::replace(&mut self.shared.lock().persist_running, true) {
            return;
        }
        ping();
        let shared = self.shared.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new().name("av-persistence".into()).spawn(move || {
            unsafe {
                use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
                let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED);
            }
            let inv = persistence::scan();
            super::sig::save_disk();
            let flagged = inv.entries.iter().filter(|e| e.finding.as_ref().is_some_and(|f| f.flagged())).count();
            quarantine::audit("PERSISTENCE_SCAN", &format!("{} entries, {} flagged, {} new", inv.entries.len(), flagged, inv.entries.iter().filter(|e| e.change == "New").count()));
            let mut s = shared.lock();
            s.persistence = Some(Arc::new(inv));
            s.persist_running = false;
            drop(s);
            drop(tx);
            ping();
        });
    }

    fn scan_integrity(&mut self) {
        if std::mem::replace(&mut self.shared.lock().integrity_running, true) {
            return;
        }
        let shared = self.shared.clone();
        let _ = std::thread::Builder::new().name("av-integrity".into()).spawn(move || {
            unsafe {
                use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
            }
            let drivers = super::integrity::drivers();
            super::sig::save_disk();
            let posture = super::integrity::posture();
            let host = super::integrity::posture_findings(&posture);
            let mut s = shared.lock();
            s.drivers = drivers;
            s.posture = posture;
            s.host = host;
            s.integrity_running = false;
            drop(s);
            ping();
        });
    }

    fn file_scan(&mut self, mode: Mode, custom: Option<String>) {
        if self.shared.lock().job.as_ref().is_some_and(|j| !j.lock().progress.done.load(std::sync::atomic::Ordering::Relaxed)) {
            return;
        }
        // Quick scan also covers running images and autostart targets.
        let mut extra = Vec::new();
        if mode != Mode::Custom {
            if let Some(s) = &self.snap {
                extra.extend(s.procs.iter().filter(|p| util::user_writable(&p.info.path.to_lowercase())).map(|p| p.info.path.clone()));
            }
            if let Some(inv) = &self.shared.lock().persistence {
                extra.extend(inv.entries.iter().filter(|e| !e.target.is_empty()).map(|e| e.target.clone()));
            }
        }
        quarantine::audit("FILE_SCAN_START", &format!("{} {}", mode.label(), custom.clone().map(|c| util::redact(&c)).unwrap_or_default()));
        let job = filescan::start(mode, custom, extra);
        self.shared.lock().job = Some(job);
        ping();
    }

    fn publish_timeline(&mut self) {
        let mut s = self.shared.lock();
        s.timeline = self.timeline.events.iter().rev().take(1500).cloned().collect();
        s.channels = self.timeline.channels.clone();
        drop(s);
        ping();
    }

    /// File facts for new image paths, within a time budget per snapshot.
    fn collect_facts(&mut self, snap: &Snapshot) {
        for p in &snap.procs {
            let pl = p.info.path.to_lowercase();
            if !pl.is_empty() && !self.facts.contains_key(&pl) && !self.queue.contains(&pl) {
                self.queue.push_back(pl);
            }
        }
        // User-writable images first: they matter most.
        let mut q: Vec<String> = self.queue.drain(..).collect();
        q.sort_by_key(|p| !util::user_writable(p));
        self.queue = q.into();
        let start = Instant::now();
        let budget = Duration::from_millis(if background() { 40 } else { 150 });
        let had_queue = !self.queue.is_empty();
        while let Some(pl) = self.queue.pop_front() {
            let path = snap.procs.iter().find(|p| p.info.path.to_lowercase() == pl).map(|p| p.info.path.clone()).unwrap_or(pl.clone());
            let meta = util::file_meta(&path);
            let exists = meta.is_some();
            let sig = if exists { sig::verify_cached(&path) } else { sig::SigInfo::not_checked() };
            // Version info and hash come from the disk cache while the file is unchanged.
            let cached = meta.and_then(|(sz, mt)| self.disk_facts.get(&pl).filter(|c| c.0 == sz && c.1 == mt).cloned());
            let (ver, sha256) = match cached {
                Some((_, _, v, h)) => (v, h),
                None if exists => {
                    let v = procinfo2::version_info(&path);
                    // Only small images are hashed automatically (big Electron / Chromium
                    // executables would cost hundreds of MB of reads); others on demand.
                    let h = if util::user_writable(&pl) && meta.is_some_and(|m| m.0 <= 32 << 20) { util::sha256(&path, 32 << 20).ok() } else { None };
                    if let Some((sz, mt)) = meta {
                        self.disk_facts.insert(pl.clone(), (sz, mt, v.clone(), h.clone()));
                        self.disk_dirty = true;
                    }
                    (v, h)
                }
                None => (Default::default(), None),
            };
            self.shared.lock().file_info.insert(pl.clone(), (sig.describe(), sha256.clone(), ver.original.clone()));
            self.facts.insert(pl, PathFacts { sig, ver, exists, sha256 });
            if start.elapsed() > budget {
                break;
            }
        }
        self.shared.lock().facts_pending = self.queue.len();
        if had_queue && self.queue.is_empty() {
            sig::save_disk();
            if std::mem::take(&mut self.disk_dirty) {
                save_facts(&self.disk_facts);
            }
        }
        // Command lines of new processes (cheap, once per process).
        let live: HashSet<(u32, i64)> = snap.procs.iter().map(|p| (p.pid, p.create)).collect();
        self.cmdlines.retain(|k, _| live.contains(k));
        for p in &snap.procs {
            if p.pid > 4 && !self.cmdlines.contains_key(&(p.pid, p.create)) {
                if let Some(c) = procinfo2::command_line(p.pid) {
                    self.cmdlines.insert((p.pid, p.create), c);
                } else {
                    self.cmdlines.insert((p.pid, p.create), String::new());
                }
            }
        }
    }

    fn on_snapshot(&mut self, snap: Arc<Snapshot>) {
        let t0 = Instant::now();
        self.on_snapshot_inner(snap);
        crate::win32::instance::trace(&format!("av-snapshot {:.1} ms", t0.elapsed().as_secs_f64() * 1000.0));
    }

    fn on_snapshot_inner(&mut self, snap: Arc<Snapshot>) {
        let now = util::now_ms();
        self.collect_facts(&snap);
        self.monitor.sample(&snap.procs, now);
        self.timeline.sample(&snap.procs, now);
        if self.last_net.is_none_or(|t| t.elapsed() >= Duration::from_secs(if background() { 15 } else { 5 })) {
            let conns = super::network::connections();
            self.net = super::network::facts(&conns);
            self.shared.lock().conns = conns;
            self.last_net = Some(Instant::now());
        }
        if self.last_logs.is_some_and(|t| t.elapsed() >= Duration::from_secs(if background() { 300 } else { 60 })) {
            self.timeline.ingest_logs();
            self.last_logs = Some(Instant::now());
        }
        // Ransomware alerts: attach the processes with the most I/O as candidates.
        if let Some(w) = &self.ransom {
            let mut alerts = w.alerts.lock();
            for a in alerts.iter_mut().filter(|a| a.candidates.is_empty()) {
                let mut top: Vec<&crate::win32::sys::Proc> = snap.procs.iter().filter(|p| p.io > 0.0).collect();
                top.sort_by(|a, b| b.io.partial_cmp(&a.io).unwrap_or(std::cmp::Ordering::Equal));
                a.candidates = top.iter().take(3).map(|p| format!("{} (PID {}, {:.1} MB/s)", p.name, p.pid, p.io / 1048576.0)).collect();
                if a.candidates.is_empty() {
                    a.candidates.push("no process with disk activity".into());
                }
                quarantine::audit("RANSOMWARE_CANDIDATE", &format!("{} changed, {} renamed, {} notes in {}", a.changed, a.renamed_ext, a.notes, a.folder));
            }
            let list = alerts.clone();
            drop(alerts);
            let mut s = self.shared.lock();
            s.ransom_alerts = list;
            s.ransom_overflows = *w.overflows.lock();
        }
        // Persistence targets for correlation.
        let inv = self.shared.lock().persistence.clone();
        if let Some(inv) = inv {
            let ver = Arc::as_ptr(&inv) as usize;
            if ver != self.persist_ver {
                self.persist_ver = ver;
                self.persist_map.clear();
                for e in &inv.entries {
                    for t in std::iter::once(&e.target).chain(e.extra_target.iter()) {
                        if !t.is_empty() {
                            self.persist_map.entry(t.to_lowercase()).or_default().push(format!("{}: {}", e.kind, e.name));
                        }
                    }
                }
            }
        }
        self.snap = Some(snap.clone());
        let t = Instant::now();
        self.assess(&snap);
        crate::win32::instance::trace(&format!("av-assess {:.1} ms", t.elapsed().as_secs_f64() * 1000.0));
        self.publish_timeline();
    }

    fn assess(&mut self, snap: &Snapshot) {
        let mut extra = self.monitor.signals();
        {
            let s = self.shared.lock();
            for (k, m) in &s.mem {
                extra.entry(*k).or_default().extend(m.signals.iter().cloned());
            }
        }
        let ctx = procrules::Ctx { facts: &self.facts, cmdlines: &self.cmdlines, persist: &self.persist_map, net: &self.net, extra: &extra, iocs: &self.iocs };
        let (mut found, partial) = procrules::assess(&snap.procs, &ctx);
        // Exceptions.
        let now = util::now_ms();
        let by_key: HashMap<(u32, i64), &crate::win32::sys::Proc> = snap.procs.iter().map(|p| ((p.pid, p.create), p)).collect();
        let mut suppressed = HashSet::new();
        for (k, f) in found.iter_mut() {
            let Some(p) = by_key.get(k) else { continue };
            let scope = if p.info.path.is_empty() { p.name.to_lowercase() } else { p.info.path.to_lowercase() };
            let sha = self.facts.get(&p.info.path.to_lowercase()).and_then(|x| x.sha256.clone());
            let mut changed = false;
            for ex in self.exceptions.iter().filter(|e| e.active(now) && e.matches(&scope, sha.as_deref())) {
                match (&ex.kind, &ex.rule) {
                    (Kind::DisableRule, Some(rule)) => {
                        f.signals.retain(|s| s.rule_id != rule);
                        changed = true;
                    }
                    _ => {
                        suppressed.insert(*k);
                    }
                }
            }
            if changed {
                super::score::evaluate(f);
            }
        }
        let notices = self.react(snap, &found, &suppressed);
        let cases = self.monitor.cases.clone();
        let mut s = self.shared.lock();
        s.notices.extend(notices);
        s.procs = found;
        s.suppressed = suppressed;
        s.procs_total = snap.procs.len();
        s.procs_partial = partial;
        s.cases = cases;
        s.cmdlines = self.cmdlines.clone();
        drop(s);
        ping();
    }

    /// New High / Critical processes: Critical ones are quarantined automatically (when enabled
    /// and allowed), High / Critical ones get a single background-priority memory scan to catch
    /// injection / hollowing, and both are announced with a Windows notification.
    fn react(&mut self, snap: &Snapshot, found: &HashMap<(u32, i64), Finding>, suppressed: &HashSet<(u32, i64)>) -> Vec<(String, String, String)> {
        use super::model::Severity;
        let mut out = Vec::new();
        let live: HashSet<(u32, i64)> = snap.procs.iter().map(|p| (p.pid, p.create)).collect();
        self.announced.retain(|k, _| live.contains(k));
        self.auto_mem_done.retain(|k| live.contains(k));
        let mut auto_mem_candidate: Option<(u32, i64)> = None;
        for (key, f) in found {
            if f.severity < Severity::High || suppressed.contains(key) {
                continue;
            }
            // Wait until the file facts are in (a first, partial look can over- or under-rate).
            if f.limitations.iter().any(|l| l.starts_with("File facts not collected")) {
                continue;
            }
            let already = self.announced.get(key).copied();
            let escalated = already.is_none_or(|prev| f.severity > prev);
            let mut quarantined_now = false;
            if escalated {
                self.announced.insert(*key, f.severity);
                let reason = f.signals.first().map(|s| s.title.clone()).unwrap_or_default();
                let mut action = String::new();
                let critical = f.severity == Severity::Critical;
                if critical && self.auto_quarantine && !f.path.is_empty() && !self.auto_done.contains(&f.path.to_lowercase()) {
                    let confirmed = f.assessment == super::model::Assessment::Malicious;
                    let high_conf = f.confidence == super::model::Confidence::High;
                    let signed_valid = self.facts.get(&f.path.to_lowercase()).is_some_and(|x| x.sig.verified());
                    let disguised_signed = f.signals.iter().any(|s| matches!(s.rule_id, "PROC_RENAMED_SYSTEM_BINARY" | "PROC_SYSTEM_NAME_FOREIGN_SIGNER" | "PROC_SYSTEM_NAME_WRONG_PATH"));
                    if !confirmed && (!high_conf || (signed_valid && !disguised_signed)) {
                        action = if !high_conf {
                            "Not quarantined automatically (confidence is not High — review recommended).".into()
                        } else {
                            "Not quarantined automatically (file has a valid digital signature — review recommended).".into()
                        };
                    } else {
                        self.auto_done.insert(f.path.to_lowercase());
                        match quarantine::protected(&f.path) {
                            Some(why) => action = format!("Not quarantined automatically ({why})."),
                            None => {
                                let pids: Vec<u32> = snap.procs.iter().filter(|p| p.info.path.eq_ignore_ascii_case(&f.path)).map(|p| p.pid).collect();
                                let removals: Vec<serde_json::Value> = self.shared.lock().persistence.as_ref().map(|inv| {
                                    let pl = f.path.to_lowercase();
                                    inv.entries.iter().filter(|e| e.removal != persistence::Removal::None && (e.target.to_lowercase() == pl || e.extra_target.as_ref().is_some_and(|t| t.to_lowercase() == pl))).map(persistence::removal_to_json).collect()
                                }).unwrap_or_default();
                                // No UAC prompt in the background: the protected store when elevated,
                                // the user's own encrypted store otherwise.
                                let store = if util::is_admin() { quarantine::Store::Machine } else { quarantine::Store::User };
                                let rules: Vec<String> = f.rule_ids().iter().map(|r| r.to_string()).collect();
                                match quarantine::execute(&f.path, &rules, "Automatic quarantine (Critical)", &pids, &removals, true, store) {
                                    Ok(_) => {
                                        quarantined_now = true;
                                        action = format!("Quarantined automatically: {} process(es) ended, file encrypted{}.", pids.len(), if removals.is_empty() { String::new() } else { format!(", {} autostart entr{} removed", removals.len(), if removals.len() == 1 { "y" } else { "ies" }) });
                                        self.iocs = filescan::load_iocs();
                                    }
                                    Err(e) => action = format!("Automatic quarantine failed: {e}"),
                                }
                                quarantine::audit("AUTO_QUARANTINE", &format!("{} score={} {}", util::redact(&f.path), f.score, action));
                            }
                        }
                    }
                }
                if self.notify || !action.is_empty() {
                    let title = format!("{} threat: {}", f.severity.label(), f.name);
                    let body = format!("PID {} · score {} · {}
{}
{}{}", key.0, f.score, f.confidence.label().to_lowercase() + " confidence", reason, util::redact(&f.path), if action.is_empty() { String::new() } else { format!("
{action}") });
                    if self.notify {
                        out.push((title, body, f.path.clone()));
                    }
                }
            }
            // Schedule at most one automatic background-priority memory scan per snapshot, only for
            // surviving High / Critical processes that haven't been scanned yet (zero cost on clean PCs).
            if !quarantined_now && auto_mem_candidate.is_none() && !self.auto_mem_done.contains(key) && !self.auto_mem_busy.load(Ordering::Relaxed) {
                auto_mem_candidate = Some(*key);
            }
        }
        if let Some((pid, create)) = auto_mem_candidate {
            self.auto_mem_done.insert((pid, create));
            self.spawn_memscan(pid, create, true);
        }
        if !out.is_empty() {
            self.refresh_lists();
        }
        out
    }
}
