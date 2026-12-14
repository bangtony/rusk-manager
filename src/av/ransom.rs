//! Ransomware candidate detection (guide §13): user document folders are watched with
//! ReadDirectoryChangesW; a short sliding window counts unique documents changed, extension
//! changes and ransom-note-like files. Directory notifications carry no process ID, so an alert
//! shows the folder activity and the processes with the most disk I/O at that moment as
//! candidates only — never a confident culprit. Blocking reads: no timers or polling.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_INFORMATION,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::CancelIoEx;

use super::util;

#[derive(Clone, Debug)]
pub struct Alert {
    pub at_ms: i64,
    pub folder: String,
    pub changed: usize,
    pub renamed_ext: usize,
    pub notes: usize,
    pub dirs: usize,
    pub samples: Vec<String>,
    /// Filled by the engine: processes with the most disk I/O at that moment (not proven).
    pub candidates: Vec<String>,
}

pub struct Watch {
    pub folders: Vec<String>,
    pub alerts: Arc<Mutex<Vec<Alert>>>,
    pub overflows: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
    handles: Arc<Mutex<Vec<isize>>>,
}

const DOC_EXT: [&str; 34] = [
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "jpg", "jpeg", "png", "gif", "bmp", "txt", "rtf", "odt", "ods", "odp", "csv", "psd", "ai", "zip", "rar", "7z", "mp3", "mp4",
    "mov", "avi", "mkv", "wav", "sql", "db", "bak", "heic", "raw",
];
const NOTE_HINTS: [&str; 9] = ["readme", "decrypt", "restore", "recover", "how_to", "how-to", "help_your_files", "your_files", "!!!"];

struct Window {
    events: VecDeque<(i64, String, u8)>,
    last_alert: i64,
}

impl Watch {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.lock().iter() {
            unsafe {
                let _ = CancelIoEx(HANDLE(*h as *mut _), None);
            }
        }
    }
}

pub fn start(on_alert: impl Fn() + Send + Sync + 'static) -> Watch {
    use windows::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Music, FOLDERID_Pictures, FOLDERID_Videos};
    let folders: Vec<String> = [&FOLDERID_Documents, &FOLDERID_Desktop, &FOLDERID_Pictures, &FOLDERID_Videos, &FOLDERID_Music].iter().filter_map(|id| util::known_folder(id)).collect();
    let alerts = Arc::new(Mutex::new(Vec::new()));
    let overflows = Arc::new(Mutex::new(0usize));
    let stop = Arc::new(AtomicBool::new(false));
    let handles = Arc::new(Mutex::new(Vec::new()));
    let on_alert = Arc::new(on_alert);
    let window = Arc::new(Mutex::new(Window { events: VecDeque::new(), last_alert: 0 }));
    for folder in &folders {
        let folder = folder.clone();
        let (alerts, overflows, stop, handles, on_alert, window) = (alerts.clone(), overflows.clone(), stop.clone(), handles.clone(), on_alert.clone(), window.clone());
        let _ = std::thread::Builder::new().name("av-ransom-watch".into()).spawn(move || {
            let w = crate::win32::fs::to_wide_null(&folder);
            let h = match unsafe { CreateFileW(PCWSTR(w.as_ptr()), FILE_LIST_DIRECTORY.0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None) } {
                Ok(h) => h,
                Err(_) => return,
            };
            handles.lock().push(h.0 as isize);
            let mut buf = vec![0u8; 64 * 1024];
            let mut old_name = String::new();
            while !stop.load(Ordering::Relaxed) {
                let mut got = 0u32;
                let ok = unsafe { ReadDirectoryChangesW(h, buf.as_mut_ptr() as *mut _, buf.len() as u32, true, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE, Some(&mut got), None, None) };
                if ok.is_err() {
                    break;
                }
                if got == 0 {
                    *overflows.lock() += 1; // buffer overflow: changes were lost, state must be re-read
                    old_name.clear();
                    continue;
                }
                let now = util::now_ms();
                let mut off = 0usize;
                let mut batch = Vec::new();
                loop {
                    if off + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() > got as usize {
                        break;
                    }
                    let info = unsafe { &*(buf.as_ptr().add(off) as *const FILE_NOTIFY_INFORMATION) };
                    let len = info.FileNameLength as usize / 2;
                    let name_off = off + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
                    if name_off + len * 2 > got as usize {
                        break;
                    }
                    let name = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(info.FileName.as_ptr(), len)) };
                    let full = format!(r"{folder}\{name}");
                    match info.Action.0 {
                        3 => batch.push((now, full, 0u8)), // modified
                        1 => batch.push((now, full, 2u8)), // added
                        4 => old_name = full,              // renamed: old name
                        5 => {
                            if !old_name.is_empty() {
                                let old_ext = old_name.rsplit('.').next().unwrap_or("").to_lowercase();
                                let new_ext = full.rsplit('.').next().unwrap_or("").to_lowercase();
                                if old_ext != new_ext && DOC_EXT.contains(&old_ext.as_str()) {
                                    batch.push((now, full, 1u8));
                                }
                                old_name.clear();
                            }
                        }
                        _ => {}
                    }
                    if info.NextEntryOffset == 0 {
                        break;
                    }
                    off = off.saturating_add(info.NextEntryOffset as usize);
                    if off >= got as usize {
                        break;
                    }
                }
                let mut win = window.lock();
                for e in batch {
                    win.events.push_back(e);
                }
                // Keep 60 s of history so both fast bursts (10 s) and throttled slow ransomware (60 s) are seen.
                while win.events.front().is_some_and(|(t, ..)| now - *t > 60_000) {
                    win.events.pop_front();
                }
                let tally = |cutoff: i64| -> (HashSet<String>, usize, HashSet<String>, HashSet<String>) {
                    let mut changed = HashSet::new();
                    let mut renamed = 0usize;
                    let mut notes = HashSet::new();
                    let mut dirs = HashSet::new();
                    for (t, p, kind) in &win.events {
                        if *t < cutoff {
                            continue;
                        }
                        let lower = p.to_lowercase();
                        let ext = lower.rsplit('.').next().unwrap_or("");
                        let fname = util::file_name(&lower);
                        match kind {
                            0 if DOC_EXT.contains(&ext) => {
                                changed.insert(lower.clone());
                                dirs.insert(util::parent_dir(&lower).to_string());
                            }
                            1 => {
                                renamed += 1;
                                dirs.insert(util::parent_dir(&lower).to_string());
                            }
                            2 if (ext == "txt" || ext == "html" || ext == "hta") && NOTE_HINTS.iter().any(|h| fname.contains(h)) => {
                                notes.insert(util::parent_dir(&lower).to_string());
                            }
                            _ => {}
                        }
                    }
                    (changed, renamed, notes, dirs)
                };
                let (changed_fast, renamed_fast, notes_fast, dirs_fast) = tally(now - 10_000);
                let fast_hit = (changed_fast.len() >= 60 && dirs_fast.len() >= 3) || renamed_fast >= 20 || notes_fast.len() >= 3;
                let (hit, changed, renamed, notes, dirs) = if fast_hit {
                    (true, changed_fast, renamed_fast, notes_fast, dirs_fast)
                } else {
                    let (cs, rs, ns, ds) = tally(now - 60_000);
                    let slow_hit = (cs.len() >= 120 && ds.len() >= 4) || (rs >= 40 && ds.len() >= 2) || ns.len() >= 3;
                    (slow_hit, cs, rs, ns, ds)
                };
                if hit && now - win.last_alert > 60_000 {
                    win.last_alert = now;
                    let samples: Vec<String> = changed.iter().take(5).map(|s| util::redact(s)).collect();
                    alerts.lock().push(Alert { at_ms: now, folder: util::redact(&folder), changed: changed.len(), renamed_ext: renamed, notes: notes.len(), dirs: dirs.len(), samples, candidates: Vec::new() });
                    drop(win);
                    on_alert();
                }
            }
            // Remove handle before closing so `Watch::stop` never cancels a closed/reused handle.
            handles.lock().retain(|&x| x != h.0 as isize);
            unsafe {
                let _ = CloseHandle(h);
            }
        });
    }
    let _ = HashMap::<u8, u8>::new();
    Watch { folders, alerts, overflows, stop, handles }
}
