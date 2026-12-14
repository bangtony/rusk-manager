//! The sampler: one background thread takes a snapshot of the whole system per tick (1 s by
//! default, like Task Manager's "Normal" update speed) and sends it to the UI.
//!
//! Processes come from a single `NtQuerySystemInformation(SystemProcessInformation)` call (CPU
//! time, memory, I/O, threads and handles of every process, without opening them).

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindow, GetWindowLongW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible, GWL_EXSTYLE, GW_OWNER, WS_EX_TOOLWINDOW,
};

use super::gpu::{GpuMonitor, GpuSnap, GpuStatic};
use super::hw::{CpuStatic, DiskSnap, DiskStatic, MemSnap, MemStatic, NetSnap};
use super::procinfo::{self, ProcHandle, ProcInfo};

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
}

#[repr(C)]
struct UnicodeString {
    len: u16,
    max: u16,
    buf: *const u16,
}

#[repr(C)]
struct SysProc {
    next: u32,
    threads: u32,
    ws_private: i64,
    hard_faults: u32,
    threads_high: u32,
    cycle_time: u64,
    create: i64,
    user: i64,
    kernel: i64,
    image: UnicodeString,
    base_priority: i32,
    pid: usize,
    ppid: usize,
    handles: u32,
    session: u32,
    key: usize,
    peak_virtual: usize,
    virtual_size: usize,
    page_faults: u32,
    peak_ws: usize,
    ws: usize,
    quota_peak_paged: usize,
    quota_paged: usize,
    quota_peak_nonpaged: usize,
    quota_nonpaged: usize,
    pagefile: usize,
    peak_pagefile: usize,
    private_pages: usize,
    read_ops: i64,
    write_ops: i64,
    other_ops: i64,
    read_bytes: i64,
    write_bytes: i64,
    other_bytes: i64,
}

#[repr(C)]
struct SysThread {
    kernel: i64,
    user: i64,
    create: i64,
    wait_time: u32,
    start: usize,
    pid: usize,
    tid: usize,
    priority: i32,
    base_priority: i32,
    switches: u32,
    state: u32,
    wait_reason: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CoreTimes {
    idle: i64,
    kernel: i64,
    user: i64,
    dpc: i64,
    interrupt: i64,
    count: u32,
}

const _: () = assert!(std::mem::size_of::<SysProc>() == 256);
const _: () = assert!(std::mem::size_of::<SysThread>() == 80);

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub create: i64,
    pub name: String,
    pub threads: u32,
    pub handles: u32,
    pub session: u32,
    /// Private working set (Task Manager's "Memory" column).
    pub private_ws: u64,
    pub ws: u64,
    /// Percent of all logical processors.
    pub cpu: f32,
    /// Total CPU time (100 ns units).
    pub cpu_time: u64,
    /// File and device I/O, bytes per second.
    pub io: f64,
    pub suspended: bool,
    pub efficiency: bool,
    pub window: Option<String>,
    /// "Service Host: …" for svchost.exe.
    pub host_title: Option<String>,
    pub info: Arc<ProcInfo>,
}

impl Proc {
    pub fn title(&self) -> &str {
        if let Some(t) = &self.host_title {
            return t;
        }
        if self.info.description.is_empty() {
            &self.name
        } else {
            &self.info.description
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Statics {
    pub cpu: CpuStatic,
    pub mem: MemStatic,
    pub disks: Vec<DiskStatic>,
    pub gpus: Vec<GpuStatic>,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub procs: Vec<Proc>,
    pub cpu_total: f32,
    pub cores: Vec<f32>,
    pub cpu_kernel: f32,
    pub cores_kernel: Vec<f32>,
    pub cpu_mhz: u32,
    pub mem: MemSnap,
    pub compressed: u64,
    pub disks: Vec<DiskSnap>,
    pub nets: Vec<NetSnap>,
    pub gpus: Vec<GpuSnap>,
    pub threads: u32,
    pub handles: u32,
    pub uptime_s: u64,
}

/// The window is shown. When it's closed (background protection) the sampler skips what only
/// the UI shows (GPU / disk / network / memory counters) and samples less often.
pub static UI_VISIBLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub enum Msg {
    Statics(Arc<Statics>),
    Snapshot(Arc<Snapshot>),
}

struct Cached {
    info: Arc<ProcInfo>,
    handle: Option<ProcHandle>,
    cpu_time: u64,
    io: u64,
}

struct Sampler {
    cache: HashMap<(u32, i64), Cached>,
    cores: Vec<CoreTimes>,
    last: Instant,
    disks: Vec<super::hw::DiskDev>,
    nets: HashMap<u64, (u64, u64)>,
    addresses: Vec<(u64, String, String)>,
    addresses_at: Instant,
    // Started after the first snapshot (fast start): disks, GPU and memory counters.
    gpu: Option<GpuMonitor>,
    mem: Option<super::hw::MemCounters>,
    ready: bool,
    /// svchost titles ("Service Host: …"), refreshed every 10 s.
    hosts: Arc<HashMap<u32, String>>,
    hosts_at: Option<Instant>,
    buf: Vec<u8>,
}

fn query_processes(buf: &mut Vec<u8>) -> bool {
    loop {
        let mut ret = 0u32;
        let status = unsafe { NtQuerySystemInformation(5, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut ret) };
        if status == 0 {
            return true;
        }
        if status as u32 == 0xC0000004 {
            buf.resize((ret as usize).max(buf.len() * 2) + 64 * 1024, 0);
            continue;
        }
        return false;
    }
}

fn core_times(n: usize) -> Vec<CoreTimes> {
    let mut v = vec![CoreTimes::default(); n.max(1)];
    let mut ret = 0u32;
    unsafe { NtQuerySystemInformation(8, v.as_mut_ptr() as *mut c_void, (v.len() * std::mem::size_of::<CoreTimes>()) as u32, &mut ret) };
    v
}

unsafe extern "system" fn collect_window(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let map = &mut *(lparam.0 as *mut HashMap<u32, String>);
    if !IsWindowVisible(hwnd).as_bool() || GetWindow(hwnd, GW_OWNER).map(|o| !o.0.is_null()).unwrap_or(false) {
        return BOOL(1);
    }
    if GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW.0 != 0 {
        return BOOL(1);
    }
    let mut cloaked = 0u32;
    if DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &mut cloaked as *mut u32 as *mut c_void, 4).is_ok() && cloaked != 0 {
        return BOOL(1);
    }
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return BOOL(1);
    }
    let mut buf = vec![0u16; len as usize + 1];
    let n = GetWindowTextW(hwnd, &mut buf);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, Some(&mut pid));
    map.entry(pid).or_insert_with(|| String::from_utf16_lossy(&buf[..n as usize]));
    BOOL(1)
}

fn windows_by_pid() -> HashMap<u32, String> {
    let mut map: HashMap<u32, String> = HashMap::new();
    unsafe {
        let _ = EnumWindows(Some(collect_window), LPARAM(&mut map as *mut _ as isize));
    }
    map
}

impl Sampler {
    fn new() -> Sampler {
        let n = unsafe { windows::Win32::System::Threading::GetActiveProcessorCount(0xffff) } as usize;
        Sampler {
            cache: HashMap::new(),
            cores: core_times(n),
            last: Instant::now(),
            disks: Vec::new(),
            nets: HashMap::new(),
            addresses: Vec::new(),
            addresses_at: Instant::now(),
            gpu: None,
            mem: None,
            ready: false,
            hosts: Arc::new(HashMap::new()),
            hosts_at: None,
            buf: vec![0u8; 1024 * 1024],
        }
    }

    /// Everything the first snapshot doesn't need (the GPU part alone wakes the video driver).
    fn init_rest(&mut self) {
        self.disks = super::hw::disks();
        self.addresses = super::hw::addresses();
        self.mem = Some(super::hw::MemCounters::new());
        self.gpu = Some(GpuMonitor::new());
        self.ready = true;
    }

    fn statics(&self) -> Statics {
        Statics { cpu: super::hw::cpu_static(), mem: super::hw::mem_static(), disks: self.disks.iter().map(|d| d.info.clone()).collect(), gpus: self.gpu.as_ref().map(|g| g.gpus.clone()).unwrap_or_default() }
    }

    fn sample(&mut self) -> Snapshot {
        let now = Instant::now();
        // Too soon after the previous reading (the first snapshot): rates would be noise.
        let meaningful = now.duration_since(self.last) >= Duration::from_millis(100);
        let secs = now.duration_since(self.last).as_secs_f64().max(0.05);
        self.last = now;
        let ncpu = self.cores.len().max(1) as f64;
        let mut snap = Snapshot::default();

        // CPU per logical processor.
        let cores = core_times(self.cores.len());
        snap.cores = cores
            .iter()
            .zip(&self.cores)
            .map(|(c, p)| {
                let total = ((c.kernel + c.user) - (p.kernel + p.user)).max(1) as f64;
                let idle = (c.idle - p.idle).max(0) as f64;
                ((1.0 - idle / total) * 100.0).clamp(0.0, 100.0) as f32
            })
            .collect();
        if !meaningful {
            snap.cores.iter_mut().for_each(|v| *v = 0.0);
        }
        snap.cpu_total = snap.cores.iter().sum::<f32>() / snap.cores.len().max(1) as f32;
        // Kernel times: privileged time without idle (kernel time includes the idle thread).
        snap.cores_kernel = cores
            .iter()
            .zip(&self.cores)
            .map(|(c, p)| {
                let total = ((c.kernel + c.user) - (p.kernel + p.user)).max(1) as f64;
                let k = ((c.kernel - p.kernel) - (c.idle - p.idle)).max(0) as f64;
                ((k / total) * 100.0).clamp(0.0, 100.0) as f32
            })
            .collect();
        snap.cpu_kernel = snap.cores_kernel.iter().sum::<f32>() / snap.cores_kernel.len().max(1) as f32;
        self.cores = cores;
        snap.cpu_mhz = super::hw::cpu_mhz().1;

        // Processes.
        if self.ready && self.hosts_at.map_or(true, |t| now.duration_since(t) > Duration::from_secs(10)) {
            self.hosts = Arc::new(super::services::host_titles());
            self.hosts_at = Some(now);
        }
        let windows = windows_by_pid();
        let mut seen: HashSet<(u32, i64)> = HashSet::new();
        if query_processes(&mut self.buf) {
            // Resolve new processes (path, description, user) on several threads first.
            let mut fresh: Vec<(u32, i64, String)> = Vec::new();
            let mut off = 0usize;
            loop {
                let p = unsafe { &*(self.buf.as_ptr().add(off) as *const SysProc) };
                let pid = p.pid as u32;
                if !self.cache.contains_key(&(pid, p.create)) {
                    let name = if p.image.buf.is_null() { String::new() } else { unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(p.image.buf, p.image.len as usize / 2)) } };
                    fresh.push((pid, p.create, name));
                }
                if p.next == 0 {
                    break;
                }
                off += p.next as usize;
            }
            if !fresh.is_empty() {
                let threads = if fresh.len() > 16 { 4 } else { 1 };
                let chunk = fresh.len().div_ceil(threads);
                let resolved: Vec<((u32, i64), Option<ProcHandle>, Arc<ProcInfo>)> = std::thread::scope(|scope| {
                    let jobs: Vec<_> = fresh
                        .chunks(chunk)
                        .map(|part| {
                            scope.spawn(move || {
                                part.iter()
                                    .map(|(pid, create, name)| {
                                        let handle = procinfo::open(*pid);
                                        let info = Arc::new(procinfo::resolve(*pid, name, handle.as_ref()));
                                        ((*pid, *create), handle, info)
                                    })
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    jobs.into_iter().flat_map(|j| j.join().unwrap_or_default()).collect()
                });
                for (key, handle, info) in resolved {
                    self.cache.insert(key, Cached { info, handle, cpu_time: u64::MAX, io: u64::MAX });
                }
                procinfo::save_version_cache();
            }
            let mut off = 0usize;
            loop {
                let p = unsafe { &*(self.buf.as_ptr().add(off) as *const SysProc) };
                let pid = p.pid as u32;
                let name = if pid == 0 {
                    "System Idle Process".to_string()
                } else if p.image.buf.is_null() {
                    String::new()
                } else {
                    unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(p.image.buf, p.image.len as usize / 2)) }
                };
                let threads = unsafe { std::slice::from_raw_parts(self.buf.as_ptr().add(off + 256) as *const SysThread, p.threads as usize) };
                let suspended = !threads.is_empty() && threads.iter().all(|t| t.state == 5 && t.wait_reason == 5);
                let key = (pid, p.create);
                seen.insert(key);
                let cpu_time = (p.user + p.kernel) as u64;
                let io = (p.read_bytes + p.write_bytes) as u64;
                let cached = self.cache.entry(key).or_insert_with(|| {
                    let handle = procinfo::open(pid);
                    let info = Arc::new(procinfo::resolve(pid, &name, handle.as_ref()));
                    Cached { info, handle, cpu_time, io }
                });
                // Just resolved: no previous sample to compare with.
                if cached.cpu_time == u64::MAX {
                    cached.cpu_time = cpu_time;
                    cached.io = io;
                }
                let cpu = if pid == 0 {
                    (100.0 - snap.cpu_total).max(0.0)
                } else {
                    ((cpu_time.saturating_sub(cached.cpu_time)) as f64 / (secs * 10_000_000.0 * ncpu) * 100.0).clamp(0.0, 100.0) as f32
                };
                let io_rate = io.saturating_sub(cached.io) as f64 / secs;
                cached.cpu_time = cpu_time;
                cached.io = io;
                let efficiency = cached.handle.as_ref().is_some_and(procinfo::efficiency);
                snap.threads += p.threads;
                snap.handles += p.handles;
                if name.eq_ignore_ascii_case("Memory Compression") {
                    snap.compressed = p.ws as u64;
                }
                let host_title = if name.eq_ignore_ascii_case("svchost.exe") { self.hosts.get(&pid).cloned() } else { None };
                snap.procs.push(Proc {
                    pid,
                    ppid: p.ppid as u32,
                    create: p.create,
                    name,
                    threads: p.threads,
                    handles: p.handles,
                    session: p.session,
                    private_ws: p.ws_private as u64,
                    ws: p.ws as u64,
                    cpu,
                    cpu_time,
                    io: io_rate,
                    suspended,
                    efficiency,
                    window: windows.get(&pid).cloned(),
                    host_title,
                    info: cached.info.clone(),
                });
                if p.next == 0 {
                    break;
                }
                off += p.next as usize;
            }
        }
        self.cache.retain(|k, _| seen.contains(k));

        snap.mem = super::hw::mem_snap();
        if !UI_VISIBLE.load(Ordering::Relaxed) {
            snap.uptime_s = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() } / 1000;
            return snap;
        }
        let (modified, standby) = self.mem.as_mut().map(|m| m.sample()).unwrap_or_default();
        snap.mem.modified = modified;
        snap.mem.standby = standby;
        snap.disks = self.disks.iter_mut().map(|d| d.sample(secs)).collect();

        if now.duration_since(self.addresses_at) > Duration::from_secs(10) {
            self.addresses = super::hw::addresses();
            self.addresses_at = now;
        }
        let mut nets = Vec::new();
        for (luid, kind, alias, description, rx, tx, link) in super::hw::net_counters() {
            let (prx, ptx) = self.nets.get(&luid).copied().unwrap_or((rx, tx));
            self.nets.insert(luid, (rx, tx));
            let (ipv4, ipv6) = self.addresses.iter().find(|a| a.0 == luid).map(|a| (a.1.clone(), a.2.clone())).unwrap_or_default();
            nets.push(NetSnap {
                luid,
                kind,
                alias,
                description,
                recv_bps: rx.saturating_sub(prx) as f64 * 8.0 / secs,
                send_bps: tx.saturating_sub(ptx) as f64 * 8.0 / secs,
                link_bps: link,
                ipv4,
                ipv6,
            });
        }
        snap.nets = nets;
        snap.gpus = self.gpu.as_mut().map(|g| g.sample()).unwrap_or_default();
        snap.uptime_s = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() } / 1000;
        snap
    }
}

/// Starts the sampler thread. `interval_ms` is read every tick (0 = paused).
pub fn start(interval_ms: Arc<AtomicU64>, tx: futures::channel::mpsc::UnboundedSender<Msg>) {
    let _ = std::thread::Builder::new().name("sampler".into()).spawn(move || {
        let _ = unsafe { windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED) };
        procinfo::load_version_cache();
        let mut sampler = Sampler::new();
        // The process list first, as fast as possible (CPU rates need two samples: 0 % at first).
        let first = sampler.sample();
        super::instance::trace("sampler: first snapshot");
        if tx.unbounded_send(Msg::Snapshot(Arc::new(first))).is_err() {
            return;
        }
        sampler.init_rest();
        if tx.unbounded_send(Msg::Statics(Arc::new(sampler.statics()))).is_err() {
            return;
        }
        // A second snapshot soon after, so CPU values and the Performance data fill in quickly.
        let mut next = Instant::now() + Duration::from_millis(300);
        loop {
            let visible = UI_VISIBLE.load(Ordering::Relaxed);
            let ms = interval_ms.load(Ordering::Relaxed);
            // In the background the security engine still needs process snapshots: every 2 s.
            let ms = if visible { ms } else { ms.max(2000) };
            if ms == 0 {
                std::thread::sleep(Duration::from_millis(250));
                next = Instant::now();
                continue;
            }
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            }
            next = Instant::now() + Duration::from_millis(ms);
            let snap = sampler.sample();
            if tx.unbounded_send(Msg::Snapshot(Arc::new(snap))).is_err() {
                return;
            }
        }
    });
}
