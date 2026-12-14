//! Hardware facts and counters for the Performance page: CPU, memory, disks, network adapters.

use std::ffi::c_void;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;

use super::fs::{from_wide, to_wide_null};

// ---------------------------------------------------------------- CPU

#[derive(Clone, Debug, Default)]
pub struct CpuStatic {
    pub name: String,
    pub base_mhz: u32,
    pub sockets: u32,
    pub cores: u32,
    pub logical: u32,
    pub l1: u64,
    pub l2: u64,
    pub l3: u64,
    pub virtualization: bool,
}

fn reg_string(root: windows::Win32::System::Registry::HKEY, key: &str, value: &str) -> Option<String> {
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_SZ};
    let k = to_wide_null(key);
    let v = to_wide_null(value);
    let mut buf = vec![0u16; 512];
    let mut size = (buf.len() * 2) as u32;
    unsafe {
        RegGetValueW(root, PCWSTR(k.as_ptr()), PCWSTR(v.as_ptr()), RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr() as *mut c_void), Some(&mut size)).ok().ok()?;
    }
    Some(from_wide(&buf).trim().to_string())
}

pub fn reg_dword(root: windows::Win32::System::Registry::HKEY, key: &str, value: &str) -> Option<u32> {
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD};
    let k = to_wide_null(key);
    let v = to_wide_null(value);
    let mut out = 0u32;
    let mut size = 4u32;
    unsafe {
        RegGetValueW(root, PCWSTR(k.as_ptr()), PCWSTR(v.as_ptr()), RRF_RT_REG_DWORD, None, Some(&mut out as *mut u32 as *mut c_void), Some(&mut size)).ok().ok()?;
    }
    Some(out)
}

pub fn cpu_static() -> CpuStatic {
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    use windows::Win32::System::SystemInformation::{GetLogicalProcessorInformationEx, RelationAll};
    use windows::Win32::System::Threading::{GetActiveProcessorCount, IsProcessorFeaturePresent, PROCESSOR_FEATURE_ID};
    let mut cpu = CpuStatic { name: reg_string(HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString").unwrap_or_default(), ..Default::default() };
    unsafe {
        cpu.logical = GetActiveProcessorCount(0xffff);
        let mut len = 0u32;
        let _ = GetLogicalProcessorInformationEx(RelationAll, None, &mut len);
        let mut buf = vec![0u8; len as usize];
        if GetLogicalProcessorInformationEx(RelationAll, Some(buf.as_mut_ptr() as *mut _), &mut len).is_ok() {
            let mut off = 0usize;
            while off + 8 <= len as usize {
                let rel = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let size = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()) as usize;
                if size == 0 {
                    break;
                }
                match rel {
                    0 => cpu.cores += 1,
                    3 => cpu.sockets += 1,
                    2 => {
                        let level = buf[off + 8];
                        let bytes = u32::from_le_bytes(buf[off + 12..off + 16].try_into().unwrap()) as u64;
                        match level {
                            1 => cpu.l1 += bytes,
                            2 => cpu.l2 += bytes,
                            3 => cpu.l3 += bytes,
                            _ => {}
                        }
                    }
                    _ => {}
                }
                off += size;
            }
        }
        cpu.virtualization = IsProcessorFeaturePresent(PROCESSOR_FEATURE_ID(21)).as_bool();
    }
    cpu.base_mhz = cpu_mhz().0;
    cpu
}

/// (max / base MHz, current MHz averaged over processors).
pub fn cpu_mhz() -> (u32, u32) {
    use windows::Win32::System::Power::{CallNtPowerInformation, ProcessorInformation};
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Ppi {
        number: u32,
        max_mhz: u32,
        current_mhz: u32,
        limit_mhz: u32,
        max_idle: u32,
        current_idle: u32,
    }
    let n = unsafe { windows::Win32::System::Threading::GetActiveProcessorCount(0xffff) } as usize;
    let mut buf = vec![Ppi::default(); n.max(1)];
    let ok = unsafe { CallNtPowerInformation(ProcessorInformation, None, 0, Some(buf.as_mut_ptr() as *mut c_void), (buf.len() * std::mem::size_of::<Ppi>()) as u32) };
    if ok.is_err() {
        return (0, 0);
    }
    let max = buf.iter().map(|p| p.max_mhz).max().unwrap_or(0);
    let cur = buf.iter().map(|p| p.current_mhz as u64).sum::<u64>() / buf.len() as u64;
    (max, cur as u32)
}

// ---------------------------------------------------------------- Memory

#[derive(Clone, Debug, Default)]
pub struct MemStatic {
    pub installed: u64,
    pub speed_mhz: u32,
    pub slots_used: u32,
    pub slots_total: u32,
    pub form_factor: String,
}

pub fn mem_static() -> MemStatic {
    use windows::Win32::System::SystemInformation::{GetPhysicallyInstalledSystemMemory, GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER};
    let mut m = MemStatic::default();
    unsafe {
        let mut kb = 0u64;
        if GetPhysicallyInstalledSystemMemory(&mut kb).is_ok() {
            m.installed = kb * 1024;
        }
        let provider = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
        let len = GetSystemFirmwareTable(provider, 0, None);
        if len == 0 {
            return m;
        }
        let mut buf = vec![0u8; len as usize];
        GetSystemFirmwareTable(provider, 0, Some(&mut buf));
        let table_len = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;
        let data = &buf[8..(8 + table_len).min(buf.len())];
        let mut off = 0usize;
        while off + 4 <= data.len() {
            let kind = data[off];
            let flen = data[off + 1] as usize;
            if flen < 4 || off + flen > data.len() {
                break;
            }
            let s = &data[off..off + flen];
            if kind == 17 && flen >= 0x17 {
                m.slots_total += 1;
                let size = u16::from_le_bytes([s[0x0C], s[0x0D]]);
                if size != 0 && size != 0xFFFF {
                    m.slots_used += 1;
                    let speed = if flen > 0x21 { u16::from_le_bytes([s[0x20], s[0x21]]) } else { 0 };
                    let speed = if speed == 0 { u16::from_le_bytes([s[0x15], s[0x16]]) } else { speed };
                    if m.speed_mhz == 0 {
                        m.speed_mhz = speed as u32;
                    }
                    if m.form_factor.is_empty() {
                        m.form_factor = match s[0x0E] {
                            0x09 => "DIMM",
                            0x0D => "SODIMM",
                            0x0F => "FB-DIMM",
                            0x0B => "Row of chips",
                            _ => "Other",
                        }
                        .to_string();
                    }
                }
            }
            if kind == 127 {
                break;
            }
            // Skip the string set (ends with a double NUL).
            let mut p = off + flen;
            while p + 1 < data.len() && !(data[p] == 0 && data[p + 1] == 0) {
                p += 1;
            }
            off = p + 2;
        }
    }
    m
}

#[derive(Clone, Debug, Default)]
pub struct MemSnap {
    /// Modified and standby page lists (Memory composition), from performance counters.
    pub modified: u64,
    pub standby: u64,
    pub total: u64,
    pub avail: u64,
    pub commit: u64,
    pub commit_limit: u64,
    pub cached: u64,
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
}

pub fn mem_snap() -> MemSnap {
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut s = MemSnap::default();
    unsafe {
        let mut ms = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        if GlobalMemoryStatusEx(&mut ms).is_ok() {
            s.total = ms.ullTotalPhys;
            s.avail = ms.ullAvailPhys;
        }
        let mut pi = PERFORMANCE_INFORMATION { cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32, ..Default::default() };
        if GetPerformanceInfo(&mut pi, pi.cb).is_ok() {
            let page = pi.PageSize as u64;
            s.commit = pi.CommitTotal as u64 * page;
            s.commit_limit = pi.CommitLimit as u64 * page;
            s.cached = pi.SystemCache as u64 * page;
            s.paged_pool = pi.KernelPaged as u64 * page;
            s.nonpaged_pool = pi.KernelNonpaged as u64 * page;
        }
    }
    s
}

/// The "Modified Page List Bytes" and standby cache memory counters.
pub struct MemCounters {
    query: isize,
    counters: Vec<isize>,
}

unsafe impl Send for MemCounters {}

impl MemCounters {
    pub fn new() -> MemCounters {
        use windows::core::w;
        use windows::Win32::System::Performance::{PdhAddEnglishCounterW, PdhCollectQueryData, PdhOpenQueryW};
        let mut m = MemCounters { query: 0, counters: Vec::new() };
        unsafe {
            let mut q = 0isize;
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut q) != 0 {
                return m;
            }
            m.query = q;
            for path in [w!(r"\Memory\Modified Page List Bytes"), w!(r"\Memory\Standby Cache Core Bytes"), w!(r"\Memory\Standby Cache Normal Priority Bytes"), w!(r"\Memory\Standby Cache Reserve Bytes")] {
                let mut c = 0isize;
                let _ = PdhAddEnglishCounterW(q, path, 0, &mut c);
                m.counters.push(c);
            }
            PdhCollectQueryData(q);
        }
        m
    }

    /// (modified, standby) bytes.
    pub fn sample(&mut self) -> (u64, u64) {
        use windows::Win32::System::Performance::{PdhCollectQueryData, PdhGetFormattedCounterValue, PDH_FMT_COUNTERVALUE, PDH_FMT_LARGE};
        if self.query == 0 {
            return (0, 0);
        }
        let mut vals = [0u64; 4];
        unsafe {
            PdhCollectQueryData(self.query);
            for (i, c) in self.counters.iter().enumerate() {
                let mut v = PDH_FMT_COUNTERVALUE::default();
                if *c != 0 && PdhGetFormattedCounterValue(*c, PDH_FMT_LARGE, None, &mut v) == 0 {
                    vals[i] = v.Anonymous.largeValue.max(0) as u64;
                }
            }
        }
        (vals[0], vals[1] + vals[2] + vals[3])
    }
}

// ---------------------------------------------------------------- Disks

const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x2D1400;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x2D1080;
const IOCTL_DISK_PERFORMANCE: u32 = 0x70020;
const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x700A0;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x560000;

pub struct Device(pub HANDLE);
unsafe impl Send for Device {}
impl Drop for Device {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open_device(path: &str) -> Option<Device> {
    let w = to_wide_null(path);
    unsafe { CreateFileW(PCWSTR(w.as_ptr()), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), HANDLE::default()).ok().map(Device) }
}

fn ioctl(dev: &Device, code: u32, input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut ret = 0u32;
    unsafe {
        DeviceIoControl(
            dev.0,
            code,
            if input.is_empty() { None } else { Some(input.as_ptr() as *const c_void) },
            input.len() as u32,
            Some(out.as_mut_ptr() as *mut c_void),
            out.len() as u32,
            Some(&mut ret),
            None,
        )
        .ok()?;
    }
    Some(ret as usize)
}

#[derive(Clone, Debug, Default)]
pub struct DiskStatic {
    pub index: u32,
    pub model: String,
    pub letters: Vec<char>,
    pub ssd: bool,
    pub capacity: u64,
    pub formatted: u64,
    pub system: bool,
    pub pagefile: bool,
}

impl DiskStatic {
    /// "Disk 1 (C:)" / "Disk 0 (D: E:)".
    pub fn title(&self) -> String {
        if self.letters.is_empty() {
            format!("Disk {}", self.index)
        } else {
            let l: Vec<String> = self.letters.iter().map(|c| format!("{c}:")).collect();
            format!("Disk {} ({})", self.index, l.join(" "))
        }
    }
}

pub struct DiskDev {
    pub info: DiskStatic,
    dev: Device,
    last: Option<[i64; 6]>,
}

#[derive(Clone, Debug, Default)]
pub struct DiskSnap {
    pub active: f32,
    pub read_bps: f64,
    pub write_bps: f64,
    pub resp_ms: f32,
}

fn property(dev: &Device, id: u32, out: &mut [u8]) -> Option<usize> {
    let mut q = [0u8; 12];
    q[0..4].copy_from_slice(&id.to_le_bytes());
    ioctl(dev, IOCTL_STORAGE_QUERY_PROPERTY, &q, out)
}

fn cstr_at(buf: &[u8], off: usize) -> String {
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let end = buf[off..].iter().position(|&b| b == 0).map(|p| off + p).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[off..end]).trim().to_string()
}

pub fn disks() -> Vec<DiskDev> {
    use windows::Win32::Storage::FileSystem::GetLogicalDrives;
    // Volume letters per physical disk.
    let mut letters: Vec<(u32, char)> = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let c = (b'A' + i as u8) as char;
        let root = to_wide_null(&format!("{c}:\\"));
        let kind = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
        if kind != 3 {
            continue; // DRIVE_FIXED only
        }
        if let Some(dev) = open_device(&format!(r"\\.\{c}:")) {
            let mut out = [0u8; 12];
            if ioctl(&dev, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut out).is_some() {
                letters.push((u32::from_le_bytes(out[4..8].try_into().unwrap()), c));
            }
        }
    }
    let system_drive = std::env::var("SystemDrive").ok().and_then(|s| s.chars().next()).unwrap_or('C').to_ascii_uppercase();
    let mut list = Vec::new();
    for index in 0..32u32 {
        let Some(dev) = open_device(&format!(r"\\.\PhysicalDrive{index}")) else { continue };
        let mut info = DiskStatic { index, ..Default::default() };
        let mut out = vec![0u8; 1024];
        let mut bus = 0u32;
        if let Some(n) = property(&dev, 0, &mut out) {
            let buf = &out[..n];
            if n >= 32 {
                let vendor = cstr_at(buf, u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize);
                let product = cstr_at(buf, u32::from_le_bytes(buf[16..20].try_into().unwrap()) as usize);
                bus = u32::from_le_bytes(buf[28..32].try_into().unwrap());
                info.model = if !vendor.is_empty() && !product.to_ascii_lowercase().starts_with(&vendor.to_ascii_lowercase()) && vendor != "ATA" {
                    format!("{vendor} {product}")
                } else {
                    product
                };
            }
        }
        let mut seek = [0u8; 12];
        let incurs = property(&dev, 7, &mut seek).map(|_| seek[8] != 0);
        info.ssd = bus == 17 || incurs == Some(false);
        let mut geo = [0u8; 256];
        if ioctl(&dev, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut geo).is_some() {
            info.capacity = i64::from_le_bytes(geo[24..32].try_into().unwrap()) as u64;
        }
        info.letters = letters.iter().filter(|(d, _)| *d == index).map(|(_, c)| *c).collect();
        for c in &info.letters {
            // Formatted = the partitions' sizes (volume disk extents), like Task Manager.
            let mut part = 0u64;
            if let Some(vol) = open_device(&format!(r"\\.\{c}:")) {
                let mut out = [0u8; 256];
                if ioctl(&vol, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out).is_some() {
                    let n = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
                    for e in 0..n.min(10) {
                        let o = 8 + e * 24;
                        if o + 24 <= out.len() {
                            part += i64::from_le_bytes(out[o + 16..o + 24].try_into().unwrap()) as u64;
                        }
                    }
                }
            }
            if part == 0 {
                let root = to_wide_null(&format!("{c}:\\"));
                unsafe {
                    let _ = GetDiskFreeSpaceExW(PCWSTR(root.as_ptr()), None, Some(&mut part), None);
                }
            }
            info.formatted += part;
            if *c == system_drive {
                info.system = true;
            }
            // pagefile.sys is locked, but FindFirstFile still sees it.
            let pf = to_wide_null(&format!("{c}:\\pagefile.sys"));
            let mut fd = windows::Win32::Storage::FileSystem::WIN32_FIND_DATAW::default();
            unsafe {
                if let Ok(h) = windows::Win32::Storage::FileSystem::FindFirstFileW(PCWSTR(pf.as_ptr()), &mut fd) {
                    info.pagefile = true;
                    let _ = windows::Win32::Storage::FileSystem::FindClose(h);
                }
            }
        }
        list.push(DiskDev { info, dev, last: None });
    }
    // Native order: by disk number.
    list
}

impl DiskDev {
    pub fn sample(&mut self, secs: f64) -> DiskSnap {
        let mut out = [0u8; 88];
        let Some(_) = ioctl(&self.dev, IOCTL_DISK_PERFORMANCE, &[], &mut out) else { return DiskSnap::default() };
        let i64_at = |o: usize| i64::from_le_bytes(out[o..o + 8].try_into().unwrap());
        let u32_at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap()) as i64;
        // BytesRead, BytesWritten, ReadTime, WriteTime, IdleTime, (ReadCount + WriteCount), QueryTime
        let now = [i64_at(0), i64_at(8), i64_at(16) + i64_at(24), i64_at(32), u32_at(40) + u32_at(44), i64_at(56)];
        let snap = match self.last {
            Some(prev) => {
                let d = |i: usize| (now[i] - prev[i]).max(0) as f64;
                let query = d(5).max(1.0);
                let active = (100.0 - d(3) * 100.0 / query).clamp(0.0, 100.0) as f32;
                let ios = d(4);
                DiskSnap { active, read_bps: d(0) / secs, write_bps: d(1) / secs, resp_ms: if ios > 0.0 { (d(2) / ios / 10_000.0) as f32 } else { 0.0 } }
            }
            None => DiskSnap::default(),
        };
        self.last = Some(now);
        snap
    }
}

// ---------------------------------------------------------------- Network

#[derive(Clone, Debug, Default)]
pub struct NetSnap {
    pub luid: u64,
    pub kind: String,
    pub alias: String,
    pub description: String,
    pub send_bps: f64,
    pub recv_bps: f64,
    pub link_bps: u64,
    pub ipv4: String,
    pub ipv6: String,
}

/// Interface counters: (luid, kind, alias, description, in octets, out octets, link speed).
pub fn net_counters() -> Vec<(u64, String, String, String, u64, u64, u64)> {
    use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    let mut out = Vec::new();
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table).is_err() || table.is_null() {
            return out;
        }
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
        for r in rows {
            let kind = match r.Type {
                6 => "Ethernet",
                71 => "Wi-Fi",
                _ => continue,
            };
            if r.OperStatus.0 != 1 || r.InterfaceAndOperStatusFlags._bitfield & 0b10 != 0 {
                continue; // down, or a filter driver's copy of the adapter
            }
            // Real (or virtual-machine) adapters only: not WAN miniports, VPN or Wi-Fi Direct ones.
            let hardware = r.InterfaceAndOperStatusFlags._bitfield & 0b1 != 0;
            let medium = r.PhysicalMediumType.0;
            if !hardware && medium != 14 && medium != 9 && medium != 1 {
                continue;
            }
            out.push((r.InterfaceLuid.Value, kind.to_string(), from_wide(&r.Alias), from_wide(&r.Description), r.InOctets, r.OutOctets, r.ReceiveLinkSpeed.max(r.TransmitLinkSpeed)));
        }
        FreeMibTable(table as *const c_void);
    }
    out
}

fn format_ipv6(a: &[u8; 16], scope: u32) -> String {
    let words: Vec<u16> = (0..8).map(|i| u16::from_be_bytes([a[i * 2], a[i * 2 + 1]])).collect();
    // Longest run of zero words (length >= 2) becomes "::".
    let (mut best, mut best_len, mut i) = (usize::MAX, 0, 0);
    while i < 8 {
        if words[i] == 0 {
            let start = i;
            while i < 8 && words[i] == 0 {
                i += 1;
            }
            if i - start > best_len && i - start >= 2 {
                best = start;
                best_len = i - start;
            }
        } else {
            i += 1;
        }
    }
    let hex = |w: &[u16]| w.iter().map(|x| format!("{x:x}")).collect::<Vec<_>>().join(":");
    let mut s = if best == usize::MAX { hex(&words) } else { format!("{}::{}", hex(&words[..best]), hex(&words[best + best_len..])) };
    if words[0] & 0xffc0 == 0xfe80 && scope != 0 {
        s.push_str(&format!("%{scope}"));
    }
    s
}

/// First IPv4 and IPv6 address per interface LUID.
pub fn addresses() -> Vec<(u64, String, String)> {
    use windows::Win32::NetworkManagement::IpHelper::{GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH};
    let mut out = Vec::new();
    let mut size = 32 * 1024u32;
    let mut buf = vec![0u8; size as usize];
    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut r = GetAdaptersAddresses(0, flags, None, Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH), &mut size);
        if r == 111 {
            buf = vec![0u8; size as usize];
            r = GetAdaptersAddresses(0, flags, None, Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH), &mut size);
        }
        if r != 0 {
            return out;
        }
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let a = &*p;
            let (mut v4, mut v6) = (String::new(), String::new());
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let sa = (*u).Address.lpSockaddr as *const u8;
                if !sa.is_null() {
                    let family = u16::from_le_bytes([*sa, *sa.add(1)]);
                    if family == 2 && v4.is_empty() {
                        v4 = format!("{}.{}.{}.{}", *sa.add(4), *sa.add(5), *sa.add(6), *sa.add(7));
                    } else if family == 23 && v6.is_empty() {
                        let mut addr = [0u8; 16];
                        std::ptr::copy_nonoverlapping(sa.add(8), addr.as_mut_ptr(), 16);
                        let scope = u32::from_le_bytes([*sa.add(24), *sa.add(25), *sa.add(26), *sa.add(27)]);
                        v6 = format_ipv6(&addr, scope);
                    }
                }
                u = (*u).Next;
            }
            out.push((a.Luid.Value, v4, v6));
            p = a.Next;
        }
    }
    out
}
