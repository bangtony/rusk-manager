//! GPUs: DXGI for names and memory sizes, the "GPU Engine" / "GPU Adapter Memory" performance
//! counters (what Task Manager reads) for usage, D3DKMT adapter perf data for the temperature.

use std::ffi::c_void;

use windows::core::{w, Interface, PCWSTR};
use windows::Win32::Foundation::LUID;
use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIDevice, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCollectQueryData, PdhGetFormattedCounterArrayW, PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_FMT_LARGE,
};

use super::fs::from_wide;

#[derive(Clone, Debug, Default)]
pub struct GpuStatic {
    pub index: usize,
    pub name: String,
    pub luid: (u32, i32),
    pub dedicated_total: u64,
    pub shared_total: u64,
    pub driver_version: String,
    pub driver_date: String,
    /// "12 (FL 12.1)".
    pub directx: String,
    /// "PCI bus 5, device 0, function 0".
    pub location: String,
    /// Video memory the hardware keeps for itself (installed minus usable).
    pub reserved: u64,
}

impl GpuStatic {
    fn pdh_key(&self) -> String {
        format!("luid_0x{:08x}_0x{:08x}", self.luid.1 as u32, self.luid.0).to_ascii_lowercase()
    }
}

#[derive(Clone, Debug, Default)]
pub struct GpuSnap {
    /// 3D, Copy, Video Encode, Video Decode (percent).
    pub engines: [f32; 4],
    pub dedicated_used: u64,
    pub shared_used: u64,
    pub temperature: Option<f32>,
}

impl GpuSnap {
    pub fn utilization(&self) -> f32 {
        self.engines.iter().cloned().fold(0.0, f32::max)
    }
}

pub const ENGINE_NAMES: [&str; 4] = ["3D", "Copy", "Video Encode", "Video Decode"];

/// (driver date "2026-09-04", installed video memory) from the display class key of the adapter.
fn driver_info(name: &str) -> (String, u64) {
    let class = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    for i in 0..16 {
        let key = format!(r"{class}\{i:04}");
        if reg_sz(&key, "DriverDesc").as_deref() != Some(name) {
            continue;
        }
        // "9-4-2026" (m-d-yyyy) -> "2026-09-04"
        let date = reg_sz(&key, "DriverDate")
            .map(|d| {
                let p: Vec<&str> = d.split('-').collect();
                if p.len() == 3 {
                    format!("{}-{:0>2}-{:0>2}", p[2], p[0], p[1])
                } else {
                    d
                }
            })
            .unwrap_or_default();
        return (date, reg_qword(&key, "HardwareInformation.qwMemorySize").unwrap_or(0));
    }
    (String::new(), 0)
}

fn reg_qword(key: &str, value: &str) -> Option<u64> {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_QWORD};
    let k = super::fs::to_wide_null(key);
    let v = super::fs::to_wide_null(value);
    let mut out = 0u64;
    let mut size = 8u32;
    unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(k.as_ptr()), PCWSTR(v.as_ptr()), RRF_RT_REG_QWORD, None, Some(&mut out as *mut u64 as *mut c_void), Some(&mut size)).ok().ok()?;
    }
    Some(out)
}

/// "PCI bus 5, device 0, function 0" from the device's Enum key.
fn location(vendor: u32, device: u32, subsys: u32, rev: u32) -> String {
    use windows::core::PWSTR;
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ};
    let base = format!(r"SYSTEM\CurrentControlSet\Enum\PCI\VEN_{vendor:04X}&DEV_{device:04X}&SUBSYS_{subsys:08X}&REV_{rev:02X}");
    let wide = super::fs::to_wide_null(&base);
    let mut key = HKEY::default();
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut key).is_err() {
            return String::new();
        }
        let mut found = String::new();
        for i in 0..8 {
            let mut name = vec![0u16; 256];
            let mut len = name.len() as u32;
            if RegEnumKeyExW(key, i, PWSTR(name.as_mut_ptr()), &mut len, None, PWSTR::null(), None, None).is_err() {
                break;
            }
            let sub = format!(r"{base}\{}", String::from_utf16_lossy(&name[..len as usize]));
            if let Some(l) = reg_sz(&sub, "LocationInformation") {
                found = expand_indirect(&l);
                break;
            }
        }
        let _ = RegCloseKey(key);
        found
    }
}

/// "@System32\drivers\pci.sys,#65536;PCI bus %1, device %2, function %3;(5,0,0)" ->
/// "PCI bus 5, device 0, function 0".
fn expand_indirect(s: &str) -> String {
    if !s.starts_with('@') {
        return s.to_string();
    }
    let parts: Vec<&str> = s.split(';').collect();
    if parts.len() < 3 {
        return parts.get(1).unwrap_or(&s).to_string();
    }
    let mut text = parts[1].to_string();
    for (i, arg) in parts[2].trim_matches(|c| c == '(' || c == ')').split(',').enumerate() {
        text = text.replace(&format!("%{}", i + 1), arg.trim());
    }
    text
}

/// Highest Direct3D feature level of the adapter: "12 (FL 12.1)".
fn directx(adapter: &windows::Win32::Graphics::Dxgi::IDXGIAdapter1) -> String {
    use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_12_0, D3D_FEATURE_LEVEL_12_1};
    use windows::Win32::Graphics::Direct3D11::{D3D11CreateDevice, D3D11_CREATE_DEVICE_FLAG, D3D11_SDK_VERSION};
    let levels = [D3D_FEATURE_LEVEL_12_1, D3D_FEATURE_LEVEL_12_0, D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
    let mut got = D3D_FEATURE_LEVEL::default();
    let ok = unsafe { D3D11CreateDevice(adapter, D3D_DRIVER_TYPE_UNKNOWN, None, D3D11_CREATE_DEVICE_FLAG(0), Some(&levels), D3D11_SDK_VERSION, None, Some(&mut got), None) };
    if ok.is_err() {
        return String::new();
    }
    let major = (got.0 >> 12) & 0xf;
    let minor = (got.0 >> 8) & 0xf;
    format!("{} (FL {major}.{minor})", if major >= 12 { 12 } else { 11 })
}

fn reg_sz(key: &str, value: &str) -> Option<String> {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let k = super::fs::to_wide_null(key);
    let v = super::fs::to_wide_null(value);
    let mut buf = vec![0u16; 512];
    let mut size = (buf.len() * 2) as u32;
    unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(k.as_ptr()), PCWSTR(v.as_ptr()), RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr() as *mut c_void), Some(&mut size)).ok().ok()?;
    }
    Some(from_wide(&buf))
}

pub fn adapters() -> Vec<GpuStatic> {
    let mut out = Vec::new();
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else { return out };
        let mut i = 0;
        while let Ok(adapter) = factory.EnumAdapters1(i) {
            i += 1;
            let Ok(desc) = adapter.GetDesc1() else { continue };
            if desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 != 0 {
                continue;
            }
            let name = from_wide(&desc.Description);
            if out.iter().any(|g: &GpuStatic| g.luid == (desc.AdapterLuid.LowPart, desc.AdapterLuid.HighPart)) {
                continue;
            }
            let version = adapter.CheckInterfaceSupport(&IDXGIDevice::IID).ok().map(|v| {
                let v = v as u64;
                format!("{}.{}.{}.{}", v >> 48, (v >> 32) & 0xffff, (v >> 16) & 0xffff, v & 0xffff)
            });
            let (date, installed) = driver_info(&name);
            let usable = desc.DedicatedVideoMemory as u64;
            // Task Manager shows the installed size rounded up to whole GB (8.0 GB) and the part
            // DXGI can't use as hardware reserved (8192 - 7895 = 297 MB).
            const GIB: u64 = 1 << 30;
            let dedicated_total = installed.div_ceil(GIB).saturating_mul(GIB).max(usable);
            out.push(GpuStatic {
                index: out.len(),
                driver_date: date,
                directx: directx(&adapter),
                location: location(desc.VendorId, desc.DeviceId, desc.SubSysId, desc.Revision),
                reserved: dedicated_total - usable,
                name,
                luid: (desc.AdapterLuid.LowPart, desc.AdapterLuid.HighPart),
                dedicated_total,
                shared_total: desc.SharedSystemMemory as u64,
                driver_version: version.unwrap_or_default(),
            });
        }
    }
    out
}

// D3DKMT (gdi32): adapter temperature.
#[repr(C)]
struct OpenAdapterFromLuid {
    luid: LUID,
    adapter: u32,
}
#[repr(C)]
struct QueryAdapterInfo {
    adapter: u32,
    kind: u32,
    data: *mut c_void,
    size: u32,
}
#[repr(C)]
#[derive(Default)]
struct AdapterPerfData {
    physical_index: u32,
    memory_frequency: u64,
    max_memory_frequency: u64,
    max_memory_frequency_oc: u64,
    memory_bandwidth: u64,
    pcie_bandwidth: u64,
    fan_rpm: u32,
    power: u32,
    temperature: u32,
    power_state_override: u8,
}
#[link(name = "gdi32")]
extern "system" {
    fn D3DKMTOpenAdapterFromLuid(p: *mut OpenAdapterFromLuid) -> i32;
    fn D3DKMTQueryAdapterInfo(p: *const QueryAdapterInfo) -> i32;
}

pub struct GpuMonitor {
    pub gpus: Vec<GpuStatic>,
    kmt: Vec<Option<u32>>,
    query: isize,
    engines: isize,
    dedicated: isize,
    shared: isize,
}

unsafe impl Send for GpuMonitor {}

impl GpuMonitor {
    pub fn new() -> GpuMonitor {
        let gpus = adapters();
        let kmt = gpus
            .iter()
            .map(|g| unsafe {
                let mut p = OpenAdapterFromLuid { luid: LUID { LowPart: g.luid.0, HighPart: g.luid.1 }, adapter: 0 };
                (D3DKMTOpenAdapterFromLuid(&mut p) == 0).then_some(p.adapter)
            })
            .collect();
        let mut m = GpuMonitor { gpus, kmt, query: 0, engines: 0, dedicated: 0, shared: 0 };
        if m.gpus.is_empty() {
            return m;
        }
        unsafe {
            let mut q = 0isize;
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut q) == 0 {
                m.query = q;
                let _ = PdhAddEnglishCounterW(q, w!(r"\GPU Engine(*)\Utilization Percentage"), 0, &mut m.engines);
                let _ = PdhAddEnglishCounterW(q, w!(r"\GPU Adapter Memory(*)\Dedicated Usage"), 0, &mut m.dedicated);
                let _ = PdhAddEnglishCounterW(q, w!(r"\GPU Adapter Memory(*)\Shared Usage"), 0, &mut m.shared);
                PdhCollectQueryData(q);
            }
        }
        m
    }

    fn counter_items(counter: isize, format: u32) -> Vec<(String, f64)> {
        let mut out = Vec::new();
        if counter == 0 {
            return out;
        }
        unsafe {
            let (mut size, mut count) = (0u32, 0u32);
            let _ = PdhGetFormattedCounterArrayW(counter, windows::Win32::System::Performance::PDH_FMT(format), &mut size, &mut count, None);
            if size == 0 {
                return out;
            }
            let mut buf = vec![0u8; size as usize];
            if PdhGetFormattedCounterArrayW(counter, windows::Win32::System::Performance::PDH_FMT(format), &mut size, &mut count, Some(buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W)) != 0 {
                return out;
            }
            let items = std::slice::from_raw_parts(buf.as_ptr() as *const PDH_FMT_COUNTERVALUE_ITEM_W, count as usize);
            for it in items {
                let name = it.szName.to_string().unwrap_or_default().to_ascii_lowercase();
                let v = if format == PDH_FMT_LARGE.0 { it.FmtValue.Anonymous.largeValue as f64 } else { it.FmtValue.Anonymous.doubleValue };
                out.push((name, v));
            }
        }
        out
    }

    pub fn sample(&mut self) -> Vec<GpuSnap> {
        let mut snaps: Vec<GpuSnap> = vec![GpuSnap::default(); self.gpus.len()];
        if self.query != 0 {
            unsafe { PdhCollectQueryData(self.query) };
            let keys: Vec<String> = self.gpus.iter().map(|g| g.pdh_key()).collect();
            for (name, v) in Self::counter_items(self.engines, PDH_FMT_DOUBLE.0) {
                let Some(gi) = keys.iter().position(|k| name.contains(k.as_str())) else { continue };
                let engine = if name.ends_with("engtype_3d") {
                    0
                } else if name.ends_with("engtype_copy") {
                    1
                } else if name.ends_with("engtype_videoencode") {
                    2
                } else if name.ends_with("engtype_videodecode") {
                    3
                } else {
                    continue;
                };
                snaps[gi].engines[engine] = (snaps[gi].engines[engine] + v as f32).min(100.0);
            }
            for (name, v) in Self::counter_items(self.dedicated, PDH_FMT_LARGE.0) {
                if let Some(gi) = keys.iter().position(|k| name.contains(k.as_str())) {
                    snaps[gi].dedicated_used += v as u64;
                }
            }
            for (name, v) in Self::counter_items(self.shared, PDH_FMT_LARGE.0) {
                if let Some(gi) = keys.iter().position(|k| name.contains(k.as_str())) {
                    snaps[gi].shared_used += v as u64;
                }
            }
        }
        for (i, h) in self.kmt.iter().enumerate() {
            let Some(h) = h else { continue };
            let mut perf = AdapterPerfData::default();
            let q = QueryAdapterInfo { adapter: *h, kind: 62, data: &mut perf as *mut _ as *mut c_void, size: std::mem::size_of::<AdapterPerfData>() as u32 };
            if unsafe { D3DKMTQueryAdapterInfo(&q) } == 0 && perf.temperature > 0 {
                snaps[i].temperature = Some(perf.temperature as f32 / 10.0);
            }
        }
        snaps
    }
}
