//! Targeted memory scan of one process (guide §10), only on request: private executable / RWX
//! regions, PE images in private memory (manual mapping, hollowing), threads starting outside
//! every loaded module, modules loaded from user folders without a valid signature, and modules
//! deleted from disk. JIT hosts (browsers, .NET, Java, Electron) legitimately use executable
//! private memory, so those signals are discounted there. Only a few header bytes are read;
//! no memory content is stored.

use std::ffi::c_void;

use windows::core::PCSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY};
use windows::Win32::System::ProcessStatus::{EnumProcessModulesEx, GetModuleFileNameExW, GetModuleInformation, LIST_MODULES_ALL, MODULEINFO};
use windows::Win32::System::Threading::{OpenProcess, OpenThread, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, THREAD_QUERY_LIMITED_INFORMATION};

use super::model::{Family, Signal};
use super::sig;
use super::util;

#[derive(Clone, Debug, Default)]
pub struct MemResult {
    pub pid: u32,
    pub create: i64,
    pub at_ms: i64,
    pub ok: bool,
    pub error: String,
    pub jit: bool,
    pub main_signed: bool,
    pub regions: usize,
    pub private_exec: usize,
    pub private_exec_kb: u64,
    pub rwx: usize,
    pub mapped_exec: usize,
    pub pe_in_private: Vec<String>,
    pub hollowed_main: bool,
    pub threads: usize,
    pub unbacked_threads: Vec<String>,
    pub modules: usize,
    pub untrusted_modules: Vec<String>,
    pub deleted_modules: Vec<String>,
    pub signals: Vec<Signal>,
}

const JIT_MODULES: [&str; 14] = ["clr.dll", "coreclr.dll", "mscorwks.dll", "jvm.dll", "libcef.dll", "node.dll", "v8.dll", "chrome.dll", "msedge.dll", "xul.dll", "electron.dll", "ffmpeg.dll", "jscript9.dll", "chakra.dll"];

type NtQit = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

pub fn scan(pid: u32, create: i64) -> MemResult {
    let mut r = MemResult { pid, create, at_ms: util::now_ms(), ..Default::default() };
    let h = match unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) } {
        Ok(h) => h,
        Err(e) => {
            r.error = format!("The process can't be opened ({}). Protected processes need administrator rights or can't be read at all.", e.message());
            return r;
        }
    };
    // Modules and their ranges.
    let mut mods = vec![HMODULE::default(); 4096];
    let mut needed = 0u32;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut main_base: usize = 0;
    unsafe {
        if EnumProcessModulesEx(h, mods.as_mut_ptr(), (mods.len() * std::mem::size_of::<HMODULE>()) as u32, &mut needed, LIST_MODULES_ALL).is_ok() {
            let n = (needed as usize / std::mem::size_of::<HMODULE>()).min(mods.len());
            r.modules = n;
            // The main image (first module): side-loading means a *signed* program loading an
            // unsigned DLL, or a DLL from outside the program's own folder. An unsigned app
            // loading its own DLLs (Electron: ffmpeg.dll…) is normal.
            let mut main_dir = String::new();
            let mut main_signed = false;
            for (k, &m) in mods[..n].iter().enumerate() {
                let mut info = MODULEINFO::default();
                if GetModuleInformation(h, m, &mut info, std::mem::size_of::<MODULEINFO>() as u32).is_ok() {
                    if k == 0 {
                        main_base = info.lpBaseOfDll as usize;
                    }
                    ranges.push((info.lpBaseOfDll as usize, info.lpBaseOfDll as usize + info.SizeOfImage as usize));
                }
                let mut buf = vec![0u16; 1024];
                let len = GetModuleFileNameExW(h, m, &mut buf);
                if len == 0 {
                    continue;
                }
                let path = String::from_utf16_lossy(&buf[..len as usize]);
                let pl = path.to_lowercase();
                if main_dir.is_empty() {
                    main_dir = util::parent_dir(&pl).to_string();
                    main_signed = sig::verify_cached(&path).verified();
                    r.main_signed = main_signed;
                    continue;
                }
                if JIT_MODULES.iter().any(|j| pl.ends_with(&format!(r"\{j}"))) {
                    r.jit = true;
                }
                if !std::path::Path::new(&path).exists() {
                    r.deleted_modules.push(util::redact(&path));
                } else if util::user_writable(&pl) && pl.ends_with(".dll") && (main_signed || !util::under(&pl, &main_dir)) && sig::verify_cached(&path).bad() {
                    r.untrusted_modules.push(util::redact(&path));
                }
            }
        }
    }
    // Check whether the main executable's base was unmapped and replaced with private memory (process hollowing).
    if main_base != 0 {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        if unsafe { VirtualQueryEx(h, Some(main_base as *const c_void), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) } != 0 {
            if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE {
                r.hollowed_main = true;
            }
        }
    }
    // Memory regions.
    let mut addr: usize = 0;
    let exec_mask = PAGE_EXECUTE.0 | PAGE_EXECUTE_READ.0 | PAGE_EXECUTE_READWRITE.0 | PAGE_EXECUTE_WRITECOPY.0;
    unsafe {
        loop {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let n = VirtualQueryEx(h, Some(addr as *const c_void), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
            if n == 0 {
                break;
            }
            r.regions += 1;
            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            if mbi.State == MEM_COMMIT && mbi.Protect.0 & exec_mask != 0 {
                let rwx = mbi.Protect.0 & (PAGE_EXECUTE_READWRITE.0 | PAGE_EXECUTE_WRITECOPY.0) != 0;
                if mbi.Type == MEM_PRIVATE {
                    r.private_exec += 1;
                    r.private_exec_kb += size as u64 / 1024;
                    if rwx {
                        r.rwx += 1;
                    }
                    // A PE header (or wiped-header PE remnants) at the start of private executable memory: manually mapped image.
                    let mut head = [0u8; 0x1000];
                    let mut got = 0usize;
                    if ReadProcessMemory(h, base as *const c_void, head.as_mut_ptr() as *mut c_void, head.len().min(size), Some(&mut got)).is_ok() && got >= 0x40 {
                        let slice = &head[..got];
                        let has_mz_pe = &slice[..2] == b"MZ" && {
                            let lf = u32::from_le_bytes([slice[0x3C], slice[0x3D], slice[0x3E], slice[0x3F]]) as usize;
                            lf + 4 <= got && &slice[lf..lf + 4] == b"PE\0\0"
                        };
                        let has_wiped_pe = !has_mz_pe && !r.jit && (
                            slice.windows(38).any(|w| w == b"This program cannot be run in DOS mode")
                            || [b".text\0\0\0".as_slice(), b".rdata\0\0", b".reloc\0\0", b".pdata\0\0"].iter().filter(|tag| slice.windows(8).any(|w| w == **tag)).count() >= 2
                        );
                        if has_mz_pe {
                            r.pe_in_private.push(format!("0x{base:X} ({} KB)", size / 1024));
                        } else if has_wiped_pe {
                            r.pe_in_private.push(format!("0x{base:X} ({} KB, wiped PE header)", size / 1024));
                        }
                    }
                } else if mbi.Type == MEM_MAPPED {
                    r.mapped_exec += 1;
                } else if mbi.Type == MEM_IMAGE && rwx {
                    r.rwx += 1;
                }
            }
            addr = base.saturating_add(size);
            if addr == 0 || size == 0 {
                break;
            }
        }
    }
    // Thread start addresses.
    unsafe {
        let ntq: Option<NtQit> = GetModuleHandleW(windows::core::w!("ntdll.dll")).ok().and_then(|m| GetProcAddress(m, PCSTR(b"NtQueryInformationThread\0".as_ptr()))).map(|f| std::mem::transmute::<_, NtQit>(f));
        if let (Some(ntq), Ok(snap)) = (ntq, CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) {
            let mut te = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
            let mut ok = Thread32First(snap, &mut te).is_ok();
            while ok {
                if te.th32OwnerProcessID == pid {
                    r.threads += 1;
                    if let Ok(th) = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, te.th32ThreadID) {
                        let mut start: usize = 0;
                        let mut len = 0u32;
                        if ntq(th, 9, &mut start as *mut usize as *mut c_void, std::mem::size_of::<usize>() as u32, &mut len) >= 0 && start != 0 && !ranges.iter().any(|(a, b)| start >= *a && start < *b) {
                            r.unbacked_threads.push(format!("TID {} at 0x{start:X}", te.th32ThreadID));
                        }
                        let _ = CloseHandle(th);
                    }
                }
                ok = Thread32Next(snap, &mut te).is_ok();
            }
            let _ = CloseHandle(snap);
        }
        let _ = CloseHandle(h);
    }
    r.ok = true;
    // Signals.
    let jit = r.jit;
    if r.hollowed_main {
        r.signals.push(Signal::new("MEM_HOLLOWED_IMAGE", Family::Memory, 45, "Main executable base is backed by private memory instead of an image mapping (process hollowing)", format!("Image base 0x{main_base:X}")).t("T1055.012"));
    }
    if !r.pe_in_private.is_empty() {
        r.signals.push(Signal::new("MEM_PE_IN_PRIVATE", Family::Memory, if jit { 20 } else { 45 }, "An executable image sits in private memory (manual mapping / hollowing)", r.pe_in_private.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).t("T1055.002"));
    }
    if !r.unbacked_threads.is_empty() {
        r.signals.push(Signal::new("MEM_UNBACKED_THREAD", Family::Memory, if jit { 10 } else { 35 }, format!("{} thread(s) start outside every loaded module", r.unbacked_threads.len()), r.unbacked_threads.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).t("T1055"));
    }
    if r.rwx > 0 && !jit {
        r.signals.push(Signal::new("MEM_RWX_REGIONS", Family::Memory, 15, format!("{} writable + executable region(s)", r.rwx), "An indicator to investigate, not proof of injection".to_string()).t("T1055"));
    }
    if r.private_exec > 0 && !jit && r.pe_in_private.is_empty() {
        r.signals.push(Signal::new("MEM_PRIVATE_EXEC", Family::Memory, 10, format!("{} private executable region(s), {} KB", r.private_exec, r.private_exec_kb), String::new()).t("T1055"));
    }
    if !r.untrusted_modules.is_empty() {
        r.signals.push(Signal::new("MEM_UNTRUSTED_MODULE", Family::Memory, 25, if r.main_signed { "A signed program loads an unsigned DLL from a user folder (side-loading candidate)" } else { "Unsigned DLL from another user folder loaded into the process" }, r.untrusted_modules.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).t("T1574.002"));
    }
    if !r.deleted_modules.is_empty() {
        r.signals.push(Signal::new("MEM_DELETED_MODULE", Family::Memory, 15, "Loaded module no longer exists on disk", r.deleted_modules.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).t("T1070.004"));
    }
    r
}
