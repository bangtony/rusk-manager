//! Extra per-process / per-file facts the rules need: version resource fields
//! (OriginalFilename, ProductName), and the command line (NtQueryInformationProcess class 60,
//! PROCESS_QUERY_LIMITED_INFORMATION is enough on Windows 8.1+).

use std::ffi::c_void;

use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::win32::fs::{from_wide, to_wide_null};

#[derive(Clone, Debug, Default)]
pub struct VersionInfo {
    pub original: String,
    pub product: String,
    pub company: String,
    pub description: String,
    pub internal: String,
}

pub fn version_info(path: &str) -> VersionInfo {
    let wide = to_wide_null(path);
    let mut out = VersionInfo::default();
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None);
        if size == 0 {
            return out;
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, size, data.as_mut_ptr() as *mut c_void).is_err() {
            return out;
        }
        let mut langs: Vec<(u16, u16)> = Vec::new();
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let key = to_wide_null(r"\VarFileInfo\Translation");
        if VerQueryValueW(data.as_ptr() as *const c_void, PCWSTR(key.as_ptr()), &mut ptr, &mut len).as_bool() && !ptr.is_null() {
            let n = len as usize / 4;
            let pairs = std::slice::from_raw_parts(ptr as *const u16, n * 2);
            for i in 0..n {
                langs.push((pairs[i * 2], pairs[i * 2 + 1]));
            }
        }
        langs.extend([(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]);
        let query = |name: &str| -> String {
            for (lang, cp) in &langs {
                let key = to_wide_null(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{name}"));
                let mut p: *mut c_void = std::ptr::null_mut();
                let mut l = 0u32;
                if VerQueryValueW(data.as_ptr() as *const c_void, PCWSTR(key.as_ptr()), &mut p, &mut l).as_bool() && !p.is_null() && l > 1 {
                    let s = std::slice::from_raw_parts(p as *const u16, l as usize);
                    let s = from_wide(s).trim().to_string();
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
            String::new()
        };
        out.original = query("OriginalFilename");
        out.product = query("ProductName");
        out.company = query("CompanyName");
        out.description = query("FileDescription");
        out.internal = query("InternalName");
    }
    out
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum: u16,
    buffer: *const u16,
}

type NtQip = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

fn nt_query() -> Option<NtQip> {
    unsafe {
        let ntdll = GetModuleHandleW(windows::core::w!("ntdll.dll")).ok()?;
        let f = GetProcAddress(ntdll, PCSTR(b"NtQueryInformationProcess\0".as_ptr()))?;
        Some(std::mem::transmute::<_, NtQip>(f))
    }
}

/// The process's command line, or None when it can't be read (protected process, exited).
pub fn command_line(pid: u32) -> Option<String> {
    let f = nt_query()?;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u8; 8192];
        let mut len = 0u32;
        let mut status = f(h, 60, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut len);
        if status < 0 && len as usize > buf.len() && len < 1 << 20 {
            buf = vec![0u8; len as usize];
            status = f(h, 60, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut len);
        }
        let _ = CloseHandle(h);
        if status < 0 {
            return None;
        }
        let us = &*(buf.as_ptr() as *const UnicodeString);
        if us.buffer.is_null() || us.length == 0 {
            return Some(String::new());
        }
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + buf.len();
        let str_start = us.buffer as usize;
        let str_len = us.length as usize;
        if str_start < buf_start || str_start.saturating_add(str_len) > buf_end || str_start % 2 != 0 {
            return None;
        }
        let s = std::slice::from_raw_parts(us.buffer, str_len / 2);
        Some(String::from_utf16_lossy(s))
    }
}
