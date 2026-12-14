use std::collections::HashMap;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegQueryInfoKeyW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
};

use super::fs::to_wide_null;

const SETTINGS_KEY: &str = r"Software\Rusk Manager";

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn open(write: bool) -> Option<Key> {
    let path = to_wide_null(&format!("{}{}", SETTINGS_KEY, super::instance::instance_suffix()));
    let mut hkey = HKEY::default();
    let access = if write { KEY_READ | KEY_WRITE } else { KEY_READ };
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(path.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            access,
            None,
            &mut hkey,
            None,
        )
    };
    (status == ERROR_SUCCESS).then_some(Key(hkey))
}

pub fn get_all() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(key) = open(false) else { return out };
    unsafe {
        let mut count = 0u32;
        let mut max_name = 0u32;
        let mut max_data = 0u32;
        if RegQueryInfoKeyW(
            key.0,
            PWSTR::null(),
            None,
            None,
            None,
            None,
            None,
            Some(&mut count),
            Some(&mut max_name),
            Some(&mut max_data),
            None,
            None,
        ) != ERROR_SUCCESS
        {
            return out;
        }
        let mut name_buf = vec![0u16; max_name as usize + 1];
        let mut data_buf = vec![0u8; max_data as usize + 2];
        for i in 0..count {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut kind = 0u32;
            if RegEnumValueW(
                key.0,
                i,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            ) != ERROR_SUCCESS
                || kind != REG_SZ.0
            {
                continue;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let wide: Vec<u16> = data_buf[..data_len as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            out.insert(name, String::from_utf16_lossy(&wide));
        }
    }
    out
}

pub fn set(name: &str, value: Option<&str>) -> Result<(), String> {
    let key = open(true).ok_or_else(|| "Cannot open settings key".to_string())?;
    let name_w = to_wide_null(name);
    let status = unsafe {
        match value {
            Some(v) => {
                let data: Vec<u8> = to_wide_null(v).iter().flat_map(|c| c.to_le_bytes()).collect();
                RegSetValueExW(key.0, PCWSTR(name_w.as_ptr()), 0, REG_SZ, Some(&data))
            }
            None => {
                let s = RegDeleteValueW(key.0, PCWSTR(name_w.as_ptr()));
                if s.0 == 2 { ERROR_SUCCESS } else { s }
            }
        }
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("Registry write failed for {}: {}", name, status.0))
    }
}
