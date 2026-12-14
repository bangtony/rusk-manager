//! Settings in `HKCU\Software\Rusk Manager` (thread-local cache over the registry).

use std::cell::RefCell;
use std::collections::HashMap;

thread_local! {
    static CACHE: RefCell<Option<HashMap<String, String>>> = const { RefCell::new(None) };
}

pub fn raw(key: &str) -> Option<String> {
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        let map = c.get_or_insert_with(crate::win32::settings::get_all);
        map.get(key).cloned()
    })
}

pub fn set_raw(key: &str, value: &str) {
    CACHE.with(|c| {
        if let Some(map) = c.borrow_mut().as_mut() {
            map.insert(key.to_string(), value.to_string());
        }
    });
    let _ = crate::win32::settings::set(key, Some(value));
}

/// Real time update speed: High 0.5 s, Normal 1 s (default), Low 4 s, Paused 0.
pub fn interval_ms() -> u64 {
    raw("updateSpeed").and_then(|v| v.parse().ok()).unwrap_or(1000)
}

fn today() -> String {
    let st = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay)
}

/// App history: title -> (CPU time in 100 ns, icon path), and the day tracking started.
pub fn app_history() -> (HashMap<String, (u64, String)>, String) {
    let mut map = HashMap::new();
    if let Some(v) = raw("appHistory").and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) {
        if let Some(obj) = v.as_object() {
            for (k, e) in obj {
                let cpu = e.get(0).and_then(|x| x.as_u64()).unwrap_or(0);
                let path = e.get(1).and_then(|x| x.as_str()).unwrap_or_default().to_string();
                map.insert(k.clone(), (cpu, path));
            }
        }
    }
    let since = raw("appHistorySince").unwrap_or_else(|| {
        let d = today();
        set_raw("appHistorySince", &d);
        d
    });
    (map, since)
}

pub fn save_app_history(map: &HashMap<String, (u64, String)>, since: &str) {
    let obj: serde_json::Map<String, serde_json::Value> = map.iter().map(|(k, (cpu, path))| (k.clone(), serde_json::json!([cpu, path]))).collect();
    set_raw("appHistory", &serde_json::Value::Object(obj).to_string());
    set_raw("appHistorySince", since);
}

pub fn reset_app_history() -> String {
    let d = today();
    set_raw("appHistory", "{}");
    set_raw("appHistorySince", &d);
    d
}
