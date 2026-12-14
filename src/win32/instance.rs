//! Test instances (`RUSK_INSTANCE=<alphanumeric>`): own settings key and host window, so tests on a
//! hidden desktop never touch the user's real Rusk Manager.

pub(crate) fn instance_suffix() -> String {
    std::env::var("RUSK_INSTANCE")
        .ok()
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(|s| format!("_{s}"))
        .or_else(|| super::update::test_mode().then(|| "_testupdate".to_string()))
        .unwrap_or_default()
}

/// Startup trace (`RUSK_TRACE=<file>`): appends `<ms since process creation> <label>`.
pub fn trace(label: &str) {
    use std::sync::OnceLock;
    static PATH: OnceLock<Option<String>> = OnceLock::new();
    let Some(path) = PATH.get_or_init(|| std::env::var("RUSK_TRACE").ok().filter(|p| !p.is_empty())) else { return };
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let ft = |f: FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
    let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    let now = unsafe {
        let _ = GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u);
        GetSystemTimePreciseAsFileTime()
    };
    let ms = (ft(now).saturating_sub(ft(c))) as f64 / 10_000.0;
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{ms:8.1} {label}");
    }
}
