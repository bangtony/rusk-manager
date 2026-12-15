//! Windows toast notifications without a tray icon (WinRT ToastNotificationManager). An
//! unpackaged app shows toasts under an AppUserModelID registered in
//! `HKCU\Software\Classes\AppUserModelId\<id>` (display name + icon). Clicking a toast opens
//! the `rusk-manager:` protocol, which starts / activates Rusk Manager on Security > Detections.

use windows::core::{h, HSTRING, PCWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ};

use super::fs::to_wide_null;

pub const AUMID: &str = "RuskManager.Protection";

fn set(path: &str, name: Option<&str>, value: &str) {
    let key = to_wide_null(path);
    let mut h = HKEY::default();
    unsafe {
        if RegCreateKeyExW(HKEY_CURRENT_USER, PCWSTR(key.as_ptr()), 0, PCWSTR::null(), REG_OPTION_NON_VOLATILE, KEY_WRITE, None, &mut h, None) != ERROR_SUCCESS {
            return;
        }
        let n = name.map(to_wide_null);
        let v = to_wide_null(value);
        let bytes = std::slice::from_raw_parts(v.as_ptr() as *const u8, v.len() * 2);
        let _ = RegSetValueExW(h, n.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr())), 0, REG_SZ, Some(bytes));
        let _ = RegCloseKey(h);
    }
}

/// Registers the notification identity and the click protocol (per user, idempotent).
pub fn register() {
    if !super::instance::instance_suffix().is_empty() {
        return;
    }
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let icon = crate::av::util::data_dir().join("toast-icon.png");
    if !icon.exists() {
        let _ = std::fs::write(&icon, include_bytes!("../../icons/icon.png"));
    }
    let base = format!(r"Software\Classes\AppUserModelId\{AUMID}");
    set(&base, Some("DisplayName"), "Rusk Manager");
    set(&base, Some("IconUri"), &icon.to_string_lossy());
    set(r"Software\Classes\rusk-manager", None, "URL:Rusk Manager");
    set(r"Software\Classes\rusk-manager", Some("URL Protocol"), "");
    set(r"Software\Classes\rusk-manager\shell\open\command", None, &format!("\"{exe}\" --open-security \"%1\""));
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// Shows a toast (on its own thread). Test instances only log it, unless RUSK_TOAST_TEST is set.
pub fn show(title: &str, body: &str) {
    show_with_icon(title, body, "");
}

/// The program's own icon as a PNG for the toast (cached per exe path).
fn icon_png(image: &str) -> Option<String> {
    if image.is_empty() || !std::path::Path::new(image).exists() {
        return None;
    }
    let dir = crate::av::util::data_dir().join("toast-icons");
    let _ = std::fs::create_dir_all(&dir);
    let name = image.to_lowercase().bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    let file = dir.join(format!("{name:016x}.png"));
    if !file.exists() {
        let png = super::icons::get_icon_png(image, false, super::icons::IconSize::Jumbo, 0).or_else(|| super::icons::get_icon_png(image, false, super::icons::IconSize::Large, 0))?;
        std::fs::write(&file, png).ok()?;
    }
    Some(file.to_string_lossy().to_string())
}

/// A threat toast with the process's own icon (`image`: its exe path; empty = no image).
pub fn show_with_icon(title: &str, body: &str, image: &str) {
    super::instance::trace(&format!("toast: {title} | {}", body.replace('\n', " / ")));
    if !super::instance::instance_suffix().is_empty() && std::env::var_os("RUSK_TOAST_TEST").is_none() {
        return;
    }
    let lines: Vec<String> = body.lines().filter(|l| !l.trim().is_empty()).map(esc).collect();
    let xml = format!(
        r#"<toast activationType="protocol" launch="rusk-manager:security" scenario="reminder"><visual><binding template="ToastGeneric">{}<text>{}</text>{}</binding></visual><actions><action content="Open Rusk Manager" activationType="protocol" arguments="rusk-manager:security"/><action content="Dismiss" activationType="system" arguments="dismiss"/></actions><audio src="ms-winsoundevent:Notification.Default"/></toast>"#,
        icon_png(image).map(|p| format!(r#"<image placement="appLogoOverride" src="file:///{}"/>"#, esc(&p.replace('\\', "/")))).unwrap_or_default(),
        esc(title),
        lines.iter().take(4).map(|l| format!("<text>{l}</text>")).collect::<String>()
    );
    std::thread::spawn(move || unsafe {
        use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
        let r: windows::core::Result<()> = (|| {
            let doc = windows::Data::Xml::Dom::XmlDocument::new()?;
            doc.LoadXml(&HSTRING::from(xml.as_str()))?;
            let toast = windows::UI::Notifications::ToastNotification::CreateToastNotification(&doc)?;
            let notifier = windows::UI::Notifications::ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?;
            notifier.Show(&toast)
        })();
        if let Err(e) = r {
            super::instance::trace(&format!("toast failed: {}", e.message()));
        }
        let _ = h!("");
    });
}

/// "Update available" while running in the background (click: open Rusk Manager).
pub fn show_update(version: &str, current: &str) {
    super::instance::trace(&format!("toast: update {version}"));
    if !super::instance::instance_suffix().is_empty() && std::env::var_os("RUSK_TOAST_TEST").is_none() {
        return;
    }
    let xml = format!(
        r#"<toast activationType="protocol" launch="rusk-manager:open"><visual><binding template="ToastGeneric"><text>Rusk Manager {} is available</text><text>You have {}. Open Rusk Manager to install the update.</text></binding></visual><actions><action content="Open Rusk Manager" activationType="protocol" arguments="rusk-manager:open"/></actions></toast>"#,
        esc(version),
        esc(current)
    );
    show_xml(xml);
}

fn show_xml(xml: String) {
    std::thread::spawn(move || unsafe {
        use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
        let r: windows::core::Result<()> = (|| {
            let doc = windows::Data::Xml::Dom::XmlDocument::new()?;
            doc.LoadXml(&HSTRING::from(xml.as_str()))?;
            let toast = windows::UI::Notifications::ToastNotification::CreateToastNotification(&doc)?;
            windows::UI::Notifications::ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)
        })();
        if let Err(e) = r {
            super::instance::trace(&format!("toast failed: {}", e.message()));
        }
    });
}
