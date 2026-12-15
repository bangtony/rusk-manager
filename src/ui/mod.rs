mod anim;
mod app;
mod assets;
mod graph;
mod icons;
mod pages;
mod perf;
mod prefs;
mod processes;
mod security;
mod settings;
mod style;
mod table;
mod update;
mod updates_ui;
mod text_input;

use std::cell::RefCell;

use futures::channel::mpsc::{unbounded, UnboundedSender};
use futures::StreamExt;
use gpui::{px, size, App, AppContext, Bounds, TitlebarOptions, Window, WindowBackgroundAppearance, WindowBounds, WindowOptions};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, FindWindowExW, RegisterClassExW, SendMessageTimeoutW, ASFW_ANY, HWND_MESSAGE, SMTO_ABORTIFHUNG,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_USER, WNDCLASSEXW,
};

use crate::win32::fs::to_wide_null;
use app::Rusk;

const WM_ACTIVATE_APP: u32 = WM_USER + 0x52;
const WM_SHOW_MENU: u32 = WM_USER + 0x53;

struct MenuRequest {
    hwnd: isize,
    items: Vec<crate::win32::menu::Item>,
    reply: futures::channel::oneshot::Sender<Option<u32>>,
}

type SamplerStart = (std::sync::Arc<std::sync::atomic::AtomicU64>, futures::channel::mpsc::UnboundedReceiver<crate::win32::sys::Msg>);

thread_local! {
    static SAMPLER: RefCell<Option<SamplerStart>> = const { RefCell::new(None) };
}

/// Starts the sampler thread right away, so the first snapshot is ready about when the window is.
fn start_sampler() {
    let interval = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(prefs::interval_ms()));
    let (tx, rx) = futures::channel::mpsc::unbounded();
    crate::win32::sys::start(interval.clone(), tx);
    SAMPLER.with(|s| *s.borrow_mut() = Some((interval, rx)));
}

pub(crate) fn take_sampler() -> SamplerStart {
    SAMPLER.with(|s| s.borrow_mut().take()).unwrap_or_else(|| {
        start_sampler();
        SAMPLER.with(|s| s.borrow_mut().take()).expect("sampler")
    })
}

thread_local! {
    /// 0 = show the window, 1 = show it on Security > Detections (a notification was clicked).
    static ACTIVATE: RefCell<Option<UnboundedSender<u8>>> = const { RefCell::new(None) };
    static HOST: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    static MENU: RefCell<Option<MenuRequest>> = const { RefCell::new(None) };
}

/// Shows a native popup menu at the cursor. TrackPopupMenu runs its own message loop, so it is
/// started from the host window's message (outside any GPUI callback); the choice comes back
/// through the returned channel.
pub(crate) fn popup_menu(hwnd: isize, items: Vec<crate::win32::menu::Item>) -> futures::channel::oneshot::Receiver<Option<u32>> {
    use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
    let (reply, rx) = futures::channel::oneshot::channel();
    MENU.with(|m| *m.borrow_mut() = Some(MenuRequest { hwnd, items, reply }));
    let host = HOST.with(|h| h.get());
    unsafe {
        let _ = PostMessageW(HWND(host as *mut _), WM_SHOW_MENU, WPARAM(0), LPARAM(0));
    }
    rx
}

fn host_class() -> Vec<u16> {
    to_wide_null(&format!("RuskManagerHost{}", crate::win32::instance::instance_suffix()))
}

/// Task Manager is single-instance: a second launch brings the running window to the front.
fn activate_running(code: usize) -> bool {
    let class = host_class();
    unsafe {
        let Ok(host) = FindWindowExW(HWND_MESSAGE, HWND::default(), PCWSTR(class.as_ptr()), PCWSTR::null()) else { return false };
        if host.0.is_null() {
            return false;
        }
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        let mut result = 0usize;
        SendMessageTimeoutW(host, WM_ACTIVATE_APP, WPARAM(code), LPARAM(0), SMTO_ABORTIFHUNG, 3000, Some(&mut result)).0 != 0
    }
}

unsafe extern "system" fn host_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_SHOW_MENU {
        if let Some(req) = MENU.with(|m| m.borrow_mut().take()) {
            let chosen = crate::win32::menu::track(req.hwnd, &req.items);
            let _ = req.reply.send(chosen);
        }
        return LRESULT(0);
    }
    if msg == WM_ACTIVATE_APP {
        ACTIVATE.with(|a| {
            if let Some(tx) = a.borrow().as_ref() {
                let _ = tx.unbounded_send(wparam.0 as u8);
            }
        });
        return LRESULT(1);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn create_host() {
    let class = host_class();
    unsafe {
        let instance = GetModuleHandleW(None).unwrap_or_default();
        let wc = WNDCLASSEXW { cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32, lpfnWndProc: Some(host_proc), hInstance: instance.into(), lpszClassName: PCWSTR(class.as_ptr()), ..Default::default() };
        RegisterClassExW(&wc);
        if let Ok(h) = CreateWindowExW(WINDOW_EX_STYLE(0), PCWSTR(class.as_ptr()), PCWSTR::null(), WINDOW_STYLE(0), 0, 0, 0, 0, HWND_MESSAGE, None, instance, None) {
            HOST.with(|c| c.set(h.0 as isize));
        }
    }
}

fn hwnd_of(window: &Window) -> isize {
    match HasWindowHandle::window_handle(window).map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
        _ => 0,
    }
}

/// What lives as long as the process (also with the window closed): the security engine,
/// the sampler's latest data, and the open view (if any).
#[derive(Default)]
pub(crate) struct Hub {
    pub av: Option<crate::av::engine::Handle>,
    pub view: Option<gpui::WeakEntity<Rusk>>,
    pub statics: Option<std::sync::Arc<crate::win32::sys::Statics>>,
    pub snap: Option<std::sync::Arc<crate::win32::sys::Snapshot>>,
    pub interval: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
}

thread_local! {
    pub(crate) static HUB: RefCell<Hub> = RefCell::new(Hub::default());
}

/// Keep running in the background when the window is closed (and start with Windows): on
/// while Rusk Manager replaces Task Manager, or with the "backgroundProtection" setting.
pub(crate) fn background_allowed() -> bool {
    crate::win32::integration::replace_enabled() || prefs::raw("backgroundProtection").as_deref() == Some("1")
}

/// Window closed: lowest CPU / I/O / memory priority for the whole process, EcoQoS (efficiency
/// cores, no turbo), no rendering, lighter sampling. Games never wait on Rusk Manager.
fn enter_background() {
    use windows::Win32::System::Threading::{GetCurrentProcess, SetPriorityClass, SetProcessInformation, ProcessPowerThrottling, PROCESS_MODE_BACKGROUND_BEGIN, PROCESS_POWER_THROTTLING_STATE};
    crate::win32::sys::UI_VISIBLE.store(false, std::sync::atomic::Ordering::Relaxed);
    unsafe {
        let _ = SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);
        let s = PROCESS_POWER_THROTTLING_STATE { Version: 1, ControlMask: 1, StateMask: 1 };
        let _ = SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &s as *const _ as *const core::ffi::c_void, std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32);
    }
    crate::win32::instance::trace("background mode");
}

fn leave_background() {
    use windows::Win32::System::Threading::{GetCurrentProcess, SetPriorityClass, SetProcessInformation, ProcessPowerThrottling, PROCESS_MODE_BACKGROUND_END, PROCESS_POWER_THROTTLING_STATE};
    crate::win32::sys::UI_VISIBLE.store(true, std::sync::atomic::Ordering::Relaxed);
    unsafe {
        let _ = SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_END);
        let s = PROCESS_POWER_THROTTLING_STATE { Version: 1, ControlMask: 1, StateMask: 0 };
        let _ = SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &s as *const _ as *const core::ffi::c_void, std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32);
    }
}

/// Security > Detections (a threat notification was clicked).
fn show_security(cx: &mut App) {
    if let Some(v) = HUB.with(|h| h.borrow().view.clone()) {
        let _ = v.update(cx, |this, cx| {
            this.sec_tab = security::SecTab::Detections;
            this.set_page(app::Page::Security, cx);
            cx.notify();
        });
    }
}

fn open_window(cx: &mut App) {
    leave_background();
    cx.defer(update::offer_pending);
    let bounds = Bounds::centered(None, size(px(1120.), px(730.)), cx);
    let maximized = prefs::raw("windowMaximized").as_deref() == Some("1");
    let options = WindowOptions {
        window_bounds: Some(if maximized { WindowBounds::Maximized(bounds) } else { WindowBounds::Windowed(bounds) }),
        titlebar: Some(TitlebarOptions { title: Some("Rusk Manager".into()), appears_transparent: true, traffic_light_position: None }),
        window_min_size: Some(size(px(560.), px(420.))),
        window_background: WindowBackgroundAppearance::Opaque,
        focus: true,
        show: true,
        ..Default::default()
    };
    cx.open_window(options, |window, cx| {
            crate::win32::instance::trace("window-created");
            let hwnd = hwnd_of(window);
            crate::win32::mica::apply_win11_effects(hwnd, !style::is_light());
            let view = cx.new(|cx| Rusk::new(hwnd, window, cx));
            HUB.with(|h| h.borrow_mut().view = Some(view.downgrade()));
            window.on_window_should_close(cx, {
                let view = view.clone();
                move |window, cx| {
                    let maximized = window.is_maximized();
                    view.update(cx, |this, _| this.flush());
                    prefs::set_raw("windowMaximized", if maximized { "1" } else { "0" });
                    true
                }
            });
            view
        })
        .detach();
    cx.activate(true);
}

pub fn run() {
    // `--replace-taskmgr on|off`: the elevated helper of Settings > Replace Task Manager.
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--replace-taskmgr") {
        let on = args.get(i + 1).map(|v| v == "on").unwrap_or(true);
        std::process::exit(crate::win32::integration::run_cli(on));
    }
    // `--av-…`: narrow elevated actions of the security engine (remove an autostart value,
    // disable a service / task, quarantine a file).
    if let Some(code) = crate::av::elevate::cli(&args) {
        std::process::exit(code);
    }
    // `--test-toast`: one example threat notification (with a program's icon), then exit.
    if args.iter().any(|a| a == "--test-toast") {
        crate::win32::toast::register();
        let notepad = format!(r"{}\System32\notepad.exe", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        let body = format!("PID 1234 · score 65 · high confidence\nTest notification from Rusk Manager\n{notepad}");
        crate::win32::toast::show_with_icon("High threat: notepad.exe (test)", &body, &notepad);
        std::thread::sleep(std::time::Duration::from_secs(3));
        std::process::exit(0);
    }
    // Restarted by an update: let the old process exit first (it still owns the host window).
    crate::win32::update::wait_for_previous();
    // Notification clicks: rusk-manager:security → Security > Detections, rusk-manager:open → the window.
    let open_security = args.iter().any(|a| a == "--open-security") && !args.iter().any(|a| a.starts_with("rusk-manager:open"));
    if activate_running(usize::from(open_security)) {
        return;
    }
    crate::win32::instance::trace("forward-checked");
    let background = args.iter().any(|a| a == "--background");
    if background {
        crate::win32::sys::UI_VISIBLE.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    crate::win32::integration::sync_autostart();
    start_sampler();
    gpui_platform::application().with_assets(assets::Assets).run(move |cx: &mut App| {
        crate::win32::instance::trace("gpui-ready");
        style::load_accent();
        style::set_light(style::resolve(prefs::raw("theme").as_deref()));
        // Native popup menus (context menus) follow the app theme, like Task Manager's.
        crate::win32::mica::set_menu_theme(!style::is_light());
        cx.set_text_rendering_mode(gpui::TextRenderingMode::PlatformDefault);
        // Closing the last window doesn't end the process by itself: on_window_closed decides
        // (background protection keeps running, otherwise it quits).
        cx.set_quit_mode(gpui::QuitMode::Explicit);
        text_input::bind_keys(cx);
        update::init(cx);
        let (tx, mut rx) = unbounded::<u8>();
        ACTIVATE.with(|a| *a.borrow_mut() = Some(tx));
        create_host();
        // Security engine: lives with the process, not with the window.
        let (ping_tx, mut ping_rx) = unbounded::<()>();
        let av = crate::av::engine::start(ping_tx, processes::load_not_virus().into_iter().collect(), prefs::raw("ransomWatch").as_deref() != Some("0"));
        av.send(crate::av::engine::Request::Protection { notify: settings::flag("notifyThreats"), auto_quarantine: settings::flag("autoQuarantine") });
        std::thread::spawn(crate::win32::toast::register);
        // Sampler: the first snapshot is usually ready about now (fast first process list).
        let (interval, mut srx) = take_sampler();
        HUB.with(|h| {
            let mut h = h.borrow_mut();
            h.av = Some(av.clone());
            h.interval = Some(interval);
        });
        let mut early = Vec::new();
        if !background {
            for _ in 0..20 {
                while let Ok(Some(m)) = srx.try_next() {
                    early.push(m);
                }
                if early.iter().any(|m| matches!(m, crate::win32::sys::Msg::Snapshot(_))) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        let deliver = move |m: crate::win32::sys::Msg, av: &crate::av::engine::Handle, cx: &mut App| {
            match &m {
                crate::win32::sys::Msg::Snapshot(s) => {
                    av.send(crate::av::engine::Request::Snapshot(s.clone()));
                    HUB.with(|h| h.borrow_mut().snap = Some(s.clone()));
                }
                crate::win32::sys::Msg::Statics(s) => HUB.with(|h| h.borrow_mut().statics = Some(s.clone())),
            }
            if let Some(v) = HUB.with(|h| h.borrow().view.clone()) {
                let _ = v.update(cx, |this, cx| this.on_msg(m, cx));
            }
        };
        for m in early {
            deliver(m, &av, cx);
        }
        let av2 = av.clone();
        cx.spawn(async move |cx| {
            while let Some(m) = srx.next().await {
                cx.update(|cx| deliver(m, &av2, cx));
            }
        })
        .detach();
        cx.spawn(async move |cx| {
            while ping_rx.next().await.is_some() {
                while let Ok(Some(())) = ping_rx.try_next() {}
                // Threat notifications (also with the window closed).
                let notices = HUB.with(|h| h.borrow().av.as_ref().map(|a| std::mem::take(&mut a.shared.lock().notices)).unwrap_or_default());
                for (title, body, image) in notices {
                    crate::win32::toast::show_with_icon(&title, &body, &image);
                }
                let _ = cx.update(|cx| {
                    if let Some(v) = HUB.with(|h| h.borrow().view.clone()) {
                        let _ = v.update(cx, |this, cx| this.on_av(cx));
                    }
                });
                cx.background_executor().timer(std::time::Duration::from_millis(150)).await;
            }
        })
        .detach();
        cx.on_window_closed(|cx, _| {
            // The closing window may still be listed during this callback: decide right after.
            crate::win32::instance::trace(&format!("window closed, {} left", cx.windows().len()));
            cx.defer(|cx| {
                crate::win32::instance::trace(&format!("deferred: {} windows", cx.windows().len()));
                if cx.windows().is_empty() {
                    HUB.with(|h| h.borrow_mut().view = None);
                    if background_allowed() {
                        enter_background();
                    } else {
                        cx.quit();
                    }
                }
            });
        })
        .detach();
        if background {
            enter_background();
        } else {
            open_window(cx);
            if open_security {
                show_security(cx);
            }
        }
        update::startup(cx);
        // A second launch (Ctrl+Shift+Esc, shortcut) shows the window of this process.
        cx.spawn(async move |cx| {
            while let Some(code) = rx.next().await {
                let _ = cx.update(|cx| {
                    if let Some(w) = cx.windows().into_iter().next() {
                        let _ = w.update(cx, |_, window, _| window.activate_window());
                    } else {
                        open_window(cx);
                    }
                    if code == 1 {
                        show_security(cx);
                    }
                });
            }
        })
        .detach();
    });
}
