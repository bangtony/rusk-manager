//! Update state shared by all windows (a GPUI global): Options → Updates, and the update prompt
//! shown once per launch when GitHub has a newer release (Later = ask again after 5 hours,
//! Cancel = not for a day; setting `updateSnoozeUntil`, ms since the Unix epoch).

use futures::channel::mpsc::unbounded;
use futures::StreamExt;
use gpui::{App, Global};

use super::app::Rusk;
use crate::win32::update::{self as up, Release};

pub const LATER_MS: u64 = 5 * 60 * 60 * 1000;
pub const CANCEL_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Clone)]
pub enum State {
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Downloading { version: String, pct: u32 },
    Installing { version: String },
    Failed(String),
}

pub struct Updater {
    pub state: State,
}

impl Global for Updater {}

pub fn init(cx: &mut App) {
    cx.set_global(Updater { state: State::Idle });
}

pub fn state(cx: &App) -> State {
    cx.try_global::<Updater>().map(|u| u.state.clone()).unwrap_or(State::Idle)
}

fn set(cx: &mut App, state: State) {
    if cx.has_global::<Updater>() {
        cx.global_mut::<Updater>().state = state;
    }
}

pub fn busy(state: &State) -> bool {
    matches!(state, State::Checking | State::Downloading { .. } | State::Installing { .. })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Don't offer the update again for `ms`.
pub fn snooze(ms: u64) {
    super::prefs::set_raw("updateSnoozeUntil", &(now_ms() + ms).to_string());
}

/// A moment after start: clean up after the last update, then look for a new release (unless
/// snoozed) — and again every 6 hours, since background protection keeps the process running
/// for days. Test instances only check with `RUSK_UPDATE_TEST`.
pub fn startup(cx: &mut App) {
    cx.spawn(async move |cx| {
        cx.background_executor().timer(std::time::Duration::from_millis(2500)).await;
        cx.background_executor().spawn(async { up::cleanup_old() }).await;
        let test = !crate::win32::instance::instance_suffix().is_empty();
        let looping = up::test_mode();
        if test && !looping && std::env::var_os("RUSK_UPDATE_TEST").is_none() {
            return;
        }
        loop {
            let until = super::prefs::raw("updateSnoozeUntil").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            if until <= now_ms() || looping {
                let _ = cx.update(|cx| check(cx, false));
            }
            cx.background_executor().timer(std::time::Duration::from_secs(6 * 60 * 60)).await;
        }
    })
    .detach();
}

/// Looks for a newer release. `manual` (Options) reports "up to date" and errors; the automatic
/// check stays silent unless there is an update, which it offers in a dialog.
pub fn check(cx: &mut App, manual: bool) {
    if busy(&state(cx)) {
        return;
    }
    if manual {
        set(cx, State::Checking);
    }
    let task = cx.background_executor().spawn(async { up::check() });
    cx.spawn(async move |cx| {
        let result = task.await;
        let _ = cx.update(|cx| match result {
            Ok(Some(release)) => {
                set(cx, State::Available(release));
                if !manual {
                    prompt(cx);
                }
            }
            Ok(None) => set(cx, if manual { State::UpToDate } else { State::Idle }),
            Err(e) => set(cx, if manual { State::Failed(e) } else { State::Idle }),
        });
    })
    .detach();
}

fn rusk_windows(cx: &App) -> Vec<gpui::WindowHandle<Rusk>> {
    let mut list: Vec<_> = cx.active_window().and_then(|w| w.downcast::<Rusk>()).into_iter().collect();
    list.extend(cx.windows().iter().filter_map(|w| w.downcast::<Rusk>()));
    list
}

/// The update prompt in the window; with the window closed (background protection) a Windows
/// notification instead, and the prompt appears when the window is opened.
fn prompt(cx: &mut App) {
    let windows = rusk_windows(cx);
    if windows.is_empty() {
        if let State::Available(r) = state(cx) {
            crate::win32::toast::show_update(&r.version, up::current_version());
        }
        return;
    }
    for handle in windows {
        if handle.update(cx, |this, window, cx| this.open_update_dialog(window, cx)).unwrap_or(false) {
            return;
        }
    }
}

/// A window was opened: offer an update found while it was closed (unless snoozed).
pub fn offer_pending(cx: &mut App) {
    let until = super::prefs::raw("updateSnoozeUntil").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    if matches!(state(cx), State::Available(_)) && until <= now_ms() {
        prompt(cx);
    }
}

enum Msg {
    Progress(u32),
    Done(Result<(), String>),
}

/// Downloads and installs the available release, then restarts Rusk Manager (in the same mode).
pub fn install(cx: &mut App) {
    let State::Available(release) = state(cx) else { return };
    let version = release.version.clone();
    set(cx, State::Downloading { version: version.clone(), pct: 0 });
    let (tx, mut rx) = unbounded::<Msg>();
    cx.background_executor()
        .spawn(async move {
            let mut last = u32::MAX;
            let result = up::download(&release, |f| {
                let pct = (f * 100.0).floor() as u32;
                if pct != last {
                    last = pct;
                    let _ = tx.unbounded_send(Msg::Progress(pct));
                }
            })
            .and_then(|_| up::install(&release));
            let _ = tx.unbounded_send(Msg::Done(result));
        })
        .detach();
    cx.spawn(async move |cx| {
        while let Some(msg) = rx.next().await {
            let version = version.clone();
            let _ = cx.update(|cx| match msg {
                Msg::Progress(pct) => set(cx, State::Downloading { version, pct }),
                Msg::Done(Ok(())) => {
                    set(cx, State::Installing { version });
                    match up::relaunch(cx.windows().is_empty()) {
                        Ok(()) => cx.quit(),
                        Err(e) => set(cx, State::Failed(format!("Installed, but could not restart: {e}"))),
                    }
                }
                Msg::Done(Err(e)) => set(cx, State::Failed(e)),
            });
        }
    })
    .detach();
}
