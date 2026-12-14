//! Updates UI, the same as File Rexplorer's: Settings > Updates card (Check for updates /
//! Install / progress, version) and the "Update available" prompt (Install / Later / Cancel).

use std::time::Duration;

use gpui::{div, prelude::*, px, Animation, AnimationExt, AnyElement, Context, MouseButton, Window};

use super::app::Rusk;
use super::style::{self, c};
use super::update::{self, State};

pub fn dialog_button(id: &'static str, label: impl Into<gpui::SharedString>, accent: Option<gpui::Rgba>, enabled: bool) -> gpui::Stateful<gpui::Div> {
    let el = div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .min_w(px(80.))
        .h(px(32.))
        .px(px(12.))
        .rounded(px(4.))
        .border_1()
        .text_size(px(14.))
        .child(label.into());
    match (accent, enabled) {
        (Some(a), _) => el.bg(a).border_color(a).text_color(c(0x000000)).hover(move |s| s.opacity(0.9)).active(|s| s.opacity(0.8)),
        (None, true) => el.bg(c(0x373737)).border_color(c(0x3a3a3a)).text_color(c(style::TEXT)).hover(|s| s.bg(c(0x3c3c3c))),
        (None, false) => el.bg(c(0x2d2d2d)).border_color(c(0x3a3a3a)).text_color(c(0x7a7a7a)),
    }
}

impl Rusk {
    /// Shows the "Update available" prompt (from the startup check).
    pub(super) fn open_update_dialog(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.update_dialog {
            return false;
        }
        self.update_dialog = true;
        self.update_dialog_gen += 1;
        cx.notify();
        true
    }

    fn update_later(&mut self, cx: &mut Context<Self>) {
        if update::busy(&update::state(cx)) {
            return;
        }
        update::snooze(update::LATER_MS);
        self.update_dialog = false;
        cx.notify();
    }

    /// WinUI ProgressBar: 1 px track with a 3 px rounded accent fill.
    fn progress_bar(&self, pct: u32, width: Option<f32>) -> gpui::Div {
        let k = pct.min(100) as f32 / 100.0;
        let bar = div().relative().h(px(3.)).flex().items_center();
        let bar = match width {
            Some(w) => bar.w(px(w)).flex_none(),
            None => bar.w_full(),
        };
        bar.child(div().w_full().h(px(1.)).bg(c(0x8a8a8a))).child(div().absolute().top_0().left_0().h(px(3.)).w(gpui::relative(k)).rounded(px(1.5)).bg(style::accent_light()))
    }

    fn update_progress(&self, pct: u32) -> AnyElement {
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(10.))
            .child(self.progress_bar(pct, Some(120.)))
            .child(div().w(px(34.)).text_size(px(13.)).text_color(c(0xcfcfcf)).child(format!("{pct}%")))
            .into_any_element()
    }

    /// Settings > Updates: status text and its control.
    pub(super) fn update_card(&mut self, cx: &mut Context<Self>) -> (String, AnyElement) {
        let accent = style::accent_light();
        let check = |label: &'static str, enabled: bool, cx: &mut Context<Self>| {
            dialog_button("set-update", label, None, enabled)
                .flex_none()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .when(enabled, |el| el.on_click(cx.listener(|_, _, _, cx| update::check(cx, true))))
                .into_any_element()
        };
        match update::state(cx) {
            State::Idle => ("Get the latest version from GitHub".into(), check("Check for updates", true, cx)),
            State::Checking => ("Checking for updates…".into(), check("Check for updates", false, cx)),
            State::UpToDate => ("You're up to date".into(), check("Check for updates", true, cx)),
            State::Failed(e) => (e, check("Check for updates", true, cx)),
            State::Available(r) => (
                format!("Version {} is available", r.version),
                dialog_button("set-update", "Install", Some(accent), true)
                    .flex_none()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(|_, _, _, cx| update::install(cx)))
                    .into_any_element(),
            ),
            State::Downloading { version, pct } => (format!("Downloading version {version}…"), self.update_progress(pct)),
            State::Installing { version } => (format!("Installing version {version}, Rusk Manager will restart"), self.update_progress(100)),
        }
    }

    /// The "Update available" dialog over the window (fades in like File Rexplorer's dialogs).
    pub(super) fn render_update_dialog(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.update_dialog {
            return None;
        }
        let accent = style::accent_light();
        let state = update::state(cx);
        let current = crate::win32::update::current_version();
        let panel = div()
            .id("update-dialog")
            .flex()
            .flex_col()
            .w(px(460.))
            .bg(style::pick(0x2b2b2b, 0xffffff))
            .border_1()
            .border_color(c(0x3a3a3a))
            .rounded(px(8.))
            .overflow_hidden()
            .text_size(px(14.))
            .text_color(c(style::TEXT))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation());
        let title = |t: &'static str| div().text_size(px(20.)).font_weight(gpui::FontWeight::SEMIBOLD).line_height(px(28.)).child(t);
        let panel: AnyElement = if let State::Downloading { .. } | State::Installing { .. } = &state {
            let (line, pct) = match &state {
                State::Downloading { version, pct } if *pct == 0 => (format!("Connecting to download {version}…"), 0),
                State::Downloading { version, pct } => (format!("Downloading version {version}"), *pct),
                State::Installing { version } => (format!("Installing version {version}"), 100),
                _ => (String::new(), 0),
            };
            panel
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .px(px(24.))
                        .pt(px(24.))
                        .pb(px(28.))
                        .child(title("Updating Rusk Manager"))
                        .child(div().mt(px(16.)).flex().justify_between().items_center().line_height(px(20.)).child(line).child(div().text_color(c(0xcfcfcf)).child(format!("{pct}%"))))
                        .child(div().mt(px(10.)).child(self.progress_bar(pct, None)))
                        .child(div().mt(px(14.)).text_size(px(12.)).line_height(px(16.)).text_color(c(0xa0a0a0)).child("Rusk Manager will close and open again when the update is installed.")),
                )
                .into_any_element()
        } else {
            let text = match &state {
                State::Available(r) => format!("Rusk Manager {} is available. You have {current}. Install it now? Rusk Manager will close, update and open again.", r.version),
                State::Failed(e) => format!("The update could not be installed. {e}"),
                _ => "Rusk Manager is up to date.".into(),
            };
            let can_install = matches!(state, State::Available(_));
            let body = div()
                .flex()
                .flex_col()
                .px(px(24.))
                .pt(px(24.))
                .pb(px(24.))
                .child(title(if matches!(state, State::Failed(_)) { "Update failed" } else { "Update available" }).mb(px(12.)))
                .child(div().line_height(px(20.)).child(text));
            let footer = div()
                .flex()
                .justify_end()
                .gap(px(8.))
                .p(px(24.))
                .bg(c(0x202020))
                .border_t_1()
                .border_color(c(0x1d1d1d))
                .when(can_install, |el| el.child(dialog_button("upd-install", "Install", Some(accent), true).on_click(cx.listener(|_, _, _, cx| update::install(cx)))))
                .child(dialog_button("upd-later", "Later", None, true).on_click(cx.listener(|this, _, _, cx| this.update_later(cx))))
                .child(dialog_button("upd-cancel", "Cancel", None, true).on_click(cx.listener(|this, _, _, cx| {
                    update::snooze(update::CANCEL_MS);
                    this.update_dialog = false;
                    cx.notify();
                })));
            panel.child(body).child(footer).into_any_element()
        };
        Some(
            div()
                .id("update-overlay")
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::rgba(0x0000004d))
                .occlude()
                .child(panel)
                .with_animation(("update-dialog", self.update_dialog_gen), Animation::new(Duration::from_millis(200)).with_easing(super::anim::decelerate()), |el, t| el.opacity(t))
                .into_any_element(),
        )
    }
}
