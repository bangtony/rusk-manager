//! Settings page (WinUI settings cards, expanders, check boxes) and the WinUI ComboBox drop-down:
//! it opens with the selected item over the box and grows up / down from it (250 ms decelerate).
//! Measured from Windows 11 Task Manager.

use std::time::Duration;

use gpui::{canvas, div, prelude::*, px, Animation, AnimationExt, AnyElement, Bounds, Context, Div, MouseButton, Pixels, SharedString};

use super::app::{Page, Rusk};
use super::style::{self, c, glyph};

const CARD_BG: u32 = 0x2b2b2b;
const CARD_BORDER: u32 = 0x1d1d1d;
// Measured from Task Manager: 34 px items every 37 px, 2 px inside the 1 px border.
const ITEM_H: f32 = 34.0;
const ITEM_GAP: f32 = 3.0;
const POPUP_PAD: f32 = 3.0;

pub const SPEEDS: [(&str, u64); 4] = [("High", 500), ("Normal", 1000), ("Low", 4000), ("Paused", 0)];
pub const START_PAGES: [Page; 7] = [Page::Processes, Page::Performance, Page::History, Page::Startup, Page::Users, Page::Details, Page::Services];
pub const THEMES: [(&str, &str); 3] = [("Light", "light"), ("Dark", "dark"), ("Use system setting", "system")];

/// Boolean settings: (key, default).
pub const FLAGS: [(&str, bool); 12] = [
    ("notifyThreats", true),
    ("autoQuarantine", true),
    ("alwaysOnTop", false),
    ("minimizeOnUse", true),
    ("hideWhenMinimized", false),
    ("fullAccountName", false),
    ("historyAllAccounts", false),
    ("askEfficiency", true),
    ("dumpAbort", true),
    ("dumpHypervisor", false),
    ("dumpNonessential", false),
    ("dumpUser", false),
];

pub fn flag(key: &str) -> bool {
    let default = FLAGS.iter().find(|f| f.0 == key).map(|f| f.1).unwrap_or(false);
    match super::prefs::raw(key).as_deref() {
        Some("1") => true,
        Some("0") => false,
        _ => default,
    }
}

#[derive(Clone)]
pub struct ComboOpen {
    pub id: &'static str,
    pub anchor: Bounds<Pixels>,
    pub options: Vec<String>,
    pub selected: usize,
    pub generation: usize,
}

pub fn track_bounds(map: std::rc::Rc<std::cell::RefCell<std::collections::HashMap<&'static str, Bounds<Pixels>>>>, id: &'static str) -> impl IntoElement {
    tracker(map, id)
}

/// Records an element's window bounds (for anchoring the drop-down).
fn tracker(map: std::rc::Rc<std::cell::RefCell<std::collections::HashMap<&'static str, Bounds<Pixels>>>>, id: &'static str) -> impl IntoElement {
    canvas(move |b, _, _| {
        map.borrow_mut().insert(id, b);
    }, |_, _, _, _| {})
    .absolute()
    .top_0()
    .left_0()
    .size_full()
}

fn card_text(title: &'static str, desc: &'static str) -> Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .child(div().text_size(px(14.)).line_height(px(20.)).child(title))
        .child(div().text_size(px(12.)).line_height(px(16.)).text_color(c(0xcfcfcf)).child(desc))
        .mb(px(4.))
}

fn card_icon(code: u32) -> Div {
    div().flex().flex_none().items_center().justify_center().w(px(20.)).h(px(20.)).mb(px(2.)).child(glyph(code, 20., c(style::TEXT)))
}

fn section(title: &'static str, top: f32) -> Div {
    div().flex_none().mt(px(top)).text_size(px(14.)).line_height(px(20.)).font_weight(gpui::FontWeight::SEMIBOLD).child(title)
}

impl Rusk {
    fn combo(&self, id: &'static str, value: String, options: Vec<String>, selected: usize, cx: &mut Context<Self>) -> AnyElement {
        let open = self.combo.as_ref().is_some_and(|c| c.id == id);
        let map = self.bounds.clone();
        div()
            .id(id)
            .relative()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .w(px(130.))
            .h(px(32.))
            .pl(px(12.))
            .pr(px(13.))
            .rounded(px(4.))
            .bg(c(if open { 0x323232 } else { 0x373737 }))
            .border_1()
            .border_color(c(0x3a3a3a))
            .hover(|s| s.bg(c(0x3c3c3c)))
            .child(tracker(map, id))
            .child(div().absolute().top(px(-1.)).left(px(3.)).right(px(3.)).h(px(1.)).bg(c(0x3f3f3f)))
            .child(div().text_size(px(14.)).truncate().child(value))
            .child(glyph(0xE70D, 10., c(0xcfcfcf)))
            .on_click(cx.listener(move |this, _, _, cx| {
                let anchor = this.bounds.borrow().get(id).copied().unwrap_or_default();
                this.combo_gen += 1;
                this.combo = Some(ComboOpen { id, anchor, options: options.clone(), selected, generation: this.combo_gen });
                cx.notify();
            }))
            .into_any_element()
    }

    fn combo_choose(&mut self, id: &'static str, index: usize, cx: &mut Context<Self>) {
        match id {
            "set-theme" => {
                super::prefs::set_raw("theme", THEMES[index].1);
                super::style::set_light(super::style::resolve(Some(THEMES[index].1)));
                let dark = !super::style::is_light();
                crate::win32::mica::set_menu_theme(dark);
                crate::win32::mica::apply_win11_effects(self.hwnd, dark);
            }
            "set-start" => super::prefs::set_raw("startPage", START_PAGES[index].key()),
            "set-speed" => self.set_interval(SPEEDS[index].1),
            _ => {}
        }
        cx.notify();
    }

    /// The open drop-down, drawn over the window.
    pub(super) fn render_combo_popup(&mut self, window: &gpui::Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let open = self.combo.clone()?;
        let n = open.options.len() as f32;
        let full_h = POPUP_PAD * 2.0 + n * ITEM_H + (n - 1.0) * ITEM_GAP;
        let sel_top = POPUP_PAD + open.selected as f32 * (ITEM_H + ITEM_GAP);
        let a = open.anchor;
        let win_h = f32::from(window.viewport_size().height);
        // The selected item sits over the box; keep the list inside the window.
        let mut top = f32::from(a.origin.y) + (f32::from(a.size.height) - ITEM_H) / 2.0 - sel_top;
        top = top.clamp(4.0, (win_h - full_h - 4.0).max(4.0));
        let sel_y = sel_top;
        let left = f32::from(a.origin.x);
        // As wide as the box, or the longest item (WinUI widens the list to its content).
        let font = gpui::font(style::FONT);
        let text_w = open
            .options
            .iter()
            .map(|o| {
                let run = gpui::TextRun { len: o.len(), font: font.clone(), color: gpui::black(), background_color: None, underline: None, strikethrough: None };
                f32::from(window.text_system().shape_line(SharedString::from(o.clone()), px(14.), &[run], None).width)
            })
            .fold(0.0, f32::max);
        let width = f32::from(a.size.width).max(text_w + 13.0 + 16.0 + 10.0);
        let accent = style::accent_light();
        let mut list = div().flex().flex_col().gap(px(ITEM_GAP)).py(px(POPUP_PAD - 1.0)).px(px(4.));
        for (i, label) in open.options.iter().enumerate() {
            let selected = i == open.selected;
            let id = open.id;
            list = list.child(
                div()
                    .id(("combo-item", i))
                    .relative()
                    .flex()
                    .items_center()
                    .h(px(ITEM_H))
                    .pl(px(13.))
                    .rounded(px(4.))
                    .text_size(px(14.))
                    .when(selected, |el| el.bg(c(0x373737)))
                    .hover(|s| s.bg(c(0x373737)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.combo = None;
                        this.combo_choose(id, i, cx);
                    }))
                    .when(selected, |el| el.child(div().absolute().left(px(1.)).top(px(9.)).w(px(3.)).h(px(16.)).rounded(px(2.)).bg(accent)))
                    .child(label.clone()),
            );
        }
        let popup = div()
            .absolute()
            .left(px(left))
            .top(px(top))
            .w(px(width))
            .h(px(full_h))
            .rounded(px(8.))
            .bg(c(0x2b2b2b))
            .border_1()
            .border_color(c(0x222222))
            .shadow_lg()
            .overflow_hidden()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(list)
            // Opens from the selected item: the clip grows to the full list.
            .with_animation(("combo-open", open.generation), Animation::new(Duration::from_millis(250)).with_easing(super::anim::decelerate()), move |el, t| {
                let h = ITEM_H + POPUP_PAD * 2.0 + (full_h - ITEM_H - POPUP_PAD * 2.0) * t;
                let y = top + (sel_y - POPUP_PAD) * (1.0 - t);
                el.top(px(y)).h(px(h)).opacity(0.4 + 0.6 * t)
            });
        Some(
            div()
                .id("combo-backdrop")
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .on_mouse_down(MouseButton::Left, cx.listener(|this, _, _, cx| {
                    this.combo = None;
                    cx.notify();
                }))
                .child(popup)
                .into_any_element(),
        )
    }

    fn checkbox_row(&self, key: &'static str, label: &'static str, enabled: bool, last: bool, cx: &mut Context<Self>) -> AnyElement {
        let on = flag(key);
        let accent = style::accent_light();
        let boxy = div()
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(px(20.))
            .rounded(px(4.))
            .border_1()
            .when(on && enabled, |el| el.bg(accent).border_color(accent).child(glyph(0xE73E, 12., c(0x000000))))
            .when(!on && enabled, |el| el.bg(c(0x272727)).border_color(c(0x9e9e9e)))
            .when(!enabled, |el| el.border_color(c(0x4c4c4c)));
        div()
            .id(key)
            .flex()
            .flex_none()
            .items_center()
            .gap(px(8.))
            .h(px(49.))
            .pl(px(63.))
            .bg(c(CARD_BG))
            .border_b_1()
            .border_color(c(0x202020))
            .text_size(px(14.))
            .text_color(c(if enabled { style::TEXT } else { 0x6e6e6e }))
            .when(enabled, |el| {
                el.on_click(cx.listener(move |this, _, window, cx| {
                    super::prefs::set_raw(key, if flag(key) { "0" } else { "1" });
                    this.apply_window_flags(window);
                    this.av.send(crate::av::engine::Request::Protection { notify: flag("notifyThreats"), auto_quarantine: flag("autoQuarantine") });
                    cx.notify();
                }))
            })
            .child(boxy)
            .child(label)
            .into_any_element()
    }

    /// Window options that act at once: Always on top.
    pub(super) fn apply_window_flags(&self, _window: &gpui::Window) {
        crate::win32::shell_run::set_topmost(self.hwnd, flag("alwaysOnTop"));
    }

    /// WinUI toggle switch ("On" / "Off" and the 40 x 20 pill), as in File Rexplorer's Options.
    fn toggle(&self, on: bool, enabled: bool, cx: &mut Context<Self>) -> AnyElement {
        let accent = style::accent_light();
        let pill = div()
            .relative()
            .flex_none()
            .w(px(40.))
            .h(px(20.))
            .rounded(px(10.))
            .border_1()
            .when(on, |el| el.bg(accent).border_color(accent))
            .when(!on, |el| el.bg(style::pick(0x272727, 0xf6f6f6)).border_color(c(0xcfcfcf)))
            .child(div().absolute().top(px(4.)).left(px(if on { 23. } else { 4. })).size(px(10.)).rounded(px(5.)).bg(if on { c(0x000000) } else { c(0xcfcfcf) }));
        div()
            .id("replace-toggle")
            .flex()
            .flex_none()
            .items_center()
            .gap(px(12.))
            .when(!enabled, |el| el.opacity(0.5))
            .when(enabled, |el| {
                el.on_click(cx.listener(move |this, _, _, cx| {
                    let want = !this.replace_on;
                    this.replace_busy = true;
                    cx.notify();
                    let hwnd = this.hwnd;
                    let (tx, rx) = futures::channel::oneshot::channel();
                    // The UAC prompt blocks; keep it off the UI thread.
                    std::thread::spawn(move || {
                        let _ = tx.send(crate::win32::integration::set_replace(hwnd, want));
                    });
                    cx.spawn(async move |this, cx| {
                        let result = rx.await.unwrap_or(Err(String::new()));
                        let _ = this.update(cx, |this, cx| {
                            this.replace_busy = false;
                            this.replace_on = crate::win32::integration::replace_enabled();
                            crate::win32::integration::sync_autostart();
                            if let Err(e) = result {
                                if !e.is_empty() {
                                    let hwnd = this.hwnd;
                                    std::thread::spawn(move || crate::win32::shell_run::message(hwnd, "Replace Task Manager", &e));
                                }
                            }
                            cx.notify();
                        });
                    })
                    .detach();
                }))
            })
            .child(div().text_size(px(14.)).child(if on { "On" } else { "Off" }))
            .child(pill)
            .into_any_element()
    }

    /// A card whose description changes (Updates).
    fn card_text_owned(icon: u32, title: &'static str, desc: String, right: AnyElement) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(23.))
            .h(px(69.))
            .pl(px(22.))
            .pr(px(32.))
            .rounded(px(4.))
            .bg(c(CARD_BG))
            .border_1()
            .border_color(c(CARD_BORDER))
            .child(card_icon(icon))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .mb(px(4.))
                    .child(div().text_size(px(14.)).line_height(px(20.)).child(title))
                    .child(div().text_size(px(12.)).line_height(px(16.)).text_color(c(0xcfcfcf)).truncate().child(desc)),
            )
            .child(right)
    }

    fn card(icon: u32, title: &'static str, desc: &'static str, right: AnyElement) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(23.))
            .h(px(69.))
            .pl(px(22.))
            .pr(px(32.))
            .rounded(px(4.))
            .bg(c(CARD_BG))
            .border_1()
            .border_color(c(CARD_BORDER))
            .child(card_icon(icon))
            .child(card_text(title, desc))
            .child(right)
    }

    fn expander(&self, id: &'static str, icon: u32, title: &'static str, desc: &'static str, link: Option<&'static str>, rows: Vec<AnyElement>, top: f32, cx: &mut Context<Self>) -> AnyElement {
        let open = !self.collapsed.contains(id);
        let mut text = card_text(title, desc);
        if let Some(l) = link {
            text = text.child(div().text_size(px(12.)).line_height(px(18.)).text_color(style::accent_light()).child(l));
        }
        let header = div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(px(23.))
            .h(px(if link.is_some() { 86. } else { 68. }))
            .pl(px(22.))
            .pr(px(18.))
            .bg(c(0x2d2d2d))
            .when(open, |el| el.border_b_1().border_color(c(CARD_BORDER)))
            .on_click(cx.listener(move |this, _, _, cx| {
                if !this.collapsed.remove(id) {
                    this.collapsed.insert(id);
                }
                cx.notify();
            }))
            .child(card_icon(icon))
            .child(text)
            .child(div().mt(px(2.)).child(glyph(if open { 0xE70E } else { 0xE70D }, 12., c(0xcfcfcf))));
        let mut el = div().flex().flex_col().flex_none().mt(px(top)).rounded(px(4.)).border_1().border_color(c(CARD_BORDER)).overflow_hidden().child(header);
        if open {
            for r in rows {
                el = el.child(r);
            }
        }
        el.into_any_element()
    }

    fn reset_settings(&mut self, window: &gpui::Window, cx: &mut Context<Self>) {
        for (k, d) in FLAGS {
            super::prefs::set_raw(k, if d { "1" } else { "0" });
        }
        super::prefs::set_raw("theme", "system");
        super::prefs::set_raw("startPage", "processes");
        self.set_interval(1000);
        self.collapsed.clear();
        self.apply_window_flags(window);
        self.av.send(crate::av::engine::Request::Protection { notify: flag("notifyThreats"), auto_quarantine: flag("autoQuarantine") });
        cx.notify();
    }

    pub(super) fn render_settings(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = super::prefs::raw("theme").unwrap_or_else(|| "system".into());
        let theme_ix = THEMES.iter().position(|t| t.1 == theme).unwrap_or(2);
        let start = super::prefs::raw("startPage").unwrap_or_default();
        let start_ix = START_PAGES.iter().position(|p| p.key() == start).unwrap_or(0);
        let speed = self.interval.load(std::sync::atomic::Ordering::Relaxed);
        let speed_ix = SPEEDS.iter().position(|s| s.1 == speed).unwrap_or(1);
        let theme_combo = self.combo("set-theme", THEMES[theme_ix].0.into(), THEMES.iter().map(|t| t.0.to_string()).collect(), theme_ix, cx);
        let start_combo = self.combo("set-start", START_PAGES[start_ix].title().into(), START_PAGES.iter().map(|p| p.title().to_string()).collect(), start_ix, cx);
        let speed_combo = self.combo("set-speed", SPEEDS[speed_ix].0.into(), SPEEDS.iter().map(|s| s.0.to_string()).collect(), speed_ix, cx);
        let replace_toggle = self.toggle(self.replace_on, !self.replace_busy, cx);
        let (update_desc, update_control) = self.update_card(cx);
        let window_rows = vec![self.checkbox_row("alwaysOnTop", "Always on top", true, false, cx), self.checkbox_row("minimizeOnUse", "Minimize on use", true, false, cx), self.checkbox_row("hideWhenMinimized", "Hide when minimized", true, true, cx)];
        let other_rows = vec![
            self.checkbox_row("fullAccountName", "Show full account name", true, false, cx),
            self.checkbox_row("historyAllAccounts", "Show history for all accounts", true, false, cx),
            self.checkbox_row("askEfficiency", "Ask me before applying Efficiency mode", true, true, cx),
        ];
        let dump_rows = vec![
            self.checkbox_row("dumpAbort", "Abort if insufficient memory", true, false, cx),
            self.checkbox_row("dumpHypervisor", "Capture Hypervisor pages", true, false, cx),
            self.checkbox_row("dumpNonessential", "Include nonessential pages", false, false, cx),
            self.checkbox_row("dumpUser", "Capture user pages", true, true, cx),
        ];
        let content = div()
            .flex()
            .flex_col()
            .pl(px(25.))
            .pr(px(24.))
            .pt(px(6.))
            .pb(px(16.))
            .child(div().flex_none().font_family(style::FONT_DISPLAY).text_size(px(20.)).line_height(px(28.)).font_weight(gpui::FontWeight::SEMIBOLD).child("Settings"))
            .child(section("Appearance", 23.))
            .child(Self::card(0xE790, "App theme", "Select which app theme to display", theme_combo).mt(px(10.)))
            .child(section("General", 21.))
            .child(Self::card(0xE8A1, "Default start page", "Specify which page is visible when launching Task Manager", start_combo).mt(px(10.)))
            .child(Self::card(0xEC49, "Real time update speed", "Choose how often to update the system resource usage report", speed_combo).mt(px(8.)))
            .child(self.expander("exp-window", 0xEE40, "Window management", "Specify default Task Manager window behavior", None, window_rows, 8., cx))
            .child(self.expander("exp-other", 0xE9D5, "Other options", "Show full account name, show history for all accounts, confirmation dialog settings", None, other_rows, 8., cx))
            .child(section("Security", 21.))
            .child(self.expander(
                "exp-protection",
                0xEA18,
                "Threat notifications and automatic quarantine",
                "Windows notifications for High and Critical threats; Critical processes are quarantined automatically",
                None,
                vec![
                    self.checkbox_row("notifyThreats", "Notify me when a High or Critical threat is found", true, false, cx),
                    self.checkbox_row("autoQuarantine", "Quarantine Critical threats automatically (never Windows components or items marked \"Not a virus\")", true, true, cx),
                ],
                10.,
                cx,
            ))
            .child(section("Windows", 21.))
            .child(Self::card(0xE9D9, "Replace Task Manager", "Ctrl+Shift+Esc, the taskbar and Ctrl+Alt+Del open Rusk Manager instead of Task Manager", replace_toggle).mt(px(10.)))
            .child(section("Advanced", 21.))
            .child(self.expander("exp-dump", 0xEEA0, "Live kernel memory dump options", "Abort if insufficient memory, capture Hypervisor pages, include nonessential pages, capture user pages", Some("Learn more"), dump_rows, 9., cx))
            .child(section("Updates", 21.))
            .child(Self::card_text_owned(0xE895, "Rusk Manager updates", update_desc, update_control).mt(px(10.)))
            .child(div().flex_none().mt(px(6.)).text_size(px(12.)).text_color(c(0xcfcfcf)).child(format!("Version {}", crate::win32::update::current_version())))
            .child(section("Reset settings", 21.))
            .child(
                div()
                    .id("reset-settings")
                    .flex()
                    .flex_none()
                    .items_center()
                    .mt(px(9.))
                    .h(px(32.))
                    .w(px(192.))
                    .px(px(12.))
                    .rounded(px(4.))
                    .bg(c(0x2d2d2d))
                    .border_1()
                    .border_color(c(0x303030))
                    .text_size(px(14.))
                    .hover(|s| s.bg(c(0x323232)))
                    .on_click(cx.listener(|this, _, window, cx| this.reset_settings(window, cx)))
                    .child("Reset all settings to default"),
            );
        let handle = self.settings_scroll.clone();
        let scrollbar = self.scrollbar("sb-settings", &handle, cx);
        div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(div().id("settings-scroll").flex().flex_col().size_full().overflow_y_scroll().track_scroll(&self.settings_scroll).child(content))
            .when_some(scrollbar, |el, s| el.child(s))
            .into_any_element()
    }
}

#[allow(dead_code)]
fn _unused(_: SharedString) {}
