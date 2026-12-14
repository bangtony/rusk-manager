//! Security page (guide §23): overview with coverage and limitations, detections with evidence,
//! autostart inventory with baseline changes, file scans, network, drivers and posture, activity
//! (timeline, resource cases, ransomware candidates), quarantine, exceptions and the threat
//! reference catalog; plus the details dialog of a finding.

use std::sync::atomic::Ordering;
use std::time::Duration;

use gpui::{div, prelude::*, px, uniform_list, Animation, AnimationExt, AnyElement, Context, MouseButton, SharedString, Window};

use super::app::Rusk;
use super::style::{self, c, glyph};
use super::table;
use crate::av::engine::Request;
use crate::av::filescan::Mode;
use crate::av::model::{Finding, Severity, Subject};
use crate::av::util;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecTab {
    Overview,
    Detections,
    Autostart,
    Files,
    Network,
    Integrity,
    Activity,
    Quarantine,
    Exceptions,
    Catalog,
}

impl SecTab {
    const ALL: [SecTab; 10] = [SecTab::Overview, SecTab::Detections, SecTab::Autostart, SecTab::Files, SecTab::Network, SecTab::Integrity, SecTab::Activity, SecTab::Quarantine, SecTab::Exceptions, SecTab::Catalog];
    fn title(self) -> &'static str {
        match self {
            SecTab::Overview => "Overview",
            SecTab::Detections => "Detections",
            SecTab::Autostart => "Autostart",
            SecTab::Files => "File scan",
            SecTab::Network => "Network",
            SecTab::Integrity => "Drivers & posture",
            SecTab::Activity => "Activity",
            SecTab::Quarantine => "Quarantine",
            SecTab::Exceptions => "Exceptions",
            SecTab::Catalog => "Threat catalog",
        }
    }
}

pub struct QPlan {
    pub plan: Option<crate::av::quarantine::Plan>,
    pub kill: bool,
    pub remove: bool,
    pub block: bool,
    pub rules: Vec<String>,
    pub gen: usize,
}

#[derive(Clone, Debug)]
pub enum Detail {
    Process((u32, i64)),
    Finding(Box<Finding>),
}

#[derive(Clone)]
pub enum RowAction {
    None,
    Detail(Detail),
    Url(String),
}

#[derive(Clone)]
pub enum RowMenu {
    None,
    Persistence { id: String, removable: bool, target: String },
    Quarantine(crate::av::quarantine::Store, String),
    Exception(String),
    File { path: String, rules: Vec<String> },
    Process((u32, i64)),
}

#[derive(Clone)]
pub struct SecRow {
    pub cells: Vec<(SharedString, f32)>,
    pub sev: Option<Severity>,
    pub muted: bool,
    pub action: RowAction,
    pub menu: RowMenu,
}

pub fn sev_color(s: Severity) -> u32 {
    match s {
        Severity::Critical => 0xff4d4d,
        Severity::High => 0xff6b6b,
        Severity::Medium => 0xff9f43,
        Severity::Low => 0xe0c000,
        Severity::Informational => 0x9e9e9e,
    }
}

fn sev_chip(s: Severity) -> gpui::Div {
    let col = sev_color(s);
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(5.))
        .child(div().size(px(8.)).rounded_full().bg(gpui::rgb(col)))
        .child(div().text_color(gpui::rgb(col)).child(s.label()))
}

fn top_reason(f: &Finding) -> String {
    f.signals.first().map(|s| s.title.clone()).unwrap_or_else(|| f.limitations.first().cloned().unwrap_or_default())
}

fn button(id: impl Into<gpui::ElementId>, label: impl Into<SharedString>, accent: bool) -> gpui::Stateful<gpui::Div> {
    let el = div().id(id).flex().flex_none().items_center().justify_center().h(px(30.)).px(px(12.)).rounded(px(4.)).border_1().text_size(px(13.)).child(label.into());
    if accent {
        let a = style::accent_light();
        el.bg(a).border_color(a).text_color(c(0x000000)).hover(|s| s.opacity(0.9))
    } else {
        el.bg(c(0x2d2d2d)).border_color(c(0x3a3a3a)).hover(|s| s.bg(c(0x323232)))
    }
}

fn card(title: impl Into<SharedString>) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .p(px(14.))
        .rounded(px(6.))
        .bg(c(0x2b2b2b))
        .border_1()
        .border_color(c(0x1d1d1d))
        .text_size(px(13.))
        .child(div().text_size(px(14.)).font_weight(gpui::FontWeight::SEMIBOLD).child(title.into()))
}

fn kv(k: impl Into<SharedString>, v: impl Into<SharedString>) -> gpui::Div {
    div().flex().gap(px(10.)).child(div().w(px(220.)).flex_none().text_color(c(style::TEXT2)).child(k.into())).child(div().flex_1().min_w_0().child(v.into()))
}

impl Rusk {
    pub(super) fn sec_header_buttons(&self, bar: gpui::Div, cx: &mut Context<Self>) -> gpui::Div {
        use super::style::g;
        let running = self.av.shared.lock().job.as_ref().is_some_and(|j| !j.lock().progress.done.load(Ordering::Relaxed));
        let bar = if running {
            bar.child(self.cmd_button("sec-cancel", g::END_TASK, Some("Cancel scan"), true, |this, _, _| this.av.send(Request::CancelScan), cx))
        } else {
            bar.child(self.cmd_button("sec-quick", 0xE721, Some("Quick scan"), true, |this, _, cx| this.sec_start_scan(Mode::Quick, cx), cx))
                .child(self.cmd_button("sec-full", 0xE8B7, Some("Full scan"), true, |this, _, cx| this.sec_start_scan(Mode::Full, cx), cx))
                .child(self.cmd_button("sec-custom", 0xE838, Some("Custom scan"), true, |this, _, cx| this.sec_custom_scan(cx), cx))
        };
        bar.child(Self::cmd_separator()).child(self.cmd_button("sec-export", 0xEDE1, Some("Export report"), true, |this, _, _| this.av.send(Request::Export), cx))
    }

    fn sec_start_scan(&mut self, mode: Mode, cx: &mut Context<Self>) {
        self.av.send(Request::FileScan(mode, None));
        self.sec_tab = SecTab::Files;
        cx.notify();
    }

    fn sec_custom_scan(&mut self, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let rx = super::popup_menu(self.hwnd, vec![Item::cmd(1, "Scan files…", true), Item::cmd(2, "Scan a folder…", true)]);
        cx.spawn(async move |this, cx| {
            let Ok(Some(cmd)) = rx.await else { return };
            let _ = this.update(cx, |this, cx| {
                let hwnd = this.hwnd;
                let av = this.av.clone();
                this.sec_tab = SecTab::Files;
                cx.notify();
                std::thread::spawn(move || {
                    let picked: Vec<String> = if cmd == 1 { crate::win32::shell_run::pick_files(hwnd, "Choose files to scan") } else { crate::win32::shell_run::pick_folder(hwnd, "Choose a folder to scan").into_iter().collect() };
                    if !picked.is_empty() {
                        av.send(Request::FileScan(Mode::Custom, Some(picked.join("\n"))));
                    }
                });
            });
        })
        .detach();
    }

    /// "Not a virus?": a SuppressAlert exception for every flagged member (path + SHA-256).
    pub(super) fn sec_not_virus(&mut self, key: (u32, i64), cx: &mut Context<Self>) {
        let members: Vec<usize> = match self.groups.iter().find(|g| g.key == key) {
            Some(g) => g.members.clone(),
            None => self.snap.procs.iter().position(|p| (p.pid, p.create) == key).into_iter().collect(),
        };
        for i in members {
            let p = &self.snap.procs[i];
            if !self.findings.contains_key(&(p.pid, p.create)) {
                continue;
            }
            let scope = if p.info.path.is_empty() { p.name.clone() } else { p.info.path.clone() };
            let sha = self.av.shared.lock().file_info.get(&p.info.path.to_lowercase()).and_then(|f| f.1.clone());
            self.av.send(Request::AddException { scope, sha256: sha, rule: None, reason: "Marked \"Not a virus\" by the user".into() });
            self.findings.remove(&(p.pid, p.create));
        }
        self.rebuild_groups();
        cx.notify();
    }

    /// Quarantine: first the plan (processes, modules, links, streams, autostart entries), shown
    /// in a confirmation dialog with the options; the engine then runs it (elevated).
    pub(super) fn sec_quarantine(&mut self, path: String, rules: Vec<String>, pids: Vec<u32>, cx: &mut Context<Self>) {
        if path.is_empty() {
            return;
        }
        let image: Vec<(u32, String)> = pids.iter().map(|pid| (*pid, self.snap.procs.iter().find(|p| p.pid == *pid).map(|p| p.name.clone()).unwrap_or_default())).collect();
        let inv = self.av.shared.lock().persistence.clone();
        self.sec_detail_gen += 1;
        self.q_plan = Some(QPlan { plan: None, kill: true, remove: true, block: true, rules, gen: self.sec_detail_gen });
        cx.notify();
        let (tx, rx) = futures::channel::oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::av::quarantine::plan(&path, &image, inv.as_deref()));
        });
        cx.spawn(async move |this, cx| {
            if let Ok(plan) = rx.await {
                let _ = this.update(cx, |this, cx| {
                    if let Some(q) = this.q_plan.as_mut() {
                        q.plan = Some(plan);
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    /// The quarantine confirmation dialog.
    pub(super) fn render_q_plan(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let q = self.q_plan.as_ref()?;
        let gen = q.gen;
        let mut body = div().flex().flex_col().gap(px(8.)).text_size(px(13.));
        let mut can = false;
        match &q.plan {
            None => body = body.child(div().text_color(c(style::TEXT2)).child("Checking the file, the processes using it and the autostart entries pointing at it…")),
            Some(p) => {
                can = p.protected.is_none() && !p.sha256.is_empty();
                body = body
                    .child(kv("File", util::redact(&p.path)))
                    .child(kv("SHA-256", if p.sha256.is_empty() { "Can't be read".to_string() } else { p.sha256.clone() }))
                    .child(kv("Size / signature", format!("{} · {}", style::size(p.size), p.signer)));
                if let Some(why) = &p.protected {
                    body = body.child(div().pt(px(6.)).text_color(gpui::rgb(0xff9f43)).child(format!("Rusk Manager won't quarantine this file: {why}.")));
                } else {
                    let procs: Vec<String> = p.processes.iter().chain(p.module_users.iter()).map(|(pid, n)| format!("{n} ({pid})")).collect();
                    let n_auto = p.autostart.iter().filter(|a| a.2).count();
                    body = body
                        .child(div().pt(px(8.)).font_weight(gpui::FontWeight::SEMIBOLD).child("What will happen"))
                        .child(div().text_color(c(style::TEXT2)).child("• The file (with its alternate data streams) is encrypted into the protected quarantine store (AES-256, own key, HMAC), verified, and only then removed through the same handle."))
                        .when(!p.links.is_empty(), |el| el.child(div().text_color(c(style::TEXT2)).child(format!("• Its {} other hard link(s) are removed too: {}", p.links.len(), p.links.iter().map(|l| util::redact(l)).collect::<Vec<_>>().join(", ")))))
                        .child(div().text_color(c(style::TEXT2)).child(if p.admin { "• Runs as administrator.".to_string() } else { "• Windows asks for administrator permission (UAC). If you refuse, the file goes to your own encrypted store instead.".to_string() }))
                        .child(div().text_color(c(style::TEXT2)).child("• A file still in use is locked against execution at once and deleted at restart."))
                        .child(div().pt(px(8.)).font_weight(gpui::FontWeight::SEMIBOLD).child("Options"));
                    let (kill, remove, block) = (q.kill, q.remove, q.block);
                    body = body
                        .child(check_row("q-kill", kill && !procs.is_empty(), !procs.is_empty(), if procs.is_empty() { "End processes using it — none running".into() } else { format!("End {} process(es) using it: {}", procs.len(), procs.join(", ")) }).on_click(cx.listener(|this, _, _, cx| {
                            if let Some(q) = this.q_plan.as_mut() {
                                q.kill = !q.kill;
                            }
                            cx.notify();
                        })))
                        .child(check_row("q-auto", remove && n_auto > 0, n_auto > 0, if p.autostart.is_empty() { "Remove autostart entries pointing at it — none found".into() } else { format!("Remove {} autostart entr{} (backed up, restored with the file): {}", n_auto, if n_auto == 1 { "y" } else { "ies" }, p.autostart.iter().map(|a| a.1.clone()).collect::<Vec<_>>().join("; ")) }).on_click(cx.listener(|this, _, _, cx| {
                            if let Some(q) = this.q_plan.as_mut() {
                                q.remove = !q.remove;
                            }
                            cx.notify();
                        })))
                        .child(check_row("q-block", block, true, "Block this file's SHA-256: any other copy is reported as malicious".into()).on_click(cx.listener(|this, _, _, cx| {
                            if let Some(q) = this.q_plan.as_mut() {
                                q.block = !q.block;
                            }
                            cx.notify();
                        })))
                        .when(!p.streams.is_empty(), |el| el.child(div().text_size(px(12.)).text_color(c(style::TEXT2)).child(format!("Alternate data streams kept in the container: {}", p.streams.iter().map(|s| s.0.clone()).collect::<Vec<_>>().join(", ")))));
                }
            }
        }
        let footer = div()
            .flex()
            .justify_end()
            .gap(px(8.))
            .p(px(16.))
            .bg(c(0x202020))
            .border_t_1()
            .border_color(c(0x1d1d1d))
            .child(if can {
                button("q-go", "Quarantine", true).on_click(cx.listener(|this, _, _, cx| {
                    if let Some(q) = this.q_plan.take() {
                        if let Some(p) = q.plan {
                            let kill: Vec<u32> = if q.kill { p.processes.iter().chain(p.module_users.iter()).map(|x| x.0).collect() } else { Vec::new() };
                            let remove: Vec<String> = if q.remove { p.autostart.iter().filter(|a| a.2).map(|a| a.0.clone()).collect() } else { Vec::new() };
                            this.av.send(Request::Quarantine { path: p.path, rules: q.rules, kill, remove, block: q.block });
                        }
                    }
                    this.sec_detail = None;
                    cx.notify();
                }))
            } else {
                button("q-go", "Quarantine", false).opacity(0.5)
            })
            .child(button("q-cancel", "Cancel", false).on_click(cx.listener(|this, _, _, cx| {
                this.q_plan = None;
                cx.notify();
            })));
        let panel = div()
            .id("q-plan")
            .flex()
            .flex_col()
            .w(px(700.))
            .max_h(gpui::relative(0.9))
            .bg(style::pick(0x2b2b2b, 0xffffff))
            .border_1()
            .border_color(c(0x3a3a3a))
            .rounded(px(8.))
            .overflow_hidden()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(div().flex().items_center().gap(px(10.)).px(px(20.)).pt(px(18.)).pb(px(10.)).child(glyph(0xE72E, 18., style::accent_light())).child(div().text_size(px(18.)).font_weight(gpui::FontWeight::SEMIBOLD).child("Quarantine")))
            .child(div().id("q-plan-body").flex_1().min_h_0().overflow_y_scroll().px(px(20.)).pb(px(16.)).child(body))
            .child(footer);
        Some(
            div()
                .id("q-plan-overlay")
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
                .with_animation(("q-plan", gen), Animation::new(Duration::from_millis(160)).with_easing(super::anim::decelerate()), |el, t| el.opacity(t))
                .into_any_element(),
        )
    }
    pub(super) fn open_detail(&mut self, d: Detail, cx: &mut Context<Self>) {
        self.sec_detail = Some(d);
        self.sec_detail_gen += 1;
        self.sec_detail_scroll = gpui::ScrollHandle::new();
        cx.notify();
    }

    fn sec_tabs(&self, cx: &mut Context<Self>) -> AnyElement {
        let s = self.av.shared.lock();
        let det = s.procs.values().filter(|f| f.flagged()).map(|f| f.path.to_lowercase()).collect::<std::collections::HashSet<_>>().len() + s.persistence.as_ref().map(|i| i.entries.iter().filter(|e| e.finding.as_ref().is_some_and(|f| f.flagged())).count()).unwrap_or(0) + s.drivers.iter().filter(|d| d.finding.is_some()).count() + s.host.len();
        let quar = s.quarantine.len();
        drop(s);
        let mut bar = div().flex().flex_none().flex_wrap().gap(px(4.)).px(px(12.)).pt(px(8.)).pb(px(8.)).border_b_1().border_color(c(style::LINE));
        for t in SecTab::ALL {
            let selected = self.sec_tab == t;
            let label = match t {
                SecTab::Detections if det > 0 => format!("{} ({det})", t.title()),
                SecTab::Quarantine if quar > 0 => format!("{} ({quar})", t.title()),
                _ => t.title().to_string(),
            };
            bar = bar.child(
                div()
                    .id(SharedString::from(format!("sec-tab-{:?}", t)))
                    .relative()
                    .flex()
                    .items_center()
                    .h(px(30.))
                    .px(px(10.))
                    .rounded(px(4.))
                    .text_size(px(13.))
                    .when(selected, |el| el.bg(c(0x2d2d2d)))
                    .when(!selected, |el| el.hover(|s| s.bg(c(0x2a2a2a))))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.sec_tab = t;
                        this.sec_sel = None;
                        this.sec_scroll = gpui::UniformListScrollHandle::new();
                        cx.notify();
                    }))
                    .when(selected, |el| el.child(div().absolute().bottom_0().left(px(10.)).right(px(10.)).h(px(2.)).rounded(px(1.)).bg(style::accent_light())))
                    .child(label),
            );
        }
        bar.into_any_element()
    }

    pub(super) fn render_security(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let tabs = self.sec_tabs(cx);
        let body = match self.sec_tab {
            SecTab::Overview => self.sec_overview(cx),
            tab => {
                let (header, rows, top) = self.sec_build(tab, cx);
                self.sec_rows = rows;
                let n = self.sec_rows.len();
                let list = uniform_list("sec-list", n, cx.processor(|this, range: std::ops::Range<usize>, _w, cx| range.map(|i| this.render_sec_row(i, cx)).collect::<Vec<_>>())).track_scroll(&self.sec_scroll).flex_1().min_h_0();
                let handle = self.sec_scroll.0.borrow().base_handle.clone();
                let sb = self.scrollbar("sb-sec", &handle, cx);
                let empty = n == 0;
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .when_some(top, |el, t| el.child(t))
                    .child(header)
                    .child(div().relative().flex().flex_col().flex_1().min_h_0().child(list).when_some(sb, |el, s| el.child(s)).when(empty, |el| el.child(div().absolute().top(px(24.)).left(px(16.)).text_size(px(13.)).text_color(c(style::TEXT2)).child("Nothing to show."))))
                    .into_any_element()
            }
        };
        let toast = self.sec_toast(cx);
        div().relative().flex().flex_col().flex_1().min_h_0().child(tabs).child(body).when_some(toast, |el, t| el.child(t)).into_any_element()
    }

    fn sec_toast(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (text, at) = self.av.shared.lock().toast.clone()?;
        let age = util::now_ms() - at;
        if age > 5000 {
            return None;
        }
        if self.toast_timer != at {
            self.toast_timer = at;
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_millis(5100)).await;
                let _ = this.update(cx, |_, cx| cx.notify());
            })
            .detach();
        }
        Some(div().absolute().bottom(px(16.)).left(px(16.)).max_w(px(560.)).px(px(14.)).py(px(10.)).rounded(px(6.)).bg(c(0x2b2b2b)).border_1().border_color(c(0x3a3a3a)).text_size(px(13.)).child(text).into_any_element())
    }

    fn render_sec_row(&mut self, i: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some(row) = self.sec_rows.get(i).cloned() else { return div().into_any_element() };
        let selected = self.sec_sel == Some(i);
        let mut el = div()
            .id(("sec-row", i))
            .flex()
            .w_full()
            .h(px(28.))
            .pl(px(8.))
            .items_center()
            .font_family(style::FONT_LIST)
            .text_size(px(12.))
            .when(row.muted, |el| el.text_color(c(style::TEXT2)))
            .when(selected, |el| el.bg(c(style::ROW_SELECTED)))
            .when(!selected, |el| el.hover(|s| s.bg(c(style::ROW_HOVER))));
        let n = row.cells.len();
        for (k, (text, w)) in row.cells.iter().enumerate() {
            let cell = if k == 0 && row.sev.is_some() {
                div().flex().flex_none().items_center().w(px(*w)).h_full().pl(px(8.)).overflow_hidden().child(sev_chip(row.sev.unwrap_or(Severity::Informational)))
            } else if k + 1 == n {
                div().flex().flex_1().min_w_0().items_center().h_full().pl(px(8.)).pr(px(20.)).overflow_hidden().child(div().truncate().child(text.clone()))
            } else {
                table::cell(text.clone(), *w, false)
            };
            el = el.child(cell);
        }
        let action = row.action.clone();
        let menu = row.menu.clone();
        el.on_click(cx.listener(move |this, e: &gpui::ClickEvent, _, cx| {
            this.sec_sel = Some(i);
            if e.click_count() >= 1 {
                match &action {
                    RowAction::Detail(d) => this.open_detail(d.clone(), cx),
                    RowAction::Url(u) => crate::win32::shell_run::open(u),
                    RowAction::None => {}
                }
            }
            cx.notify();
        }))
        .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
            this.sec_sel = Some(i);
            this.sec_row_menu(menu.clone(), cx);
            cx.notify();
        }))
        .into_any_element()
    }

    fn sec_row_menu(&mut self, menu: RowMenu, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let items = match &menu {
            RowMenu::None => return,
            RowMenu::Persistence { removable, target, .. } => vec![
                Item::cmd(1, "Remove / disable entry…", *removable),
                Item::cmd(2, "Open file location", !target.is_empty()),
                Item::cmd(3, "Scan with Microsoft Defender", !target.is_empty()),
                Item::cmd(4, "Check on VirusTotal", !target.is_empty()),
                Item::cmd(5, "Quarantine target…", !target.is_empty()),
                Item::Sep,
                Item::cmd(6, "Not a virus? (exception)", true),
            ],
            RowMenu::Quarantine(..) => vec![Item::cmd(10, "Restore", true), Item::cmd(12, "Restore to…", true), Item::Sep, Item::cmd(11, "Delete permanently…", true)],
            RowMenu::Exception(_) => vec![Item::cmd(20, "Remove exception", true)],
            RowMenu::File { .. } => vec![Item::cmd(30, "Quarantine…", true), Item::cmd(2, "Open file location", true), Item::cmd(3, "Scan with Microsoft Defender", true), Item::cmd(4, "Check on VirusTotal", true), Item::cmd(31, "Not a virus? (exception)", true)],
            RowMenu::Process(key) => {
                self.proc_sel = Some(*key);
                self.proc_menu(*key, cx);
                return;
            }
        };
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| this.sec_row_command(cmd, menu, cx));
            }
        })
        .detach();
    }

    fn sec_row_command(&mut self, cmd: u32, menu: RowMenu, cx: &mut Context<Self>) {
        let hwnd = self.hwnd;
        let target = match &menu {
            RowMenu::Persistence { target, .. } => target.clone(),
            RowMenu::File { path, .. } => path.clone(),
            _ => String::new(),
        };
        match (cmd, &menu) {
            (1, RowMenu::Persistence { id, .. }) => {
                let av = self.av.clone();
                let id = id.clone();
                std::thread::spawn(move || {
                    if crate::win32::shell_run::ask(hwnd, "Remove autostart entry", "Remove or disable this autostart entry?\n\nRegistry values are deleted, services and tasks are disabled, startup files go to quarantine. The action is written to the audit log.") {
                        av.send(Request::RemovePersistence(id));
                    }
                });
            }
            (2, _) => crate::win32::shell_run::reveal(&target),
            (3, _) => crate::win32::shell_run::defender_scan(&target),
            (4, _) => {
                std::thread::spawn(move || match util::sha256(&target, u64::MAX) {
                    Ok(h) => crate::win32::shell_run::open(&format!("https://www.virustotal.com/gui/file/{h}")),
                    Err(e) => crate::win32::shell_run::message(hwnd, "Check on VirusTotal", &format!("The file could not be read: {e}")),
                });
            }
            (5, _) | (30, _) => {
                let rules = match &menu {
                    RowMenu::File { rules, .. } => rules.clone(),
                    _ => vec!["PERSISTENCE_TARGET".into()],
                };
                let pids: Vec<u32> = self.snap.procs.iter().filter(|p| p.info.path.eq_ignore_ascii_case(&target)).map(|p| p.pid).collect();
                self.sec_quarantine(target, rules, pids, cx);
            }
            (6, RowMenu::Persistence { id, target, .. }) => {
                let scope = if target.is_empty() { id.clone() } else { target.clone() };
                let sha = if target.is_empty() { None } else { util::sha256(target, 512 << 20).ok() };
                self.av.send(Request::AddException { scope, sha256: sha, rule: None, reason: "Autostart entry marked \"Not a virus\"".into() });
            }
            (31, RowMenu::File { path, .. }) => {
                let sha = util::sha256(path, 512 << 20).ok();
                self.av.send(Request::AddException { scope: path.clone(), sha256: sha, rule: None, reason: "File marked \"Not a virus\"".into() });
            }
            (10, RowMenu::Quarantine(store, id)) => self.av.send(Request::Restore(*store, id.clone(), None)),
            (12, RowMenu::Quarantine(store, id)) => {
                let av = self.av.clone();
                let (store, id) = (*store, id.clone());
                std::thread::spawn(move || {
                    if let Some(dir) = crate::win32::shell_run::pick_folder(hwnd, "Restore the file to…") {
                        av.send(Request::Restore(store, id, Some(dir)));
                    }
                });
            }
            (11, RowMenu::Quarantine(store, id)) => {
                let av = self.av.clone();
                let (store, id) = (*store, id.clone());
                std::thread::spawn(move || {
                    if crate::win32::shell_run::ask(hwnd, "Delete permanently", "Delete this quarantined file permanently? The encrypted copy is overwritten and removed. This cannot be undone.") {
                        av.send(Request::DeleteQuarantined(store, id));
                    }
                });
            }
            (20, RowMenu::Exception(id)) => self.av.send(Request::RemoveException(id.clone())),
            _ => {}
        }
        cx.notify();
    }

    fn sec_overview(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let s = self.av.shared.lock();
        let flagged_procs = s.procs.values().filter(|f| f.flagged()).count();
        let low_procs = s.procs.values().filter(|f| f.severity == Severity::Low).count();
        let confirmed = s.procs.values().filter(|f| f.assessment == crate::av::model::Assessment::Malicious).count();
        let (inv_n, inv_new, inv_flag, inv_removed, baseline, inv_sources) = s
            .persistence
            .as_ref()
            .map(|i| (i.entries.len(), i.entries.iter().filter(|e| e.change == "New").count(), i.entries.iter().filter(|e| e.finding.as_ref().is_some_and(|f| f.flagged())).count(), i.removed.len(), i.baseline_ms, i.sources.clone()))
            .unwrap_or_default();
        let drivers = s.drivers.len();
        let bad_drivers = s.drivers.iter().filter(|d| d.finding.is_some()).count();
        let weak = s.posture.iter().filter(|p| p.good == Some(false)).count();
        let job = s.job.as_ref().map(|j| {
            let j = j.lock();
            let p = &j.progress;
            (j.mode.label(), p.scanned.load(Ordering::Relaxed), p.seen.load(Ordering::Relaxed), p.flagged.load(Ordering::Relaxed), p.incomplete.load(Ordering::Relaxed), p.done.load(Ordering::Relaxed), j.cancelled, j.started_ms)
        });
        let channels = s.channels.clone();
        let ransom = (s.ransom_on, s.ransom_folders.len(), s.ransom_alerts.len(), s.ransom_overflows);
        let cases = s.cases.len();
        let total = s.procs_total;
        let partial = s.procs_partial;
        let pending = s.facts_pending;
        let admin = s.admin;
        let persist_running = s.persist_running;
        let integrity_running = s.integrity_running;
        let mem_n = s.mem.len();
        drop(s);
        let (mitre, mitre_win_mal, pedia, pedia_win) = crate::av::catalog::get().counts();
        let status_line = if confirmed > 0 {
            (0xff4d4d, format!("{confirmed} process(es) match a trusted malware indicator"))
        } else if flagged_procs + inv_flag + bad_drivers > 0 {
            (0xff9f43, format!("{} item(s) need review", flagged_procs + inv_flag + bad_drivers))
        } else {
            (0x6ccb5f, "No suspicious items in the checks that ran".to_string())
        };
        let rescan = |id: &'static str, label: &'static str, req: fn() -> Request, cx: &mut Context<Self>| button(id, label, false).on_click(cx.listener(move |this, _, _, cx| {
            this.av.send(req());
            cx.notify();
        }));
        let summary = card("Status")
            .child(div().flex().items_center().gap(px(8.)).child(div().size(px(10.)).rounded_full().bg(gpui::rgb(status_line.0))).child(div().text_size(px(15.)).child(status_line.1)))
            .child(kv("Processes inspected", format!("{total} ({partial} partially readable{})", if pending > 0 { format!(", {pending} files still being checked") } else { String::new() })))
            .child(kv("Suspicious processes", format!("{flagged_procs} need review · {low_procs} weak signals")))
            .child(kv("Autostart entries", if persist_running { "Scanning…".to_string() } else { format!("{inv_n} ({inv_new} new, {inv_removed} removed since baseline {}) · {inv_flag} flagged", util::fmt_time(baseline)) }))
            .child(kv("Kernel drivers", if integrity_running { "Checking…".to_string() } else { format!("{drivers} loaded · {bad_drivers} flagged · {weak} weakened protection setting(s)") }))
            .child(kv("Last file scan", match job {
                Some((m, sc, seen, fl, inc, done, cancelled, at)) => format!("{m} {} — {sc} files analyzed of {seen} seen, {fl} flagged, {inc} incomplete{}", util::fmt_time(at), if !done { " (running)" } else if cancelled { " (cancelled: not a complete scan)" } else { "" }),
                None => "Not run yet".into(),
            }))
            .child(kv("Resource cases", format!("{cases}")))
            .child(kv("Memory scans", format!("{mem_n} on request")))
            .child(kv("Running as administrator", if admin { "Yes" } else { "No — some processes, tasks and logs can't be read" }))
            .child(div().flex().flex_wrap().gap(px(8.)).pt(px(6.)).child(rescan("ov-persist", "Rescan autostart", || Request::ScanPersistence, cx)).child(rescan("ov-integ", "Recheck drivers & posture", || Request::ScanIntegrity, cx)).child(rescan("ov-logs", "Read event logs", || Request::ReadLogs, cx)).child(rescan("ov-baseline", "Accept autostart baseline", || Request::ResetBaseline, cx)));
        let on = ransom.0;
        let ransom_card = card("Ransomware folder monitor")
            .child(div().text_color(c(style::TEXT2)).child("Watches Documents, Desktop, Pictures, Videos and Music for mass changes, extension changes and ransom notes. Folder notifications carry no process ID: alerts list I/O-heavy processes as candidates only."))
            .child(kv("State", if on { format!("On — {} folders, {} alert(s){}", ransom.1, ransom.2, if ransom.3 > 0 { format!(", {} notification overflow(s)", ransom.3) } else { String::new() }) } else { "Off".into() }))
            .child(div().pt(px(4.)).flex().child(button("ov-ransom", if on { "Turn off" } else { "Turn on" }, false).on_click(cx.listener(move |this, _, _, cx| {
                super::prefs::set_raw("ransomWatch", if on { "0" } else { "1" });
                this.av.send(Request::RansomWatch(!on));
                cx.notify();
            }))));
        let mut coverage = card("Coverage (what was checked, what wasn't)");
        for (name, st, note) in &inv_sources {
            coverage = coverage.child(kv(*name, format!("{}{}", st.label(), if note.is_empty() { String::new() } else { format!(" — {note}") })));
        }
        for (name, st, note) in &channels {
            coverage = coverage.child(kv(format!("Event log: {name}"), format!("{}{}", st.label(), if note.is_empty() { String::new() } else { format!(" — {note}") })));
        }
        coverage = coverage
            .child(kv("Process history", "From snapshots while Rusk Manager runs; processes shorter than one update interval can be missed"))
            .child(kv("Per-process GPU history", "Not collected (coverage gap); CPU history is used"))
            .child(kv("Network", "Current TCP/UDP endpoints every 5 s (snapshot, no packet capture)"))
            .child(kv("Memory", "Targeted, on request only (right-click a process → Security → Scan memory)"))
            .child(kv("Prevention", "Not provided: Rusk Manager detects and responds after the fact; keep Microsoft Defender on"));
        let catalog = card("Threat reference catalog (2026-12-14)")
            .child(kv("MITRE ATT&CK software", format!("{mitre} records ({mitre_win_mal} Windows malware)")))
            .child(kv("Malpedia source IDs", format!("{pedia} ({pedia_win} Windows)")))
            .child(div().text_color(c(style::TEXT2)).child("Reference metadata: a name match is only a weak hint, never a verdict."));
        let disclaimer = div().text_size(px(12.)).text_color(c(style::TEXT2)).child("Rusk Manager finds suspicious signs and explains them; a heuristic finding is not proof of infection, and no tool finds every threat. Nothing is deleted or ended without your confirmation.");
        div()
            .id("sec-overview")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.sec_over_scroll)
            .p(px(16.))
            .gap(px(12.))
            .child(summary)
            .child(ransom_card)
            .child(coverage)
            .child(catalog)
            .child(disclaimer)
            .into_any_element()
    }

    /// Header, rows and an optional block above the header for one list tab.
    fn sec_build(&mut self, tab: SecTab, cx: &mut Context<Self>) -> (AnyElement, Vec<SecRow>, Option<AnyElement>) {
        let q = self.query.clone();
        let hit = |fields: &[&str]| q.is_empty() || fields.iter().any(|f| f.to_lowercase().contains(&q));
        let header = |cols: &[(&'static str, f32)]| -> AnyElement {
            let mut h = div().flex().flex_none().pl(px(8.)).border_b_1().border_color(c(style::LINE));
            let n = cols.len();
            for (k, (t, w)) in cols.iter().enumerate() {
                h = if k + 1 == n { h.child(div().flex_1().child(table::header(t, 200.0, false, None, 32.0).w_full())) } else { h.child(table::header(t, *w, false, None, 32.0)) };
            }
            h.into_any_element()
        };
        let mut rows = Vec::new();
        let s = self.av.shared.lock();
        let out = match tab {
            SecTab::Detections => {
                let mut all: Vec<(Finding, RowMenu, bool)> = Vec::new();
                // One row per program (several processes of one image collapse, highest score kept).
                let mut by_image: std::collections::HashMap<String, ((u32, i64), usize)> = std::collections::HashMap::new();
                for (k, f) in &s.procs {
                    if f.score < 20 {
                        continue;
                    }
                    let id = if f.path.is_empty() { f.name.to_lowercase() } else { f.path.to_lowercase() };
                    let e = by_image.entry(id).or_insert((*k, 0));
                    e.1 += 1;
                    if s.procs.get(&e.0).is_some_and(|g| g.score < f.score) {
                        e.0 = *k;
                    }
                }
                for (_, (k, count)) in by_image {
                    if let Some(f) = s.procs.get(&k) {
                        let mut f = f.clone();
                        if count > 1 {
                            f.name = format!("{} ({count} processes)", f.name);
                        }
                        all.push((f, RowMenu::Process(k), s.suppressed.contains(&k)));
                    }
                }
                let now = util::now_ms();
                let excepted = |path: &str| !path.is_empty() && s.exceptions.iter().any(|e| e.active(now) && e.scope == path.to_lowercase());
                if let Some(inv) = &s.persistence {
                    for e in &inv.entries {
                        if let Some(f) = &e.finding {
                            if f.score >= 20 {
                                let muted = excepted(&e.target) || excepted(&e.id);
                                all.push((f.clone(), RowMenu::Persistence { id: e.id.clone(), removable: e.removal != crate::av::persistence::Removal::None, target: e.target.clone() }, muted));
                            }
                        }
                    }
                }
                for d in &s.drivers {
                    if let Some(f) = &d.finding {
                        all.push((f.clone(), RowMenu::File { path: d.path.clone(), rules: Vec::new() }, excepted(&d.path)));
                    }
                }
                for f in &s.host {
                    all.push((f.clone(), RowMenu::None, false));
                }
                let running: std::collections::HashSet<String> = s.procs.values().filter(|f| f.score >= 20).map(|f| f.path.to_lowercase()).collect();
                if let Some(j) = &s.job {
                    for r in &j.lock().results {
                        // A running program is listed once, as its process (file + behavior).
                        if running.contains(&r.path.to_lowercase()) {
                            continue;
                        }
                        if let Some(f) = &r.finding {
                            all.push((f.clone(), RowMenu::File { path: r.path.clone(), rules: f.rule_ids().iter().map(|r| r.to_string()).collect() }, excepted(&r.path)));
                        }
                    }
                }
                all.sort_by(|a, b| b.0.score.cmp(&a.0.score));
                for (f, menu, muted) in all {
                    let kind = match &f.subject {
                        Subject::Process { pid, .. } => format!("Process {pid}"),
                        Subject::File(_) => "File".into(),
                        Subject::Persistence(_) => "Autostart".into(),
                        Subject::Driver(_) => "Driver".into(),
                        Subject::Host => "Setting".into(),
                    };
                    if !hit(&[&f.name, &f.path, &kind, &top_reason(&f)]) {
                        continue;
                    }
                    let detail = match &f.subject {
                        Subject::Process { pid, create } => Detail::Process((*pid, *create)),
                        _ => Detail::Finding(Box::new(f.clone())),
                    };
                    rows.push(SecRow {
                        cells: vec![
                            (f.severity.label().into(), 110.0),
                            (format!("{}{}", f.score, if muted { " · muted" } else { "" }).into(), 80.0),
                            (kind.into(), 110.0),
                            (util::redact(&f.name).into(), 200.0),
                            (top_reason(&f).into(), 340.0),
                            (util::redact(&f.path).into(), 0.0),
                        ],
                        sev: Some(f.severity),
                        muted,
                        action: RowAction::Detail(detail),
                        menu,
                    });
                }
                (header(&[("Severity", 110.0), ("Score", 80.0), ("Type", 110.0), ("Name", 200.0), ("Main reason", 340.0), ("Path", 0.0)]), None)
            }
            SecTab::Autostart => {
                let top = s.persistence.as_ref().map(|inv| {
                    div()
                        .flex()
                        .flex_none()
                        .gap(px(16.))
                        .px(px(16.))
                        .py(px(8.))
                        .text_size(px(12.))
                        .text_color(c(style::TEXT2))
                        .child(format!("{} entries · baseline {} (first snapshot is not necessarily clean) · removed since baseline: {}", inv.entries.len(), util::fmt_time(inv.baseline_ms), if inv.removed.is_empty() { "none".to_string() } else { inv.removed.iter().take(6).map(|(k, n)| format!("{k}: {n}")).collect::<Vec<_>>().join(", ") }))
                        .into_any_element()
                });
                if let Some(inv) = &s.persistence {
                    let mut list: Vec<&crate::av::persistence::Entry> = inv.entries.iter().collect();
                    list.sort_by_key(|e| (std::cmp::Reverse(e.finding.as_ref().map(|f| f.score).unwrap_or(0)), e.change != "New", e.kind));
                    for e in list {
                        if !hit(&[&e.name, &e.command, e.kind, &e.location, &e.target]) {
                            continue;
                        }
                        let sev = e.finding.as_ref().map(|f| f.severity);
                        rows.push(SecRow {
                            cells: vec![
                                (sev.map(|s| s.label()).unwrap_or("").into(), 110.0),
                                (format!("{}{}", e.change, if e.enabled { "" } else { " · disabled" }).into(), 120.0),
                                (e.kind.into(), 170.0),
                                (util::redact(&e.name).into(), 230.0),
                                (e.signer.clone().into(), 230.0),
                                (util::redact(&e.command).into(), 0.0),
                            ],
                            sev,
                            muted: !e.enabled,
                            action: e.finding.clone().map(|f| RowAction::Detail(Detail::Finding(Box::new(f)))).unwrap_or(RowAction::None),
                            menu: RowMenu::Persistence { id: e.id.clone(), removable: e.removal != crate::av::persistence::Removal::None, target: e.target.clone() },
                        });
                    }
                }
                (header(&[("Severity", 110.0), ("Change", 120.0), ("Kind", 170.0), ("Name", 230.0), ("Signature", 230.0), ("Command / value", 0.0)]), top)
            }
            SecTab::Files => {
                let top = s.job.as_ref().map(|j| {
                    let j = j.lock();
                    let p = &j.progress;
                    let done = p.done.load(Ordering::Relaxed);
                    let cur = p.current.lock().clone();
                    let line = format!(
                        "{} — {} · {} analyzed / {} seen · {} flagged · {} incomplete · {} MB{}",
                        j.mode.label(),
                        if done { if j.cancelled { "cancelled (incomplete scan)" } else { "finished" } } else { "running" },
                        p.scanned.load(Ordering::Relaxed),
                        p.seen.load(Ordering::Relaxed),
                        p.flagged.load(Ordering::Relaxed),
                        p.incomplete.load(Ordering::Relaxed),
                        p.bytes.load(Ordering::Relaxed) >> 20,
                        if done { String::new() } else { format!(" · {}", util::redact(&cur)) }
                    );
                    div().flex().flex_col().flex_none().gap(px(2.)).px(px(16.)).py(px(8.)).text_size(px(12.)).child(line).child(div().text_color(c(style::TEXT2)).child(format!("Roots: {} · Limits: {}", j.roots.iter().map(|r| util::redact(r)).collect::<Vec<_>>().join(", "), j.limits))).into_any_element()
                });
                if let Some(j) = &s.job {
                    let j = j.lock();
                    let mut list: Vec<&crate::av::filescan::FileResult> = j.results.iter().collect();
                    list.sort_by_key(|r| std::cmp::Reverse(r.finding.as_ref().map(|f| f.score).unwrap_or(0)));
                    for r in list {
                        // Running programs: show the process finding (it adds network, autostart…).
                        let proc_f = s.procs.values().filter(|f| !r.path.is_empty() && f.path.eq_ignore_ascii_case(&r.path)).max_by_key(|f| f.score).cloned();
                        let r = &{
                            let mut r = r.clone();
                            if let Some(pf) = proc_f.filter(|pf| pf.score > r.finding.as_ref().map(|f| f.score).unwrap_or(0)) {
                                r.note = format!("Running — {}", top_reason(&pf));
                                r.finding = Some(pf);
                            }
                            r
                        };
                        let reason = r.finding.as_ref().map(|f| if r.note.starts_with("Running") { r.note.clone() } else { top_reason(f) }).unwrap_or_else(|| r.note.clone());
                        if !hit(&[&r.path, &reason, r.kind]) {
                            continue;
                        }
                        let sev = r.finding.as_ref().map(|f| f.severity);
                        rows.push(SecRow {
                            cells: vec![(sev.map(|s| s.label()).unwrap_or("").into(), 110.0), (r.state.label().into(), 150.0), (util::file_name(&r.path).to_string().into(), 220.0), (r.kind.into(), 160.0), (reason.into(), 320.0), (util::redact(&r.path).into(), 0.0)],
                            sev,
                            muted: r.finding.is_none(),
                            action: r.finding.clone().map(|f| RowAction::Detail(Detail::Finding(Box::new(f)))).unwrap_or(RowAction::None),
                            menu: RowMenu::File { path: r.path.clone(), rules: r.finding.as_ref().map(|f| f.rule_ids().iter().map(|x| x.to_string()).collect()).unwrap_or_default() },
                        });
                    }
                }
                let top = top.or_else(|| Some(div().px(px(16.)).py(px(10.)).text_size(px(12.)).text_color(c(style::TEXT2)).child("No scan yet. Quick scan: Downloads, Desktop, Temp, Startup, Public, ProgramData / AppData roots, running programs from user folders and autostart targets. Full scan: all fixed drives. Custom scan: a folder you choose.").into_any_element()));
                (header(&[("Severity", 110.0), ("State", 150.0), ("File", 220.0), ("Type", 160.0), ("Reason", 320.0), ("Path", 0.0)]), top)
            }
            SecTab::Network => {
                let names: std::collections::HashMap<u32, &str> = self.snap.procs.iter().map(|p| (p.pid, p.name.as_str())).collect();
                let mut list: Vec<&crate::av::network::Conn> = s.conns.iter().collect();
                list.sort_by_key(|c| (!c.external, c.state != "Established", c.pid));
                for cn in list {
                    let name = names.get(&cn.pid).copied().unwrap_or("?");
                    if !hit(&[name, &cn.remote, &cn.local, &cn.pid.to_string()]) {
                        continue;
                    }
                    let key = self.snap.procs.iter().find(|p| p.pid == cn.pid).map(|p| (p.pid, p.create));
                    rows.push(SecRow {
                        cells: vec![(name.to_string().into(), 200.0), (cn.pid.to_string().into(), 70.0), (cn.proto.into(), 70.0), (cn.local.clone().into(), 220.0), (cn.remote.clone().into(), 240.0), (format!("{}{}", cn.state, if cn.external { " · external" } else { "" }).into(), 0.0)],
                        sev: None,
                        muted: !cn.external,
                        action: key.map(|k| RowAction::Detail(Detail::Process(k))).unwrap_or(RowAction::None),
                        menu: key.map(RowMenu::Process).unwrap_or(RowMenu::None),
                    });
                }
                (header(&[("Process", 200.0), ("PID", 70.0), ("Protocol", 70.0), ("Local", 220.0), ("Remote", 240.0), ("State", 0.0)]), Some(div().px(px(16.)).py(px(8.)).text_size(px(12.)).text_color(c(style::TEXT2)).child("Current connections (refreshed every 5 s). Connections opened and closed between refreshes are not seen.").into_any_element()))
            }
            SecTab::Integrity => {
                for p in &s.posture {
                    if !hit(&[p.name, &p.state]) {
                        continue;
                    }
                    rows.push(SecRow {
                        cells: vec![(match p.good { Some(true) => "OK", Some(false) => "Weakened", None => "Unknown" }.into(), 110.0), ("Setting".into(), 110.0), (p.name.into(), 280.0), (p.state.clone().into(), 260.0), (p.note.into(), 0.0)],
                        sev: if p.good == Some(false) { Some(Severity::Medium) } else { None },
                        muted: p.good != Some(false),
                        action: RowAction::None,
                        menu: RowMenu::None,
                    });
                }
                let mut ds: Vec<&crate::av::integrity::Driver> = s.drivers.iter().collect();
                ds.sort_by_key(|d| std::cmp::Reverse(d.finding.as_ref().map(|f| f.score).unwrap_or(0)));
                for d in ds {
                    if !hit(&[&d.path, &d.signer]) {
                        continue;
                    }
                    let sev = d.finding.as_ref().map(|f| f.severity);
                    rows.push(SecRow {
                        cells: vec![(sev.map(|s| s.label()).unwrap_or("").into(), 110.0), ("Driver".into(), 110.0), (util::file_name(&d.path).to_string().into(), 280.0), (d.signer.clone().into(), 260.0), (util::redact(&d.path).into(), 0.0)],
                        sev,
                        muted: sev.is_none(),
                        action: d.finding.clone().map(|f| RowAction::Detail(Detail::Finding(Box::new(f)))).unwrap_or(RowAction::None),
                        menu: RowMenu::File { path: d.path.clone(), rules: Vec::new() },
                    });
                }
                (header(&[("State", 110.0), ("Type", 110.0), ("Name", 280.0), ("Value / signature", 260.0), ("Details", 0.0)]), Some(div().px(px(16.)).py(px(8.)).text_size(px(12.)).text_color(c(style::TEXT2)).child("Checked from user mode: a compromised kernel can hide drivers or lie about settings. For serious doubts use Microsoft Defender Offline.").into_any_element()))
            }
            SecTab::Activity => {
                for a in s.ransom_alerts.iter().rev() {
                    rows.push(SecRow {
                        cells: vec![(util::fmt_time(a.at_ms).into(), 150.0), ("Ransomware candidate".into(), 170.0), (a.folder.clone().into(), 200.0), (format!("{} documents changed, {} extension changes, {} note-like files in {} folders · I/O candidates (not proven): {}", a.changed, a.renamed_ext, a.notes, a.dirs, a.candidates.join(", ")).into(), 0.0)],
                        sev: None,
                        muted: false,
                        action: RowAction::None,
                        menu: RowMenu::None,
                    });
                }
                for cs in &s.cases {
                    rows.push(SecRow {
                        cells: vec![(util::fmt_time(cs.t1_ms).into(), 150.0), (format!("Resource case: {}", cs.phase).into(), 170.0), (format!("{} (PID {})", cs.name, cs.key.0).into(), 200.0), (cs.describe().into(), 0.0)],
                        sev: None,
                        muted: false,
                        action: RowAction::Detail(Detail::Process(cs.key)),
                        menu: RowMenu::Process(cs.key),
                    });
                }
                for e in &s.timeline {
                    if !hit(&[&e.kind, &e.text, e.source, &e.pid.to_string()]) {
                        continue;
                    }
                    rows.push(SecRow {
                        cells: vec![(util::fmt_time(e.at_ms).into(), 150.0), (e.kind.clone().into(), 170.0), (format!("{}{}", e.source, if e.pid > 0 { format!(" · PID {}", e.pid) } else { String::new() }).into(), 200.0), (util::redact(&e.text).into(), 0.0)],
                        sev: None,
                        muted: e.source == "Snapshot",
                        action: RowAction::None,
                        menu: RowMenu::None,
                    });
                }
                (header(&[("Time", 150.0), ("Event", 170.0), ("Source", 200.0), ("Details", 0.0)]), None)
            }
            SecTab::Quarantine => {
                for q in &s.quarantine {
                    if !hit(&[&q.original, &q.sha256]) {
                        continue;
                    }
                    let extra = format!("{}{}{}", if q.streams > 0 { format!("{} stream(s) · ", q.streams) } else { String::new() }, if q.links.is_empty() { String::new() } else { format!("{} hard link(s) · ", q.links.len()) }, if q.removed > 0 { format!("{} autostart entr{} removed · ", q.removed, if q.removed == 1 { "y" } else { "ies" }) } else { String::new() });
                    rows.push(SecRow {
                        cells: vec![
                            (util::fmt_time(q.at_ms).into(), 150.0),
                            (util::file_name(&q.original).to_string().into(), 180.0),
                            (q.state.clone().into(), 170.0),
                            (q.store.label().into(), 160.0),
                            (q.integrity.into(), 180.0),
                            (format!("{extra}{}", util::redact(&q.original)).into(), 0.0),
                        ],
                        sev: None,
                        muted: false,
                        action: RowAction::None,
                        menu: RowMenu::Quarantine(q.store, q.id.clone()),
                    });
                }
                (header(&[("Quarantined", 150.0), ("File", 180.0), ("State", 170.0), ("Store", 160.0), ("Container", 180.0), ("Original location", 0.0)]), Some(div().px(px(16.)).py(px(8.)).text_size(px(12.)).text_color(c(style::TEXT2)).child("Each file is encrypted (AES-256, own key, HMAC-authenticated) in a folder only administrators can open, with execution denied. Right-click to restore (original place or another folder) or delete permanently.").into_any_element()))
            }
            SecTab::Exceptions => {
                for e in &s.exceptions {
                    rows.push(SecRow {
                        cells: vec![
                            (util::fmt_time(e.created_ms).into(), 150.0),
                            (if e.kind == crate::av::exceptions::Kind::DisableRule { "Rule disabled" } else { "Alert muted" }.into(), 120.0),
                            (e.rule.clone().unwrap_or_else(|| "all rules".into()).into(), 160.0),
                            (if e.sha256.is_some() { "this exact file (SHA-256)" } else { "path" }.into(), 170.0),
                            (e.reason.clone().into(), 260.0),
                            (util::redact(&e.scope).into(), 0.0),
                        ],
                        sev: None,
                        muted: !e.active(util::now_ms()),
                        action: RowAction::None,
                        menu: RowMenu::Exception(e.id.clone()),
                    });
                }
                (header(&[("Created", 150.0), ("Kind", 120.0), ("Rule", 160.0), ("Matches", 170.0), ("Reason", 260.0), ("Scope", 0.0)]), Some(div().px(px(16.)).py(px(8.)).text_size(px(12.)).text_color(c(style::TEXT2)).child("A muted item is still checked and listed under Detections; a file that changes (new SHA-256) is judged again. Right-click to remove an exception.").into_any_element()))
            }
            SecTab::Catalog => {
                let cat = crate::av::catalog::get();
                for e in cat.search(&q, 2000) {
                    rows.push(SecRow {
                        cells: vec![
                            (e.id.clone().into(), 150.0),
                            (if e.source == crate::av::catalog::Source::Mitre { "MITRE ATT&CK" } else { "Malpedia" }.into(), 110.0),
                            (e.kind.clone().into(), 80.0),
                            (e.name.clone().into(), 220.0),
                            (e.aliases.iter().filter(|a| **a != e.name).take(6).cloned().collect::<Vec<_>>().join(", ").into(), 260.0),
                            (if e.selected.is_empty() { e.techniques.iter().take(8).cloned().collect::<Vec<_>>().join(", ") } else { e.selected.join(", ") }.into(), 0.0),
                        ],
                        sev: None,
                        muted: false,
                        action: RowAction::Url(e.url()),
                        menu: RowMenu::None,
                    });
                }
                (header(&[("ID", 150.0), ("Source", 110.0), ("Type", 80.0), ("Name", 220.0), ("Aliases", 260.0), ("Techniques", 0.0)]), Some(div().px(px(16.)).py(px(8.)).text_size(px(12.)).text_color(c(style::TEXT2)).child("Reference metadata from Malpedia and MITRE ATT&CK (snapshot 2026-12-14). Use the search box to filter; click a row to open its source page. Names are not detection signatures.").into_any_element()))
            }
            SecTab::Overview => (div().into_any_element(), None),
        };
        drop(s);
        let _ = cx;
        (out.0, rows, out.1)
    }

    /// The details dialog of a finding (process or other subject).
    pub(super) fn render_sec_detail(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let d = self.sec_detail.clone()?;
        let s = self.av.shared.lock();
        let (finding, key) = match &d {
            Detail::Process(k) => (s.procs.get(k).cloned(), Some(*k)),
            Detail::Finding(f) => (Some((**f).clone()), None),
        };
        let proc_ = key.and_then(|k| self.snap.procs.iter().find(|p| (p.pid, p.create) == k).cloned());
        let file = proc_.as_ref().and_then(|p| s.file_info.get(&p.info.path.to_lowercase()).cloned());
        let cmd = key.and_then(|k| s.cmdlines.get(&k).cloned()).unwrap_or_default();
        let conns: Vec<String> = proc_.as_ref().map(|p| s.conns.iter().filter(|c| c.pid == p.pid && c.state != "Time wait").take(8).map(|c| format!("{} {} → {} ({})", c.proto, c.local, if c.remote.is_empty() { "—" } else { &c.remote }, c.state)).collect()).unwrap_or_default();
        let autostart: Vec<String> = proc_.as_ref().and_then(|p| s.persistence.as_ref().map(|inv| inv.entries.iter().filter(|e| !p.info.path.is_empty() && e.target.eq_ignore_ascii_case(&p.info.path)).map(|e| format!("{}: {}", e.kind, e.name)).collect())).unwrap_or_default();
        let mem = key.and_then(|k| s.mem.get(&k).cloned());
        let mem_running = key.is_some_and(|k| s.mem_running.contains(&k));
        let suppressed = key.is_some_and(|k| s.suppressed.contains(&k));
        drop(s);
        let cat = crate::av::catalog::get();
        let title = finding.as_ref().map(|f| util::redact(&f.name)).or_else(|| proc_.as_ref().map(|p| p.name.clone())).unwrap_or_default();
        let mut body = div().flex().flex_col().gap(px(10.)).text_size(px(13.));
        if let Some(f) = &finding {
            body = body
                .child(div().flex().gap(px(16.)).items_center().child(sev_chip(f.severity)).child(format!("Score {}", f.score)).child(format!("Confidence {}", f.confidence.label())).when(suppressed, |el| el.child(div().text_color(c(style::TEXT2)).child("Muted by an exception"))))
                .child(kv("Assessment", f.assessment.label()))
                .child(kv("Category", f.category.label()))
                .child(kv("Recommended", f.severity.action()))
                .child(kv("Rule set", f.ruleset));
        } else {
            body = body.child(div().text_color(c(style::TEXT2)).child("No indicators in the checks that ran for this process."));
        }
        if let Some(p) = &proc_ {
            let parent = self.snap.procs.iter().find(|q| q.pid == p.ppid && q.create <= p.create).map(|q| format!("{} (PID {})", q.name, q.pid)).unwrap_or_else(|| format!("PID {} (exited or reused: unknown)", p.ppid));
            body = body
                .child(kv("Process", format!("{} · PID {} · started {}", p.name, p.pid, util::fmt_time(util::filetime_ms(p.create)))))
                .child(kv("Image", if p.info.path.is_empty() { "Unavailable (access denied)".to_string() } else { util::redact(&p.info.path) }))
                .child(kv("Parent", parent))
                .child(kv("User", if p.info.user_full.is_empty() { "—".to_string() } else { util::redact(&p.info.user_full) }));
            if let Some((sig, sha, orig)) = &file {
                body = body.child(kv("Signature", sig.clone())).child(kv("SHA-256", sha.clone().unwrap_or_else(|| "Not computed (only for files in user folders)".into()))).when(!orig.is_empty(), |el| el.child(kv("Original file name", orig.clone())));
            }
            if !cmd.is_empty() {
                body = body.child(kv("Command line", util::redact(&cmd.chars().take(600).collect::<String>())));
            }
            body = body
                .child(kv("Network", if conns.is_empty() { "No current connections".to_string() } else { conns.join("\n") }))
                .child(kv("Autostart", if autostart.is_empty() { "Not referenced by an autostart entry".to_string() } else { autostart.join("; ") }))
                .child(kv(
                    "Memory analysis",
                    if mem_running {
                        "Scanning…".to_string()
                    } else {
                        match &mem {
                            Some(m) if m.ok => format!("Scanned {}: {} regions, {} private executable ({} KB), {} RWX, {} PE image(s) in private memory, {} of {} threads outside modules, {} modules ({} untrusted, {} deleted){}{}", util::fmt_time(m.at_ms), m.regions, m.private_exec, m.private_exec_kb, m.rwx, m.pe_in_private.len(), m.unbacked_threads.len(), m.threads, m.modules, m.untrusted_modules.len(), m.deleted_modules.len(), if m.hollowed_main { " · HOLLOWED MAIN IMAGE" } else { "" }, if m.jit { " · JIT host: executable private memory is normal here" } else { "" }),
                            Some(m) => format!("Not performed: {}", m.error),
                            None => "Not performed (auto for High / Critical, or on request)".to_string(),
                        }
                    },
                ));
        } else if let Some(f) = &finding {
            if !f.path.is_empty() {
                body = body.child(kv("Path", util::redact(&f.path)));
            }
        }
        if let Some(f) = &finding {
            body = body.child(div().pt(px(6.)).font_weight(gpui::FontWeight::SEMIBOLD).child("Evidence"));
            for sg in &f.signals {
                let tech = sg.technique.map(|t| format!("  ·  MITRE {t}{}", cat.technique_name(t).map(|n| format!(" {n}")).unwrap_or_default())).unwrap_or_default();
                body = body.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .p(px(10.))
                        .rounded(px(4.))
                        .bg(c(0x323232))
                        .child(div().flex().gap(px(8.)).child(div().font_family(style::FONT_LIST).text_color(c(style::TEXT2)).child(format!("[{}]", sg.rule_id))).child(div().flex_1().child(sg.title.clone())).child(div().text_color(c(style::TEXT2)).child(format!("+{} · {}", sg.weight, sg.family.label()))))
                        .when(!sg.evidence.is_empty() || !tech.is_empty(), |el| el.child(div().text_size(px(12.)).text_color(c(style::TEXT2)).child(format!("{}{}", util::redact(&sg.evidence), tech)))),
                );
            }
            if !f.limitations.is_empty() {
                body = body.child(div().pt(px(6.)).font_weight(gpui::FontWeight::SEMIBOLD).child("Data limitations"));
                for l in &f.limitations {
                    body = body.child(div().text_color(c(style::TEXT2)).child(format!("•  {l}")));
                }
            }
        }
        // Footer actions.
        let path = proc_.as_ref().map(|p| p.info.path.clone()).or_else(|| finding.as_ref().map(|f| f.path.clone())).unwrap_or_default();
        let rules: Vec<String> = finding.as_ref().map(|f| f.rule_ids().iter().map(|r| r.to_string()).collect()).unwrap_or_default();
        let mut footer = div().flex().flex_wrap().justify_end().gap(px(8.)).p(px(16.)).bg(c(0x202020)).border_t_1().border_color(c(0x1d1d1d));
        if let Some(k) = key {
            footer = footer.child(button("det-mem", if mem_running { "Scanning memory…" } else { "Scan memory" }, false).on_click(cx.listener(move |this, _, _, cx| {
                this.av.send(Request::MemoryScan(k.0, k.1));
                cx.notify();
            })));
        }
        if !path.is_empty() {
            let (p1, p2, p3, r3) = (path.clone(), path.clone(), path.clone(), rules.clone());
            let pids: Vec<u32> = self.snap.procs.iter().filter(|p| p.info.path.eq_ignore_ascii_case(&path)).map(|p| p.pid).collect();
            footer = footer
                .child(button("det-loc", "Open file location", false).on_click(move |_, _, _| crate::win32::shell_run::reveal(&p1)))
                .child(button("det-def", "Scan with Defender", false).on_click(move |_, _, _| crate::win32::shell_run::defender_scan(&p2)))
                .child(button("det-q", "Quarantine…", false).on_click(cx.listener(move |this, _, _, cx| {
                    this.sec_quarantine(p3.clone(), r3.clone(), pids.clone(), cx);
                    this.sec_detail = None;
                    cx.notify();
                })));
        }
        if let (Some(k), true) = (key, finding.is_some()) {
            footer = footer.child(button("det-nv", "Not a virus?", false).on_click(cx.listener(move |this, _, _, cx| {
                this.sec_not_virus(k, cx);
                this.sec_detail = None;
                cx.notify();
            })));
        }
        footer = footer.child(button("det-close", "Close", true).on_click(cx.listener(|this, _, _, cx| {
            this.sec_detail = None;
            cx.notify();
        })));
        let panel = div()
            .id("sec-detail")
            .flex()
            .flex_col()
            .w(px(760.))
            .max_h(gpui::relative(0.88))
            .bg(style::pick(0x2b2b2b, 0xffffff))
            .border_1()
            .border_color(c(0x3a3a3a))
            .rounded(px(8.))
            .overflow_hidden()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(div().flex().items_center().gap(px(10.)).px(px(20.)).pt(px(18.)).pb(px(10.)).child(glyph(0xE7BA, 18., gpui::rgb(finding.as_ref().map(|f| sev_color(f.severity)).unwrap_or(0x9e9e9e)))).child(div().text_size(px(18.)).font_weight(gpui::FontWeight::SEMIBOLD).truncate().child(title)))
            .child(div().id("sec-detail-body").flex_1().min_h_0().overflow_y_scroll().track_scroll(&self.sec_detail_scroll).px(px(20.)).pb(px(16.)).child(body))
            .child(footer);
        Some(
            div()
                .id("sec-detail-overlay")
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::rgba(0x0000004d))
                .occlude()
                .on_mouse_down(MouseButton::Left, cx.listener(|this, _, _, cx| {
                    this.sec_detail = None;
                    cx.notify();
                }))
                .child(panel)
                .with_animation(("sec-detail", self.sec_detail_gen), Animation::new(Duration::from_millis(160)).with_easing(super::anim::decelerate()), |el, t| el.opacity(t))
                .into_any_element(),
        )
    }

    pub(super) fn sec_window_hooks(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let _ = (window, cx);
    }
}

fn check_row(id: &'static str, on: bool, enabled: bool, label: String) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .flex()
        .items_start()
        .gap(px(10.))
        .py(px(4.))
        .when(!enabled, |el| el.opacity(0.5))
        .child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .mt(px(1.))
                .size(px(18.))
                .rounded(px(4.))
                .border_1()
                .border_color(if on { style::accent_light() } else { c(0x8a8a8a) })
                .when(on, |el| el.bg(style::accent_light()).child(glyph(style::g::CHECK, 11., c(0x000000)))),
        )
        .child(div().flex_1().min_w_0().child(label))
}

