//! The Rusk Manager window: title bar with search, navigation pane, page frame, and the state
//! fed by the sampler thread.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gpui::{
    div, img, prelude::*, px, svg, Animation, AnimationExt, AnyElement, Context, Entity, FocusHandle, MouseButton, SharedString, UniformListScrollHandle, Window,
    WindowControlArea,
};

use super::style::{self, c, g, glyph};
use super::text_input::{InputEvent, TextInput};
use crate::win32::sys::{Msg, Snapshot, Statics};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Processes,
    Performance,
    History,
    Startup,
    Users,
    Details,
    Services,
    Security,
    Settings,
}

impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Page::Processes => "Processes",
            Page::Performance => "Performance",
            Page::History => "App history",
            Page::Startup => "Startup apps",
            Page::Users => "Users",
            Page::Details => "Details",
            Page::Services => "Services",
            Page::Security => "Security",
            Page::Settings => "Settings",
        }
    }
    fn icon(self) -> u32 {
        match self {
            Page::Processes => g::PROCESSES,
            Page::Performance => g::PERFORMANCE,
            Page::History => g::HISTORY,
            Page::Startup => g::STARTUP,
            Page::Users => g::USERS,
            Page::Details => g::DETAILS,
            Page::Services => g::SERVICES,
            Page::Security => 0xEA18,
            Page::Settings => g::SETTINGS,
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Page::Processes => "processes",
            Page::Performance => "performance",
            Page::History => "history",
            Page::Startup => "startup",
            Page::Users => "users",
            Page::Details => "details",
            Page::Services => "services",
            Page::Security => "security",
            Page::Settings => "settings",
        }
    }
    fn from_key(k: &str) -> Page {
        [Page::Processes, Page::Performance, Page::History, Page::Startup, Page::Users, Page::Details, Page::Services, Page::Security, Page::Settings].into_iter().find(|p| p.key() == k).unwrap_or(Page::Processes)
    }
}

pub const HISTORY_LEN: usize = 61;

/// The last 60 seconds of one value.
#[derive(Clone, Default)]
pub struct Ring(pub VecDeque<f32>);

impl Ring {
    pub fn push(&mut self, v: f32) {
        if self.0.len() == HISTORY_LEN {
            self.0.pop_front();
        }
        self.0.push_back(v);
    }
    pub fn last(&self) -> f32 {
        self.0.back().copied().unwrap_or(0.0)
    }
    pub fn max(&self) -> f32 {
        self.0.iter().cloned().fold(0.0, f32::max)
    }
}

#[derive(Default)]
pub struct History {
    pub cpu: Ring,
    pub cores: Vec<Ring>,
    pub cpu_kernel: Ring,
    pub cores_kernel: Vec<Ring>,
    pub mem: Ring,
    pub disk_active: Vec<Ring>,
    pub disk_read: Vec<Ring>,
    pub disk_write: Vec<Ring>,
    pub net_send: HashMap<u64, Ring>,
    pub net_recv: HashMap<u64, Ring>,
    pub gpu_engines: Vec<[Ring; 4]>,
    pub gpu_dedicated: Vec<Ring>,
    pub gpu_shared: Vec<Ring>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Summary {
    List,
    Graph,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PerfSel {
    Cpu,
    Memory,
    Disk(usize),
    Net(u64),
    Gpu(usize),
}

pub struct Rusk {
    pub(super) page: Page,
    pub(super) nav_open: bool,
    pub(super) nav_anim: usize,
    pub(super) search: Entity<TextInput>,
    pub(super) query: String,
    /// Search focus line: (focused, animation sequence).
    search_line: (bool, u64),
    pub(super) focus: FocusHandle,
    pub(super) hwnd: isize,
    pub(super) statics: Arc<Statics>,
    pub(super) snap: Arc<Snapshot>,
    pub(super) hist: History,
    /// Snapshots received (scrolls the graphs' grid).
    pub(super) ticks: u64,
    pub(super) interval: Arc<AtomicU64>,
    // Processes
    pub(super) groups: Vec<super::processes::Group>,
    pub(super) proc_rows: Vec<super::processes::Row>,
    pub(super) proc_sort: (super::processes::Col, bool),
    pub(super) expanded: HashSet<(u32, i64)>,
    pub(super) proc_sel: Option<(u32, i64)>,
    /// Security engine, and its process findings (score ≥ 20, not muted by an exception).
    pub(super) av: crate::av::engine::Handle,
    pub(super) findings: HashMap<(u32, i64), crate::av::model::Finding>,
    pub(super) sec_tab: super::security::SecTab,
    pub(super) sec_rows: Vec<super::security::SecRow>,
    pub(super) sec_scroll: UniformListScrollHandle,
    pub(super) sec_sel: Option<usize>,
    pub(super) sec_detail: Option<super::security::Detail>,
    pub(super) sec_detail_gen: usize,
    pub(super) sec_detail_scroll: gpui::ScrollHandle,
    pub(super) sec_over_scroll: gpui::ScrollHandle,
    pub(super) toast_timer: i64,
    pub(super) q_plan: Option<super::security::QPlan>,
    /// Services per hosting PID (display name, service name), shown under their processes.
    pub(super) proc_services: HashMap<u32, Vec<(String, String)>>,
    pub(super) svc_sel: Option<(u32, String)>,
    /// Type-to-select prefix and when the last letter came.
    pub(super) type_buf: String,
    pub(super) type_at: std::time::Instant,
    pub(super) proc_scroll: UniformListScrollHandle,
    /// Processes columns: order and widths, and a header being dragged.
    pub(super) proc_cols: Vec<(super::processes::Col, f32)>,
    pub(super) col_drag: Option<super::processes::ColDrag>,
    pub(super) col_click_suppress: bool,
    /// Resource values: Memory / Disk / Network shown as percents.
    pub(super) res_pct: [bool; 3],
    // Performance
    pub(super) perf_sel: PerfSel,
    pub(super) cpu_logical: bool,
    /// Performance summary views (the list alone / the graph alone), Hide graphs, kernel times.
    pub(super) summary: Option<Summary>,
    pub(super) hide_graphs: bool,
    pub(super) kernel_times: bool,
    /// Scrollbar under the pointer, and the one being dragged (handle, grab offset in px).
    pub(super) sb_hover: Option<&'static str>,
    pub(super) sb_drag: Option<(&'static str, gpui::ScrollHandle, f32, f32)>,
    pub(super) sb_fade: u64,
    pub(super) sb_last: Option<&'static str>,
    pub(super) arrow_seq: u64,
    pub(super) arrow_hold: Option<u64>,
    // Settings: open drop-down, element bounds, collapsed expanders, page scroll.
    pub(super) combo: Option<super::settings::ComboOpen>,
    pub(super) combo_gen: usize,
    pub(super) bounds: std::rc::Rc<std::cell::RefCell<HashMap<&'static str, gpui::Bounds<gpui::Pixels>>>>,
    pub(super) collapsed: HashSet<&'static str>,
    pub(super) settings_scroll: gpui::ScrollHandle,
    /// Settings > Replace Task Manager: current state, and a change waiting for UAC.
    pub(super) replace_on: bool,
    pub(super) replace_busy: bool,
    /// The "Update available" prompt.
    pub(super) update_dialog: bool,
    pub(super) update_dialog_gen: usize,
    // Details
    pub(super) det_sort: (super::pages::DetCol, bool),
    pub(super) det_sel: Option<u32>,
    pub(super) det_scroll: UniformListScrollHandle,
    // Startup apps
    pub(super) startup: Vec<crate::win32::startup::StartupItem>,
    pub(super) startup_sel: Option<usize>,
    pub(super) bios_s: Option<f32>,
    // Users
    pub(super) sessions: Vec<crate::win32::users::Session>,
    pub(super) users_expanded: HashSet<u32>,
    pub(super) user_sel: Option<u32>,
    // Services
    pub(super) services: Vec<crate::win32::services::Service>,
    pub(super) services_scroll: UniformListScrollHandle,
    pub(super) service_sel: Option<String>,
    pub(super) service_pid: Option<u32>,
    // App history: app title -> (CPU time in 100 ns, icon path)
    pub(super) app_history: HashMap<String, (u64, String)>,
    pub(super) history_since: String,
    history_dirty: u32,
}

impl Rusk {
    pub fn new(hwnd: isize, window: &mut Window, cx: &mut Context<Self>) -> Rusk {
        let search = cx.new(|cx| TextInput::new("Type a name, publisher, or PID to search", c(0xc8c8c8).into(), gpui::rgba(0x4f8ad280).into(), cx));
        cx.observe_global::<super::update::Updater>(|_, cx| cx.notify()).detach();
        cx.subscribe_in(&search, window, |this, input, e: &InputEvent, window, cx| match e {
            InputEvent::Changed => {
                this.query = input.read(cx).text().to_string().trim().to_lowercase();
                this.rebuild_rows();
                cx.notify();
            }
            InputEvent::Cancel => {
                input.update(cx, |t, cx| t.set_text("", false, cx));
                window.focus(&this.focus, cx);
            }
            InputEvent::Submit => {}
        })
        .detach();

        // The sampler and the security engine belong to the process (they keep running with the
        // window closed); this view gets their data through the hub.
        let (av, interval, statics0, snap0) = super::HUB.with(|h| {
            let h = h.borrow();
            (h.av.clone().expect("engine"), h.interval.clone().expect("sampler"), h.statics.clone(), h.snap.clone())
        });
        let av2 = av.clone();
        cx.observe_window_activation(window, move |_, window, _| av2.send(crate::av::engine::Request::Foreground(window.is_window_active()))).detach();
        let (app_history, history_since) = super::prefs::app_history();
        crate::win32::shell_run::set_topmost(hwnd, super::settings::flag("alwaysOnTop"));
        let mut this = Rusk {
            // Task Manager opens on the "Default start page" setting.
            page: Page::from_key(&super::prefs::raw("startPage").unwrap_or_default()),
            nav_open: super::prefs::raw("navOpen").as_deref() != Some("0"),
            nav_anim: 0,
            search,
            query: String::new(),
            search_line: (false, 0),
            focus: cx.focus_handle(),
            hwnd,
            statics: Arc::new(Statics::default()),
            snap: Arc::new(Snapshot::default()),
            hist: History::default(),
            ticks: 0,
            interval,
            groups: Vec::new(),
            proc_rows: Vec::new(),
            proc_sort: super::processes::default_sort(),
            expanded: HashSet::new(),
            proc_sel: None,
            av,
            findings: HashMap::new(),
            sec_tab: super::security::SecTab::Overview,
            sec_rows: Vec::new(),
            sec_scroll: UniformListScrollHandle::new(),
            sec_sel: None,
            sec_detail: None,
            sec_detail_gen: 0,
            sec_detail_scroll: gpui::ScrollHandle::new(),
            sec_over_scroll: gpui::ScrollHandle::new(),
            toast_timer: 0,
            q_plan: None,
            proc_services: HashMap::new(),
            svc_sel: None,
            type_buf: String::new(),
            type_at: std::time::Instant::now(),
            proc_scroll: UniformListScrollHandle::new(),
            proc_cols: super::processes::default_columns(),
            col_drag: None,
            col_click_suppress: false,
            res_pct: {
                let v = super::prefs::raw("resValues").unwrap_or_default();
                let b = v.as_bytes();
                [b.first() == Some(&b'1'), b.get(1) == Some(&b'1'), b.get(2) == Some(&b'1')]
            },
            perf_sel: PerfSel::Cpu,
            cpu_logical: super::prefs::raw("cpuGraph").as_deref() != Some("overall"),
            summary: None,
            hide_graphs: super::prefs::raw("hideGraphs").as_deref() == Some("1"),
            kernel_times: super::prefs::raw("kernelTimes").as_deref() == Some("1"),
            sb_hover: None,
            sb_drag: None,
            sb_fade: 0,
            sb_last: None,
            arrow_seq: 0,
            arrow_hold: None,
            combo: None,
            combo_gen: 0,
            bounds: Default::default(),
            collapsed: HashSet::new(),
            settings_scroll: gpui::ScrollHandle::new(),
            replace_on: crate::win32::integration::replace_enabled(),
            replace_busy: false,
            update_dialog: false,
            update_dialog_gen: 0,
            det_sort: (super::pages::DetCol::Name, false),
            det_sel: None,
            det_scroll: UniformListScrollHandle::new(),
            startup: Vec::new(),
            startup_sel: None,
            bios_s: None,
            sessions: Vec::new(),
            users_expanded: HashSet::new(),
            user_sel: None,
            services: Vec::new(),
            services_scroll: UniformListScrollHandle::new(),
            service_sel: None,
            service_pid: None,
            app_history,
            history_since,
            history_dirty: 0,
        };
        if let Some(st) = statics0 {
            this.on_msg(Msg::Statics(st), cx);
        }
        if let Some(sn) = snap0 {
            this.on_msg(Msg::Snapshot(sn), cx);
        }
        this.on_av(cx);
        this
    }

    pub(super) fn on_msg(&mut self, msg: Msg, cx: &mut Context<Self>) {
        match msg {
            Msg::Statics(s) => {
                self.statics = s;
                crate::win32::instance::trace("statics");
            }
            Msg::Snapshot(s) => {
                let first = self.snap.procs.is_empty();
                self.record(&s);
                self.ticks += 1;
                self.track_app_history(&s);
                self.snap = s;
                if self.ticks % 10 == 1 {
                    self.refresh_proc_services(cx);
                }
                self.rebuild_groups();
                if first {
                    crate::win32::instance::trace("first-snapshot");
                    self.load_page_data(cx);
                }
                // Slow-changing lists refresh at a calmer pace.
                if self.page == Page::Users || self.sessions.is_empty() {
                    self.sessions = crate::win32::users::sessions();
                }
            }
        }
        cx.notify();
    }

    /// Running services by hosting process (Processes shows them under the process).
    fn refresh_proc_services(&mut self, cx: &mut Context<Self>) {
        let task = cx.background_executor().spawn(async {
            let mut map: HashMap<u32, Vec<(String, String)>> = HashMap::new();
            for s in crate::win32::services::services() {
                if s.state == 4 && s.pid != 0 {
                    map.entry(s.pid).or_default().push((s.display, s.name));
                }
            }
            for v in map.values_mut() {
                v.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
            }
            map
        });
        cx.spawn(async move |this, cx| {
            let map = task.await;
            let _ = this.update(cx, |this, cx| {
                this.proc_services = map;
                this.rebuild_rows();
                cx.notify();
            });
        })
        .detach();
    }

    /// New results from the security engine.
    pub(super) fn on_av(&mut self, cx: &mut Context<Self>) {
        let s = self.av.shared.lock();
        let findings: HashMap<(u32, i64), crate::av::model::Finding> = s.procs.iter().filter(|(k, f)| f.score >= 20 && !s.suppressed.contains(k)).map(|(k, f)| (*k, f.clone())).collect();
        drop(s);
        self.findings = findings;
        self.rebuild_groups();
        cx.notify();
    }

    fn record(&mut self, s: &Snapshot) {
        let h = &mut self.hist;
        h.cpu.push(s.cpu_total);
        h.cpu_kernel.push(s.cpu_kernel);
        h.cores_kernel.resize(s.cores_kernel.len(), Ring::default());
        for (r, v) in h.cores_kernel.iter_mut().zip(&s.cores_kernel) {
            r.push(*v);
        }
        h.cores.resize(s.cores.len(), Ring::default());
        for (r, v) in h.cores.iter_mut().zip(&s.cores) {
            r.push(*v);
        }
        let used = s.mem.total.saturating_sub(s.mem.avail) as f32;
        h.mem.push(if s.mem.total > 0 { used / s.mem.total as f32 * 100.0 } else { 0.0 });
        h.disk_active.resize(s.disks.len(), Ring::default());
        h.disk_read.resize(s.disks.len(), Ring::default());
        h.disk_write.resize(s.disks.len(), Ring::default());
        for (i, d) in s.disks.iter().enumerate() {
            h.disk_active[i].push(d.active);
            h.disk_read[i].push(d.read_bps as f32);
            h.disk_write[i].push(d.write_bps as f32);
        }
        for n in &s.nets {
            h.net_send.entry(n.luid).or_default().push(n.send_bps as f32);
            h.net_recv.entry(n.luid).or_default().push(n.recv_bps as f32);
        }
        h.gpu_engines.resize(s.gpus.len(), Default::default());
        h.gpu_dedicated.resize(s.gpus.len(), Ring::default());
        h.gpu_shared.resize(s.gpus.len(), Ring::default());
        for (i, g) in s.gpus.iter().enumerate() {
            for e in 0..4 {
                h.gpu_engines[i][e].push(g.engines[e]);
            }
            h.gpu_dedicated[i].push(g.dedicated_used as f32);
            h.gpu_shared[i].push(g.shared_used as f32);
        }
    }

    /// App history: CPU time of windowed apps, accumulated while Rusk Manager runs.
    fn track_app_history(&mut self, s: &Snapshot) {
        let prev: HashMap<(u32, i64), u64> = self.snap.procs.iter().map(|p| ((p.pid, p.create), p.cpu_time)).collect();
        for p in &s.procs {
            if p.window.is_none() || p.info.path.is_empty() {
                continue;
            }
            let Some(before) = prev.get(&(p.pid, p.create)) else { continue };
            let delta = p.cpu_time.saturating_sub(*before);
            let e = self.app_history.entry(p.title().to_string()).or_insert((0, p.info.path.clone()));
            e.0 += delta;
        }
        self.history_dirty += 1;
        if self.history_dirty >= 30 {
            self.history_dirty = 0;
            super::prefs::save_app_history(&self.app_history, &self.history_since);
        }
    }

    pub(super) fn load_page_data(&mut self, cx: &mut Context<Self>) {
        match self.page {
            Page::Startup if self.startup.is_empty() => {
                let task = cx.background_executor().spawn(async { (crate::win32::startup::items(), crate::win32::startup::last_bios_seconds()) });
                cx.spawn(async move |this, cx| {
                    let (items, bios) = task.await;
                    let _ = this.update(cx, |this, cx| {
                        this.startup = items;
                        this.bios_s = bios;
                        cx.notify();
                    });
                })
                .detach();
            }
            Page::Services => {
                let task = cx.background_executor().spawn(async { crate::win32::services::services_with_groups() });
                cx.spawn(async move |this, cx| {
                    let list = task.await;
                    let _ = this.update(cx, |this, cx| {
                        this.services = list;
                        cx.notify();
                    });
                })
                .detach();
            }
            Page::Users => self.sessions = crate::win32::users::sessions(),
            _ => {}
        }
    }

    pub(super) fn set_page(&mut self, page: Page, cx: &mut Context<Self>) {
        if self.page == page {
            return;
        }
        self.page = page;
        super::prefs::set_raw("page", page.key());
        self.load_page_data(cx);
        cx.notify();
    }

    pub(super) fn set_interval(&mut self, ms: u64) {
        self.interval.store(ms, Ordering::Relaxed);
        super::prefs::set_raw("updateSpeed", &ms.to_string());
    }

    pub fn flush(&mut self) {
        super::prefs::save_app_history(&self.app_history, &self.history_since);
    }

    pub(super) fn matches(&self, fields: &[&str], pid: u32) -> bool {
        if self.query.is_empty() {
            return true;
        }
        pid.to_string() == self.query || fields.iter().any(|f| f.to_lowercase().contains(&self.query))
    }

    // ------------------------------------------------------------ chrome

    fn render_titlebar(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let maximized = window.is_maximized();
        let show_search = self.page != Page::Performance && self.page != Page::Settings;
        // Task Manager's search box: 378 px, centered 15.5 px left of the window's middle.
        let win_w = f32::from(window.viewport_size().width);
        let search_box = div()
            .absolute()
            .top(px(7.))
            .left(px(((win_w - 378.0) / 2.0 - 15.5).max(160.0)))
            .child(self.render_search_box(window, cx));
        div()
            .relative()
            .flex()
            .flex_none()
            .items_start()
            .h(px(style::TITLEBAR_H))
            .child(
                div()
                    .flex()
                    .items_center()
                    .h(px(44.))
                    .pt(px(4.))
                    .pl(px(19.))
                    .gap(px(21.))
                    .child(img(super::assets::app_icon()).size(px(16.)))
                    .child(div().text_size(px(12.)).child("Rusk Manager")),
            )
            .child(div().flex_1().h_full().window_control_area(WindowControlArea::Drag))
            .when(show_search, |el| el.child(search_box))
            .child(
                div()
                    .flex()
                    .flex_none()
                    .h(px(32.))
                    .child(window_button("win-min", super::assets::WIN_MIN, WindowControlArea::Min, false))
                    .child(window_button("win-max", if maximized { super::assets::WIN_RESTORE } else { super::assets::WIN_MAX }, WindowControlArea::Max, false))
                    .child(window_button("win-close", super::assets::WIN_CLOSE, WindowControlArea::Close, true)),
            )
    }

    /// The search box, behaving like File Rexplorer's: darker with a border while focused, the 2 px
    /// accent line growing from the centre (180 ms), a clear button once there is text.
    fn render_search_box(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let focused = self.search.read(cx).focus_handle(cx).is_focused(window);
        let search_focus = self.search.read(cx).focus_handle(cx);
        let has_text = !self.search.read(cx).text().trim().is_empty();
        if focused != self.search_line.0 {
            self.search_line = (focused, self.search_line.1 + 1);
        }
        let seq = self.search_line.1;
        let to = if focused { 1.0f32 } else { 0.0 };
        let line = div().absolute().bottom_0().h(px(2.)).bg(style::accent_light());
        let underline = if seq == 0 {
            if focused { line.left_0().right_0().into_any_element() } else { div().into_any_element() }
        } else {
            let ease = super::anim::css_bezier(0.1, 0.9, 0.2, 1.0);
            line.with_animation(("search-line", seq as usize), Animation::new(Duration::from_millis(180)), move |el, t| {
                let k = (1.0 - to) + (to - (1.0 - to)) * ease(t);
                let side = gpui::relative((1.0 - k) / 2.0);
                el.left(side).right(side)
            })
            .into_any_element()
        };
        div()
            .id("search")
            .relative()
            .flex()
            .items_center()
            .gap(px(20.))
            .w(px(378.))
            .h(px(32.))
            .pl(px(15.))
            .pr(px(if has_text { 44. } else { 10. }))
            .rounded(px(4.))
            .overflow_hidden()
            .bg(if focused { style::pick(0x1f1f1f, 0xffffff) } else { style::pick(0x2d2d2d, 0xfbfbfb) })
            .border_1()
            .border_color(c(if focused { 0x3e3e3e } else { 0x303030 }))
            .when(!focused, |el| el.hover(|s| s.bg(c(0x323232))))
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                cx.stop_propagation();
                window.prevent_default();
                window.focus(&search_focus, cx);
            })
            .when(!focused, |el| el.child(div().absolute().top_0().left(px(3.)).right(px(3.)).h(px(1.)).bg(c(0x353535))))
            .child(glyph(g::SEARCH, 12., c(0xc8c8c8)))
            .child(div().flex_1().min_w_0().h(px(20.)).mt(px(-1.)).text_size(px(14.)).line_height(px(20.)).child(self.search.clone()))
            .when(has_text, |el| {
                el.child(
                    div()
                        .id("search-clear")
                        .absolute()
                        .right(px(6.))
                        .top(px(4.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .w(px(30.))
                        .h(px(22.))
                        .rounded(px(4.))
                        .hover(|s| s.bg(style::veil(0x12)))
                        .active(|s| s.bg(style::veil(0x0a)))
                        .on_mouse_down(MouseButton::Left, |_, window, cx| {
                            cx.stop_propagation();
                            window.prevent_default();
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.search.update(cx, |s, cx| s.set_text("", false, cx));
                            this.query.clear();
                            this.rebuild_rows();
                            cx.notify();
                        }))
                        .child(svg().path(super::assets::SEARCH_CLEAR).size(px(10.)).text_color(c(0xc8c8c8))),
                )
            })
            .child(underline)
            .into_any_element()
    }

    fn nav_item(&self, page: Page, cx: &mut Context<Self>) -> AnyElement {
        let selected = self.page == page;
        let open = self.nav_open;
        div()
            .id(SharedString::from(format!("nav-{}", page.key())))
            .relative()
            .flex()
            .items_center()
            .h(px(36.))
            .mx(px(5.))
            .mb(px(4.))
            .pl(px(12.))
            .gap(px(16.))
            .rounded(px(4.))
            .overflow_hidden()
            .when(selected, |el| el.bg(c(style::NAV_SELECTED)))
            .when(!selected, |el| el.hover(|s| s.bg(c(style::NAV_HOVER))))
            .on_click(cx.listener(move |this, _, _, cx| this.set_page(page, cx)))
            .when(selected, |el| el.child(div().absolute().left_0().top(px(10.)).w(px(3.)).h(px(16.)).rounded(px(2.)).bg(style::accent_light())))
            .child(glyph(page.icon(), 16., c(style::TEXT)))
            .when(open, |el| el.child(div().pt(px(1.)).text_size(px(14.)).whitespace_nowrap().child(page.title())))
            .into_any_element()
    }

    fn render_nav(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let open = self.nav_open;
        let (from, to) = if open { (style::NAV_W_COLLAPSED, style::NAV_W) } else { (style::NAV_W, style::NAV_W_COLLAPSED) };
        let pages = [Page::Processes, Page::Performance, Page::History, Page::Startup, Page::Users, Page::Details, Page::Services, Page::Security];
        let mut list = div().flex().flex_col();
        for p in pages {
            list = list.child(self.nav_item(p, cx));
        }
        let nav = div()
            .flex()
            .flex_col()
            .flex_none()
            .h_full()
            .w(px(to))
            .overflow_hidden()
            .child(
                div()
                    .id("hamburger")
                    .flex()
                    .items_center()
                    .justify_center()
                    .ml(px(5.))
                    .mt(px(7.))
                    .mb(px(3.))
                    .size(px(40.))
                    .w(px(40.))
                    .h(px(36.))
                    .rounded(px(4.))
                    .hover(|s| s.bg(c(style::NAV_HOVER)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.nav_open = !this.nav_open;
                        this.nav_anim += 1;
                        super::prefs::set_raw("navOpen", if this.nav_open { "1" } else { "0" });
                        cx.notify();
                    }))
                    .child(glyph(g::MENU, 16., c(style::TEXT))),
            )
            .child(list)
            .child(div().flex_1())
            .child(div().mb(px(4.)).child(self.nav_item(Page::Settings, cx)));
        if self.nav_anim == 0 {
            return nav.into_any_element();
        }
        nav.with_animation(("nav-width", self.nav_anim), Animation::new(Duration::from_millis(200)).with_easing(super::anim::decelerate()), move |el, t| el.w(px(from + (to - from) * t)))
            .into_any_element()
    }

    /// A command bar button (icon + label), disabled when `action` is None.
    pub(super) fn cmd_button(
        &self,
        id: &'static str,
        icon: u32,
        label: Option<&'static str>,
        enabled: bool,
        action: impl Fn(&mut Rusk, &mut Window, &mut Context<Rusk>) + 'static,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let color = c(if enabled { style::TEXT } else { style::TEXT_DISABLED });
        div()
            .id(id)
            .flex()
            .items_center()
            .gap(px(8.))
            .h(px(32.))
            .px(px(11.))
            .rounded(px(4.))
            .text_size(px(12.))
            .text_color(color)
            .when(enabled, |el| el.hover(|s| s.bg(c(0x2d2d2d))).on_click(cx.listener(move |this, _, window, cx| action(this, window, cx))))
            .child(if icon == g::RUN_TASK { run_task_icon(color) } else { glyph(icon, if icon == g::MORE { 20. } else { 16. }, color) })
            .when_some(label, |el, l| el.child(l))
            .into_any_element()
    }

    /// "…": background protection state and a full exit.
    fn more_menu(&mut self, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let bg = super::background_allowed();
        let items = vec![
            Item::cmd(1, if bg { "Background protection: on (closing keeps it running)" } else { "Background protection: off" }, false),
            Item::Sep,
            Item::cmd(2, "Exit Rusk Manager completely", true),
        ];
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(2)) = rx.await {
                let _ = this.update(cx, |this, cx| {
                    this.flush();
                    cx.quit();
                });
            }
        })
        .detach();
    }

    pub(super) fn cmd_separator() -> AnyElement {
        div().w(px(1.)).h(px(32.)).mx(px(4.)).bg(c(style::LINE)).into_any_element()
    }

    pub(super) fn run_new_task(&mut self, _: &mut Window, _: &mut Context<Self>) {
        crate::win32::shell_run::run_dialog(self.hwnd);
    }

    fn render_header(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut bar = div().flex().items_center().h(px(48.)).flex_none().pl(px(16.)).pr(px(6.)).child(div().flex_1().pt(px(2.)).text_size(px(14.)).font_weight(gpui::FontWeight::SEMIBOLD).child(self.page.title()));
        let run = self.cmd_button("cmd-run", g::RUN_TASK, Some("Run new task"), true, |this, w, cx| this.run_new_task(w, cx), cx);
        let more = div().flex().pl(px(6.)).child(self.cmd_button("cmd-more", g::MORE, None, true, |this, _, cx| this.more_menu(cx), cx));
        match self.page {
            Page::Processes => {
                let sel = self.proc_sel.is_some();
                let eff = self.selected_group().is_some_and(|g| g.efficiency);
                bar = bar
                    .child(run)
                    .child(Self::cmd_separator())
                    .child(self.cmd_button("cmd-end", g::END_TASK, Some("End task"), sel, |this, _, cx| this.end_selected(cx), cx))
                    .child(self.cmd_button("cmd-eco", g::LEAF, Some("Efficiency mode"), sel, move |this, _, cx| this.toggle_efficiency(!eff, cx), cx))
                    .child(more);
            }
            Page::Details => {
                let sel = self.det_sel.is_some();
                bar = bar
                    .child(run)
                    .child(Self::cmd_separator())
                    .child(self.cmd_button("cmd-end", g::END_TASK, Some("End task"), sel, |this, _, cx| this.end_detail(cx), cx))
                    .child(more);
            }
            Page::Startup => {
                let item = self.startup_sel.and_then(|i| self.startup.get(i));
                let (can_on, can_off) = item.map(|i| (!i.enabled, i.enabled)).unwrap_or((false, false));
                bar = bar
                    .child(run)
                    .child(Self::cmd_separator())
                    .child(self.cmd_button("cmd-enable", g::CHECK, Some("Enable"), can_on, |this, _, cx| this.set_startup(true, cx), cx))
                    .child(self.cmd_button("cmd-disable", g::END_TASK, Some("Disable"), can_off, |this, _, cx| this.set_startup(false, cx), cx))
                    .child(self.cmd_button("cmd-props", g::PROPERTIES, Some("Properties"), item.is_some(), |this, _, _| this.startup_properties(), cx))
                    .child(more);
            }
            Page::Services => {
                let sel = self.service_sel.as_ref().and_then(|n| self.services.iter().find(|s| &s.name == n));
                let (stopped, running) = sel.map(|s| (s.state == 1, s.state == 4)).unwrap_or((false, false));
                use crate::win32::services::Action;
                bar = bar
                    .child(run)
                    .child(Self::cmd_separator())
                    .child(self.cmd_button("svc-start", 0xE768, Some("Start"), stopped, |this, _, cx| this.service_action_selected(Action::Start, cx), cx))
                    .child(self.cmd_button("svc-stop", 0xE71A, Some("Stop"), running, |this, _, cx| this.service_action_selected(Action::Stop, cx), cx))
                    .child(self.cmd_button("svc-restart", 0xE72C, Some("Restart"), running, |this, _, cx| this.service_action_selected(Action::Restart, cx), cx))
                    .child(Self::cmd_separator())
                    .child(self.cmd_button("svc-open", g::SERVICES, Some("Open Services"), true, |_, _, _| crate::win32::shell_run::open("services.msc"), cx))
                    .child(more);
            }
            Page::Users => {
                let sel = self.user_sel.is_some();
                bar = bar
                    .child(run)
                    .child(Self::cmd_separator())
                    .child(self.cmd_button("cmd-disconnect", g::DISCONNECT, Some("Disconnect"), sel, |this, _, cx| this.disconnect_user(cx), cx))
                    .child(self.cmd_button("cmd-accounts", g::MANAGE_USERS, Some("Manage user accounts"), true, |_, _, _| crate::win32::shell_run::open("ms-settings:otherusers"), cx))
                    .child(more);
            }
            Page::Security => {
                bar = self.sec_header_buttons(bar, cx);
            }
            Page::Settings => {}
            _ => {
                bar = bar.child(run).child(more);
            }
        }
        bar
    }
}

/// "Run new task": a window with a plus badge in the corner.
fn run_task_icon(color: gpui::Rgba) -> gpui::Div {
    div()
        .relative()
        .size(px(16.))
        .flex_none()
        .child(glyph(g::PROCESSES, 16., color))
        .child(
            div()
                .absolute()
                .right(px(-3.))
                .bottom(px(-3.))
                .size(px(11.))
                .rounded_full()
                .bg(color)
                .border_1()
                .border_color(c(style::BG))
                .child(div().absolute().left(px(2.)).top(px(4.)).w(px(5.)).h(px(1.5)).bg(c(style::BG)))
                .child(div().absolute().left(px(3.75)).top(px(2.25)).w(px(1.5)).h(px(5.)).bg(c(style::BG))),
        )
}

/// File Rexplorer's scrollbar geometry: 18 px from each end, thumb at least 28 px.
/// Returns (thumb top, thumb height, track length) in list coordinates.
fn sb_metrics(view: f32, max: f32, offset: f32) -> (f32, f32, f32) {
    let track = (view - 36.0).max(1.0);
    let height = (track * view / (view + max)).max(28.0).min(track);
    let top = 18.0 + (track - height) * (offset / max).clamp(0.0, 1.0);
    (top, height, track)
}

impl Rusk {
    /// The scrollbar of File Rexplorer: a 2 px thumb at rest; hovered or dragged it widens to
    /// 6 px (120 ms), the 171717 track and the ▲ / ▼ buttons fade in (140 / 120 ms). A track click
    /// jumps there, the arrows step 48 px (held: every 32 ms), the thumb drags, also outside the
    /// window.
    pub(super) fn scrollbar(&self, id: &'static str, handle: &gpui::ScrollHandle, cx: &mut Context<Self>) -> Option<AnyElement> {
        let bounds = handle.bounds();
        let view = f32::from(bounds.size.height);
        let max = f32::from(handle.max_offset().y);
        if view <= 0.0 || max <= 0.5 {
            return None;
        }
        let offset = -f32::from(handle.offset().y);
        let (top, height, _) = sb_metrics(view, max, offset);
        let dragging = self.sb_drag.as_ref().is_some_and(|d| d.0 == id);
        let on = self.sb_hover == Some(id) || dragging;
        let to = if on { 1.0 } else { 0.0 };
        let from = 1.0 - to;
        let seq = if self.sb_hover == Some(id) || self.sb_last == Some(id) { self.sb_fade } else { 0 };
        let animate = seq > 0;
        let ease = super::anim::css_bezier(0.25, 0.1, 0.25, 1.0);
        let h = handle.clone();
        let arrow = |up: bool, cx: &mut Context<Self>| -> AnyElement {
            let group: &'static str = if up { "sb-up-g" } else { "sb-down-g" };
            let h = handle.clone();
            let el = div()
                .id(if up { "sb-up" } else { "sb-down" })
                .absolute()
                .left_0()
                .flex()
                .justify_center()
                .w(px(17.))
                // The 8 px arrow sits on the thumb's axis (x 5..13, like the 6 px thumb at 6..12).
                .pl(px(1.))
                .h(px(17.))
                .group(group)
                .on_mouse_down(MouseButton::Left, cx.listener(move |this, _: &gpui::MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.arrow_seq += 1;
                    let seq = this.arrow_seq;
                    this.arrow_hold = Some(seq);
                    let delta = if up { -48.0 } else { 48.0 };
                    scroll_by(&h, delta);
                    cx.notify();
                    let h = h.clone();
                    cx.spawn(async move |this, cx| loop {
                        cx.background_executor().timer(Duration::from_millis(32)).await;
                        let held = this
                            .update(cx, |this, cx| {
                                if this.arrow_hold != Some(seq) {
                                    return false;
                                }
                                scroll_by(&h, delta);
                                cx.notify();
                                true
                            })
                            .unwrap_or(false);
                        if !held {
                            break;
                        }
                    })
                    .detach();
                }))
                .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, _| this.arrow_hold = None))
                .on_hover(cx.listener(|this, hovered: &bool, _, _| {
                    if !*hovered {
                        this.arrow_hold = None;
                    }
                }))
                .child(svg().path(if up { super::assets::SB_UP } else { super::assets::SB_DOWN }).w(px(8.)).h(px(6.)).text_color(c(0x959595)).group_hover(group, |s| s.text_color(c(0xd0d0d0))));
            let el = if up { el.top_0().items_start().pt(px(6.)) } else { el.bottom_0().items_end().pb(px(6.)) };
            if animate {
                el.with_animation((if up { "sb-up-fade" } else { "sb-down-fade" }, seq as usize), Animation::new(Duration::from_millis(120)), move |el, t| el.opacity(from + (to - from) * t)).into_any_element()
            } else {
                el.opacity(to).into_any_element()
            }
        };
        let up = arrow(true, cx);
        let down = arrow(false, cx);
        let h2 = handle.clone();
        let thumb = div()
            .id("sb-thumb")
            .absolute()
            .top(px(top))
            .h(px(height))
            .rounded(px(3.))
            .bg(c(if dragging { 0xb5b5b5 } else if on { 0x959595 } else { 0x8e8e8e }))
            .hover(|s| s.bg(c(0xb5b5b5)))
            .on_mouse_down(MouseButton::Left, cx.listener(move |this, e: &gpui::MouseDownEvent, _, cx| {
                cx.stop_propagation();
                let offset = -f32::from(h2.offset().y);
                this.sb_drag = Some((id, h2.clone(), f32::from(e.position.y), offset));
                cx.notify();
            }));
        let e2 = ease.clone();
        let thumb = if animate {
            thumb
                .with_animation(("sb-thumb-w", seq as usize), Animation::new(Duration::from_millis(120)), move |el, t| {
                    let k = from + (to - from) * e2(t);
                    el.w(px(2. + 4. * k)).right(px(7. - 2. * k))
                })
                .into_any_element()
        } else {
            thumb.w(px(2. + 4. * to)).right(px(7. - 2. * to)).into_any_element()
        };
        let track = div()
            .id(id)
            .absolute()
            .top_0()
            .bottom_0()
            .right_0()
            .w(px(17.))
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                let now = if *hovered { Some(id) } else if this.sb_hover == Some(id) { None } else { this.sb_hover };
                if now != this.sb_hover {
                    this.sb_last = Some(id);
                    this.sb_hover = now;
                    this.sb_fade += 1;
                    cx.notify();
                }
            }))
            .on_mouse_down(MouseButton::Left, cx.listener(move |this, e: &gpui::MouseDownEvent, _, cx| {
                // A track click jumps there (ratio of the track height), like File Rexplorer.
                cx.stop_propagation();
                let b = h.bounds();
                let top = f32::from(b.top()) + 18.0;
                let height = (f32::from(b.size.height) - 36.0).max(1.0);
                let y = f32::from(e.position.y);
                if y < top || y > top + height {
                    return;
                }
                let max = f32::from(h.max_offset().y);
                let next = ((y - top) / height).clamp(0.0, 1.0) * max;
                h.set_offset(gpui::point(px(0.), px(-next)));
                // Keep the button down and move: the thumb follows (a drag that starts here).
                this.sb_drag = Some((id, h.clone(), y, next));
                cx.notify();
            }))
            .child(up)
            .child(down)
            .child(thumb);
        Some(if animate {
            track
                .with_animation(("sb-track", seq as usize), Animation::new(Duration::from_millis(140)), move |el, t| {
                    let k = from + (to - from) * ease(t);
                    el.bg(gpui::Rgba { r: 0x17 as f32 / 255.0, g: 0x17 as f32 / 255.0, b: 0x17 as f32 / 255.0, a: k })
                })
                .into_any_element()
        } else {
            track.when(to > 0.5, |el| el.bg(c(0x171717))).into_any_element()
        })
    }

    fn drag_scrollbar(&mut self, y: gpui::Pixels, cx: &mut Context<Self>) {
        let Some((_, h, start_y, start_offset)) = self.sb_drag.clone() else { return };
        let view = f32::from(h.bounds().size.height);
        let max = f32::from(h.max_offset().y);
        let (_, height, track) = sb_metrics(view, max, 0.0);
        let ratio = if track > height { max / (track - height) } else { 0.0 };
        let next = (start_offset + (f32::from(y) - start_y) * ratio).clamp(0.0, max);
        h.set_offset(gpui::point(px(0.), px(-next)));
        cx.notify();
    }

    /// Keeps scrollbar / column drags going when the pointer leaves the window (File Rexplorer's
    /// window-level listener).
    fn outside_drag_listener(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let entity = cx.entity().downgrade();
        gpui::canvas(
            |_, _, _| {},
            move |_, _, window, _| {
                let inside = |p: gpui::Point<gpui::Pixels>, window: &Window| {
                    let size = window.viewport_size();
                    p.x >= px(0.) && p.y >= px(0.) && p.x < size.width && p.y < size.height
                };
                let e1 = entity.clone();
                window.on_mouse_event(move |e: &gpui::MouseMoveEvent, phase, window, cx| {
                    if phase == gpui::DispatchPhase::Bubble && !inside(e.position, window) {
                        let _ = e1.update(cx, |this, cx| this.root_mouse_move(e, cx));
                    }
                });
                let e2 = entity.clone();
                window.on_mouse_event(move |e: &gpui::MouseUpEvent, phase, window, cx| {
                    if phase == gpui::DispatchPhase::Bubble && e.button == MouseButton::Left && !inside(e.position, window) {
                        let _ = e2.update(cx, |this, cx| this.root_mouse_up(cx));
                    }
                });
            },
        )
        .absolute()
        .size_0()
    }

    fn root_mouse_move(&mut self, e: &gpui::MouseMoveEvent, cx: &mut Context<Self>) {
        if self.sb_drag.is_some() {
            self.drag_scrollbar(e.position.y, cx);
        }
        if self.col_drag.is_some() {
            self.col_drag_move(f32::from(e.position.x), cx);
        }
    }

    fn root_mouse_up(&mut self, cx: &mut Context<Self>) {
        self.arrow_hold = None;
        if self.sb_drag.take().is_some() {
            cx.notify();
        }
        self.col_drag_end(cx);
    }
}

fn scroll_by(handle: &gpui::ScrollHandle, delta: f32) {
    let max = f32::from(handle.max_offset().y);
    let cur = -f32::from(handle.offset().y);
    let next = (cur + delta).clamp(0.0, max);
    handle.set_offset(gpui::point(px(0.), px(-next)));
}

fn window_button(id: &'static str, icon: &'static str, area: WindowControlArea, close: bool) -> impl IntoElement {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .w(px(if close { 46. } else { 45. }))
        .h(px(32.))
        .pb(px(3.))
        .when(close, |el| el.pl(px(1.)))
        .window_control_area(area)
        .hover(move |s| if close { s.bg(gpui::rgb(0xc42b1c)) } else { s.bg(style::veil(0x14)) })
        .child(svg().path(icon).size(px(10.)).text_color(c(style::TEXT)))
}

impl Focusable for Rusk {
    fn focus_handle(&self, _: &gpui::App) -> FocusHandle {
        self.focus.clone()
    }
}

use gpui::Focusable;

impl Render for Rusk {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let page: AnyElement = match self.page {
            Page::Processes => self.render_processes(cx),
            Page::Performance => self.render_performance(cx),
            Page::History => self.render_history(cx),
            Page::Startup => self.render_startup(cx),
            Page::Users => self.render_users(cx),
            Page::Details => self.render_details(cx),
            Page::Services => self.render_services(cx),
            Page::Security => self.render_security(cx),
            Page::Settings => div().into_any_element(),
        };
        let page_settings = if self.page == Page::Settings { self.render_settings(cx) } else { div().into_any_element() };
        let combo_popup = self.render_combo_popup(window, cx);
        let update_dialog = self.render_update_dialog(cx);
        let sec_detail = self.render_sec_detail(cx);
        let q_plan = self.render_q_plan(cx);
        div()
            .id("root")
            .track_focus(&self.focus)
            .key_context("Rusk")
            .size_full()
            .flex()
            .flex_col()
            .bg(c(style::BG_CHROME))
            .font_family(style::FONT)
            .text_size(px(14.))
            .text_color(c(style::TEXT))
            .when(!window.is_maximized(), |el| el.border_t_1().border_color(c(0x3a3a3a)))
            .on_key_down(cx.listener(|this, e: &gpui::KeyDownEvent, window, cx| {
                if this.page != Page::Processes || this.search.read(cx).focus_handle(cx).is_focused(window) {
                    return;
                }
                let m = &e.keystroke.modifiers;
                if m.control || m.alt || m.platform {
                    return;
                }
                let key = &e.keystroke.key;
                let ch = key.chars().next().filter(|c| key.chars().count() == 1 && c.is_ascii_alphanumeric());
                if let Some(ch) = ch {
                    this.type_to_select(ch, cx);
                    cx.stop_propagation();
                }
            }))
            .on_mouse_move(cx.listener(|this, e: &gpui::MouseMoveEvent, _, cx| this.root_mouse_move(e, cx)))
            .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, cx| this.root_mouse_up(cx)))
            .child(self.outside_drag_listener(cx))
            .on_mouse_down(MouseButton::Left, cx.listener(|this, _, window, cx| {
                if !this.search.read(cx).focus_handle(cx).is_focused(window) {
                    window.focus(&this.focus, cx);
                }
            }))
            .child(self.render_titlebar(window, cx))
            .when_some(self.summary.filter(|_| self.page == Page::Performance), |el, kind| el.child(self.render_summary(kind, cx)))
            .when(self.page == Page::Settings, |el| el.child(div().flex().flex_1().min_h_0().child(self.render_nav(cx)).child(div().flex().flex_col().flex_1().min_w_0().child(page_settings))))
            .when((self.summary.is_none() || self.page != Page::Performance) && self.page != Page::Settings, |el| el.child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(self.render_nav(cx))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .bg(c(style::BG))
                            .rounded_tl(px(8.))
                            .border_t_1()
                            .border_l_1()
                            .border_color(c(0x1d1d1d))
                            .overflow_hidden()
                            .child(self.render_header(cx))
                            .child(div().h(px(1.)).flex_none().bg(c(0x2c2c2c)))
                            .child(div().h(px(1.)).flex_none().bg(c(0x202020)))
                            .child(div().flex().flex_col().flex_1().min_h_0().child(page)),
                    ),
            ))
            .when_some(combo_popup, |el, p| el.child(p))
            .when_some(sec_detail, |el, d| el.child(d))
            .when_some(q_plan, |el, d| el.child(d))
            .when_some(update_dialog, |el, d| el.child(d))
    }
}
