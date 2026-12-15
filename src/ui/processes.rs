//! Processes page: apps grouped like Task Manager (a process with its same-named children),
//! heat-mapped CPU / Memory / Disk / Network columns, expand, sort, End task, Efficiency mode.

use std::collections::HashMap;

use gpui::{div, img, prelude::*, px, uniform_list, AnimationExt, AnyElement, ClickEvent, Context, MouseButton, SharedString};

use super::app::Rusk;
use super::style::{self, c, g, glyph};
use super::table;
use crate::win32::sys::Proc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Col {
    Name,
    Status,
    Cpu,
    Memory,
    Disk,
    Network,
}

const W_NAME: f32 = 227.0;
const W_STATUS: f32 = 120.0;
const W_NUM: [f32; 4] = [73.0, 73.0, 73.0, 73.0];

impl Col {
    fn key(self) -> &'static str {
        match self {
            Col::Name => "name",
            Col::Status => "status",
            Col::Cpu => "cpu",
            Col::Memory => "memory",
            Col::Disk => "disk",
            Col::Network => "network",
        }
    }
    fn from_key(k: &str) -> Option<Col> {
        [Col::Name, Col::Status, Col::Cpu, Col::Memory, Col::Disk, Col::Network].into_iter().find(|c| c.key() == k)
    }
    fn title(self) -> &'static str {
        match self {
            Col::Name => "Name",
            Col::Status => "Status",
            Col::Cpu => "CPU",
            Col::Memory => "Memory",
            Col::Disk => "Disk",
            Col::Network => "Network",
        }
    }
    fn min_width(self) -> f32 {
        if self == Col::Name { 80. } else { 24. }
    }
}

/// Column order and widths ("procColumns" = "name:227;status:120;cpu:73;…").
pub fn default_columns() -> Vec<(Col, f32)> {
    let mut cols = vec![(Col::Name, W_NAME), (Col::Status, W_STATUS), (Col::Cpu, W_NUM[0]), (Col::Memory, W_NUM[1]), (Col::Disk, W_NUM[2]), (Col::Network, W_NUM[3])];
    if let Some(saved) = super::prefs::raw("procColumns") {
        let parsed: Vec<(Col, f32)> = saved.split(';').filter_map(|p| p.split_once(':')).filter_map(|(k, w)| Some((Col::from_key(k)?, w.parse().ok()?))).collect();
        if parsed.len() == cols.len() && parsed[0].0 == Col::Name {
            cols = parsed;
        }
    }
    cols
}

/// A header being resized (its right edge) or moved.
#[derive(Clone, Copy, Debug)]
pub enum ColDrag {
    Resize { idx: usize, start_x: f32, start_w: f32 },
    Move { idx: usize, start_x: f32, cur_x: f32, moved: bool },
}

pub fn default_sort() -> (Col, bool) {
    match super::prefs::raw("procSort").as_deref() {
        Some("name") => (Col::Name, false),
        Some("status") => (Col::Status, false),
        Some("cpu") => (Col::Cpu, true),
        Some("disk") => (Col::Disk, true),
        Some("network") => (Col::Network, true),
        _ => (Col::Memory, true),
    }
}

#[derive(Clone, Debug)]
pub struct Group {
    pub key: (u32, i64),
    pub title: String,
    pub icon: String,
    pub members: Vec<usize>,
    pub cpu: f32,
    pub mem: u64,
    pub io: f64,
    pub efficiency: bool,
    pub suspended: bool,
    pub windowed: bool,
    /// Highest score of a member that needs review (≥ 40; 0: none), and whether a member has a
    /// weak signal only (20–39).
    pub threat: u32,
    pub weak: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum Row {
    Group(usize),
    Child(usize, usize),
    /// A service hosted by a process (pid, index in `proc_services[pid]`), like Task Manager.
    Service(u32, usize),
    /// The window of an app (process index), shown when the app row is expanded.
    Window(usize),
}

/// Parents that never take in the processes they start (the shell and the system).
const NO_ADOPT: [&str; 16] = [
    "explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe", "smss.exe", "csrss.exe", "userinit.exe", "sihost.exe", "dwm.exe",
    "lsass.exe", "fontdrvhost.exe", "taskhostw.exe", "registry", "system", "rundll32.exe",
];

/// The "notVirus" list of earlier versions (moved into security exceptions on first start).
pub fn load_not_virus() -> std::collections::HashSet<String> {
    super::prefs::raw("notVirus")
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn same_name(a: &Proc, b: &Proc) -> bool {
    !a.name.is_empty() && a.name.eq_ignore_ascii_case(&b.name)
}

impl Rusk {
    /// Groups the snapshot's processes: each process joins its parent while they share the
    /// executable name (Chrome-style process trees), like Task Manager's app rows.
    pub(super) fn rebuild_groups(&mut self) {
        let procs = &self.snap.procs;
        let by_pid: HashMap<u32, usize> = procs.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
        // Task Manager's app rows: same-named children join their parent (browser trees), and the
        // console host joins the console app; everything else is a row of its own.
        let parent = |i: usize| -> Option<usize> {
            let p = &procs[i];
            let &j = by_pid.get(&p.ppid)?;
            let q = &procs[j];
            if j == i || q.create > p.create || q.pid <= 4 {
                return None;
            }
            if same_name(p, q) {
                return Some(j);
            }
            // The console host belongs to the console app it serves ("Windows PowerShell (2)").
            let host = q.name.to_ascii_lowercase();
            (p.name.eq_ignore_ascii_case("conhost.exe") && !NO_ADOPT.contains(&host.as_str())).then_some(j)
        };
        let mut groups: Vec<Group> = Vec::new();
        let mut index: HashMap<(u32, i64), usize> = HashMap::new();
        for i in 0..procs.len() {
            let p = &procs[i];
            if p.pid == 0 || p.name.eq_ignore_ascii_case("Memory Compression") {
                continue; // System Idle Process and Memory Compression are only listed on Details
            }
            let mut root = i;
            let mut guard = 0;
            while let Some(up) = parent(root) {
                root = up;
                guard += 1;
                if guard > 64 {
                    break;
                }
            }
            let r = &procs[root];
            let key = (r.pid, r.create);
            let gi = *index.entry(key).or_insert_with(|| {
                groups.push(Group { key, title: r.title().to_string(), icon: r.info.path.clone(), members: Vec::new(), cpu: 0.0, mem: 0, io: 0.0, efficiency: false, suspended: true, windowed: false, threat: 0, weak: false });
                groups.len() - 1
            });
            let gr = &mut groups[gi];
            gr.members.push(i);
            gr.cpu += p.cpu;
            gr.mem += p.private_ws;
            gr.io += p.io;
            gr.efficiency |= p.efficiency;
            gr.suspended &= p.suspended;
            gr.windowed |= p.window.is_some();
            if let Some(f) = self.findings.get(&(p.pid, p.create)) {
                if f.flagged() {
                    gr.threat = gr.threat.max(f.score.max(1));
                } else {
                    gr.weak = true;
                }
            }
        }
        for gr in &mut groups {
            // The root first, then children by start time.
            gr.members.sort_by_key(|&i| (procs[i].pid != gr.key.0, procs[i].create));
        }
        self.groups = groups;
        if let Some(sel) = self.proc_sel {
            if !self.groups.iter().any(|g| g.key == sel) && !self.snap.procs.iter().any(|p| (p.pid, p.create) == sel) {
                self.proc_sel = None;
            }
        }
        self.rebuild_rows();
    }

    fn proc_cmp(&self, col: Col, a: (f32, u64, f64, &str, bool), b: (f32, u64, f64, &str, bool)) -> std::cmp::Ordering {
        match col {
            Col::Name => a.3.to_lowercase().cmp(&b.3.to_lowercase()),
            Col::Status => a.4.cmp(&b.4).then_with(|| a.3.to_lowercase().cmp(&b.3.to_lowercase())),
            Col::Cpu => a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal),
            Col::Memory => a.1.cmp(&b.1),
            Col::Disk => a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal),
            Col::Network => a.3.to_lowercase().cmp(&b.3.to_lowercase()),
        }
    }

    pub(super) fn rebuild_rows(&mut self) {
        let procs = &self.snap.procs;
        let (col, desc) = self.proc_sort;
        let mut order: Vec<usize> = (0..self.groups.len())
            .filter(|&gi| {
                let gr = &self.groups[gi];
                gr.members.iter().any(|&i| {
                    let p = &procs[i];
                    self.matches(&[&gr.title, &p.name, p.title(), &p.info.company], p.pid)
                })
            })
            .collect();
        fn key(gr: &Group) -> (f32, u64, f64, &str, bool) {
            (gr.cpu, gr.mem, gr.io, gr.title.as_str(), gr.efficiency || gr.suspended)
        }
        order.sort_by(|&a, &b| {
            let o = self.proc_cmp(col, key(&self.groups[a]), key(&self.groups[b]));
            if desc {
                o.reverse()
            } else {
                o
            }
        });
        // Suspicious apps always come first, whatever the sort.
        order.sort_by_key(|&gi| std::cmp::Reverse(self.groups[gi].threat));
        let mut rows = Vec::with_capacity(order.len());
        for gi in order {
            rows.push(Row::Group(gi));
            let gr = &self.groups[gi];
            let services_of = |pid: u32| self.proc_services.get(&pid).map(|v| v.len()).unwrap_or(0);
            if self.expanded.contains(&gr.key) && gr.members.len() == 1 {
                let i = gr.members[0];
                if procs[i].window.as_deref().is_some_and(|t| !t.is_empty()) {
                    rows.push(Row::Window(i));
                }
                let pid = procs[i].pid;
                rows.extend((0..services_of(pid)).map(|k| Row::Service(pid, k)));
            }
            if self.expanded.contains(&gr.key) && gr.members.len() > 1 {
                let mut kids = gr.members.clone();
                fn pk(p: &Proc) -> (f32, u64, f64, &str, bool) {
                    (p.cpu, p.private_ws, p.io, p.title(), p.efficiency || p.suspended)
                }
                kids.sort_by(|&a, &b| {
                    let o = self.proc_cmp(col, pk(&procs[a]), pk(&procs[b]));
                    if desc {
                        o.reverse()
                    } else {
                        o
                    }
                });
                // Windows of the app first (Task Manager lists them above its processes).
                for &i in &kids {
                    if procs[i].window.as_deref().is_some_and(|t| !t.is_empty()) {
                        rows.push(Row::Window(i));
                    }
                }
                for i in kids {
                    rows.push(Row::Child(gi, i));
                    let pid = procs[i].pid;
                    rows.extend((0..services_of(pid)).map(|k| Row::Service(pid, k)));
                }
            }
        }
        self.proc_rows = rows;
    }

    pub(super) fn selected_group(&self) -> Option<&Group> {
        let sel = self.proc_sel?;
        self.groups.iter().find(|g| g.key == sel)
    }

    /// PIDs the selection stands for (a whole app group, or one child process).
    fn selected_pids(&self) -> Vec<u32> {
        let Some(sel) = self.proc_sel else { return Vec::new() };
        if let Some(gr) = self.groups.iter().find(|g| g.key == sel) {
            return gr.members.iter().map(|&i| self.snap.procs[i].pid).collect();
        }
        vec![sel.0]
    }

    pub(super) fn end_selected(&mut self, cx: &mut Context<Self>) {
        for pid in self.selected_pids() {
            crate::win32::procinfo::terminate(pid);
        }
        self.proc_sel = None;
        cx.notify();
    }

    pub(super) fn toggle_efficiency(&mut self, on: bool, cx: &mut Context<Self>) {
        let pids = self.selected_pids();
        self.apply_efficiency(pids, on, cx);
    }

    /// Efficiency mode, asking first when "Ask me before applying Efficiency mode" is on. The
    /// question box runs on its own thread (a modal loop inside a GPUI callback is not allowed).
    pub(super) fn apply_efficiency(&mut self, pids: Vec<u32>, on: bool, cx: &mut Context<Self>) {
        if !on || !super::settings::flag("askEfficiency") {
            for pid in &pids {
                crate::win32::procinfo::set_efficiency(*pid, on);
            }
            cx.notify();
            return;
        }
        let hwnd = self.hwnd;
        let (tx, rx) = futures::channel::oneshot::channel();
        std::thread::spawn(move || {
            let yes = crate::win32::shell_run::ask(
                hwnd,
                "Turn on Efficiency mode?",
                "Efficiency mode will lower process priority and improve power efficiency. It may cause instability for some processes.",
            );
            let _ = tx.send(yes);
        });
        cx.spawn(async move |this, cx| {
            if let Ok(true) = rx.await {
                for pid in &pids {
                    crate::win32::procinfo::set_efficiency(*pid, true);
                }
                let _ = this.update(cx, |_, cx| cx.notify());
            }
        })
        .detach();
    }

    fn sort_by(&mut self, col: Col, cx: &mut Context<Self>) {
        let desc = if self.proc_sort.0 == col { !self.proc_sort.1 } else { !matches!(col, Col::Name | Col::Status) };
        self.proc_sort = (col, desc);
        super::prefs::set_raw("procSort", col.key());
        self.rebuild_rows();
        cx.notify();
    }

    fn col_w(&self, col: Col) -> f32 {
        self.proc_cols.iter().find(|c| c.0 == col).map(|c| c.1).unwrap_or(73.)
    }

    fn cols_width(&self) -> f32 {
        8. + self.proc_cols.iter().map(|c| c.1).sum::<f32>()
    }

    fn save_columns(&self) {
        let v: Vec<String> = self.proc_cols.iter().map(|(c, w)| format!("{}:{}", c.key(), w.round())).collect();
        super::prefs::set_raw("procColumns", &v.join(";"));
    }

    /// Header drags, fed by the window's mouse moves.
    pub(super) fn col_drag_move(&mut self, x: f32, cx: &mut Context<Self>) {
        match self.col_drag {
            Some(ColDrag::Resize { idx, start_x, start_w }) => {
                let col = self.proc_cols[idx].0;
                self.proc_cols[idx].1 = (start_w + x - start_x).max(col.min_width()).round();
                cx.notify();
            }
            Some(ColDrag::Move { idx, start_x, moved, .. }) => {
                let moved = moved || (x - start_x).abs() > 4.0;
                self.col_drag = Some(ColDrag::Move { idx, start_x, cur_x: x, moved });
                if moved {
                    cx.notify();
                }
            }
            None => {}
        }
    }

    pub(super) fn col_drag_end(&mut self, cx: &mut Context<Self>) {
        match self.col_drag.take() {
            Some(ColDrag::Resize { .. }) => {
                // The click that ends a resize must not sort.
                self.col_click_suppress = true;
                self.save_columns();
            }
            Some(ColDrag::Move { idx, start_x, cur_x, moved: true }) => {
                // Drop where the dragged header's middle lands (Name stays first).
                let left: f32 = self.proc_cols[..idx].iter().map(|c| c.1).sum();
                let mid = left + self.proc_cols[idx].1 / 2.0 + (cur_x - start_x);
                let item = self.proc_cols.remove(idx);
                let mut acc = 0.0;
                let mut to = self.proc_cols.len();
                for (i, c) in self.proc_cols.iter().enumerate() {
                    if mid < acc + c.1 / 2.0 {
                        to = i;
                        break;
                    }
                    acc += c.1;
                }
                self.proc_cols.insert(to.max(1), item);
                self.col_click_suppress = true;
                self.save_columns();
            }
            _ => return,
        }
        cx.notify();
    }

    fn render_proc_header(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let s = &self.snap;
        let mem_pct = if s.mem.total > 0 { (s.mem.total - s.mem.avail) as f32 / s.mem.total as f32 * 100.0 } else { 0.0 };
        let disk_pct = s.disks.iter().map(|d| d.active).fold(0.0, f32::max);
        let link: f64 = s.nets.iter().map(|n| n.link_bps as f64).sum();
        let net: f64 = s.nets.iter().map(|n| n.send_bps + n.recv_bps).sum();
        let net_pct = if link > 0.0 { (net / link * 100.0) as f32 } else { 0.0 };
        let (sort_col, desc) = self.proc_sort;
        let dragging = match self.col_drag {
            Some(ColDrag::Move { idx, start_x, cur_x, moved: true }) => Some((idx, cur_x - start_x)),
            _ => None,
        };
        let mut row = div().relative().flex().flex_none().pl(px(8.)).border_b_1().border_color(c(style::LINE)).child(super::settings::track_bounds(self.bounds.clone(), "proc-header"));
        let mut dragged: Option<AnyElement> = None;
        let mut left = 8.0;
        for (idx, (col, w)) in self.proc_cols.clone().into_iter().enumerate() {
            let total = match col {
                Col::Cpu => Some(format!("{:.0}%", s.cpu_total)),
                Col::Memory => Some(format!("{mem_pct:.0}%")),
                Col::Disk => Some(format!("{disk_pct:.0}%")),
                Col::Network => Some(format!("{net_pct:.0}%")),
                _ => None,
            };
            let right = total.is_some();
            let pad = if col == Col::Status { 5. } else { 8. };
            let cell = table::tall_header(col.title(), w, right, total, (sort_col == col).then_some(desc), pad).overflow_hidden();
            let header = div()
                .id(SharedString::from(format!("h-{}", col.key())))
                .relative()
                .flex_none()
                .hover(|s| s.bg(c(0x262626)))
                .on_mouse_down(MouseButton::Left, cx.listener(move |this, e: &gpui::MouseDownEvent, _, _| {
                    // Within 6 px of the right edge: resize; elsewhere: move (Name stays first).
                    let x = f32::from(e.position.x);
                    let row_x = this.bounds.borrow().get("proc-header").map(|b| f32::from(b.origin.x)).unwrap_or(0.0);
                    let right = row_x + left + w;
                    if x >= right - 6.0 {
                        this.col_drag = Some(ColDrag::Resize { idx, start_x: x, start_w: w });
                    } else if col != Col::Name {
                        this.col_drag = Some(ColDrag::Move { idx, start_x: x, cur_x: x, moved: false });
                    }
                }))
                .on_click(cx.listener(move |this, _, _, cx| {
                    // The click that ends a resize or a move doesn't sort (the drag is still
                    // active here; the window's mouse-up ends it right after).
                    let dragged = matches!(this.col_drag, Some(ColDrag::Resize { .. }) | Some(ColDrag::Move { moved: true, .. }));
                    if dragged || std::mem::take(&mut this.col_click_suppress) {
                        return;
                    }
                    this.sort_by(col, cx);
                }))
                .child(cell)
                // Resize grip on the right edge.
                .child(
                    div()
                        .id(SharedString::from(format!("grip-{}", col.key())))
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .right_0()
                        .w(px(6.))
                        .cursor(gpui::CursorStyle::ResizeLeftRight),
                );
            match dragging {
                Some((d, dx)) if d == idx => {
                    // The moving header floats with the pointer; its place stays empty.
                    row = row.child(div().flex_none().w(px(w)).h(px(48.)));
                    dragged = Some(div().absolute().top_0().left(px(left + dx)).bg(c(0x2b2b2b)).border_l_1().border_color(c(style::LINE)).child(header).into_any_element());
                }
                _ => row = row.child(header),
            }
            left += w;
        }
        if let Some(d) = dragged {
            row = row.child(d);
        }
        row.into_any_element()
    }

    /// The window of an app: its title with the app's icon; double-click switches to it.
    fn render_window_row(&mut self, ix: usize, i: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some(p) = self.snap.procs.get(i).cloned() else { return div().into_any_element() };
        let title = p.window.clone().unwrap_or_default();
        let icon = if p.info.path.is_empty() { super::icons::small_icon(cx, "__exe", false) } else { super::icons::small_icon(cx, &p.info.path, false) };
        let cols = self.proc_cols.clone();
        let pid = p.pid;
        let mut row = div()
            .id(("win", ix))
            .flex()
            .w(px(self.cols_width()))
            .h(px(style::ROW_H))
            .pl(px(8.))
            .font_family(style::FONT_LIST)
            .text_size(px(12.))
            .hover(|s| s.bg(c(style::ROW_HOVER)));
        for (col, w) in cols {
            row = row.child(match col {
                Col::Name => div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .w(px(w))
                    .h_full()
                    .pl(px(52.))
                    .pr(px(6.))
                    .gap(px(7.))
                    .overflow_hidden()
                    .child(div().flex_none().size(px(16.)).when_some(icon.clone(), |el, i| el.child(img(i).size(px(16.)))))
                    .child(div().flex_1().min_w_0().truncate().child(title.clone()))
                    .into_any_element(),
                _ => div().flex_none().w(px(w)).h_full().into_any_element(),
            });
        }
        row.on_click(cx.listener(move |this, e: &ClickEvent, _, cx| {
            if e.click_count() == 2 && crate::win32::procinfo::switch_to(&[pid]) && super::settings::flag("minimizeOnUse") {
                crate::win32::shell_run::minimize(this.hwnd);
            }
            cx.notify();
        }))
        .into_any_element()
    }

    /// A service row: gear icon and the service's display name; no resource values (they belong
    /// to the hosting process), like Task Manager.
    fn render_service_row(&mut self, ix: usize, pid: u32, k: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some((display, name)) = self.proc_services.get(&pid).and_then(|v| v.get(k)).cloned() else { return div().into_any_element() };
        let selected = self.svc_sel.as_ref().is_some_and(|s| s.0 == pid && s.1 == name);
        let cols = self.proc_cols.clone();
        // Task Manager's own service icon (two gears) from its resources.
        let service_icon = super::icons::small_icon(cx, &tm_icon(2), false);
        let mut row = div()
            .id(("svc", ix))
            .flex()
            .w(px(self.cols_width()))
            .h(px(style::ROW_H))
            .pl(px(8.))
            .font_family(style::FONT_LIST)
            .text_size(px(12.))
            .when(selected, |el| el.bg(c(style::ROW_SELECTED)))
            .when(!selected, |el| el.hover(|s| s.bg(c(style::ROW_HOVER))));
        for (col, w) in cols {
            row = row.child(match col {
                Col::Name => div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .w(px(w))
                    .h_full()
                    .pl(px(52.))
                    .pr(px(6.))
                    .gap(px(7.))
                    .overflow_hidden()
                    .child(div().flex_none().size(px(16.)).when_some(service_icon.clone(), |el, i| el.child(img(i).size(px(16.)))))
                    .child(div().flex_1().min_w_0().truncate().child(display.clone()))
                    .into_any_element(),
                _ => div().flex_none().w(px(w)).h_full().into_any_element(),
            });
        }
        let n2 = name.clone();
        row.on_click(cx.listener(move |this, _, _, cx| {
            this.svc_sel = Some((pid, n2.clone()));
            this.proc_sel = None;
            cx.notify();
        }))
        .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
            this.svc_sel = Some((pid, name.clone()));
            this.proc_sel = None;
            this.service_row_menu(pid, name.clone(), cx);
            cx.notify();
        }))
        .into_any_element()
    }

    fn service_row_menu(&mut self, pid: u32, name: String, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let items = vec![Item::cmd(1, "Open Services", true).default_item(), Item::cmd(2, "Go to details", true), Item::Sep, Item::cmd(3, "Search online", true)];
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| {
                    match cmd {
                        1 => {
                            this.service_sel = Some(name.clone());
                            this.set_page(super::app::Page::Services, cx);
                        }
                        2 => {
                            this.det_sel = Some(pid);
                            this.set_page(super::app::Page::Details, cx);
                            this.reveal_detail(pid);
                        }
                        3 => crate::win32::shell_run::open(&format!("https://www.bing.com/search?q={}", url_encode(&name))),
                        _ => {}
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    /// Typing letters selects the next row whose name starts with them (several letters typed
    /// quickly form a prefix; the same letter again moves to the next match), like Task Manager.
    pub(super) fn type_to_select(&mut self, ch: char, cx: &mut Context<Self>) {
        let now = std::time::Instant::now();
        if now.duration_since(self.type_at) > std::time::Duration::from_millis(1000) {
            self.type_buf.clear();
        }
        self.type_at = now;
        let c = ch.to_ascii_lowercase();
        let repeat = self.type_buf.len() == 1 && self.type_buf.starts_with(c);
        if !repeat {
            self.type_buf.push(c);
        }
        let prefix = self.type_buf.clone();
        let title_of = |this: &Self, r: &Row| -> String {
            match *r {
                Row::Group(gi) => this.groups[gi].title.to_lowercase(),
                Row::Child(_, i) => this.snap.procs[i].title().to_lowercase(),
                Row::Service(pid, k) => this.proc_services.get(&pid).and_then(|v| v.get(k)).map(|s| s.0.to_lowercase()).unwrap_or_default(),
                Row::Window(_) => String::new(),
            }
        };
        let key_of = |this: &Self, r: &Row| -> Option<(u32, i64)> {
            match *r {
                Row::Group(gi) => Some(this.groups[gi].key),
                Row::Child(_, i) => Some((this.snap.procs[i].pid, this.snap.procs[i].create)),
                Row::Service(..) | Row::Window(_) => None,
            }
        };
        let n = self.proc_rows.len();
        let cur = self.proc_rows.iter().position(|r| key_of(self, r).is_some() && key_of(self, r) == self.proc_sel);
        // A new prefix starts at the current row; the same letter again starts after it.
        let start = match (cur, repeat || prefix.len() == 1) {
            (Some(i), true) => i + 1,
            (Some(i), false) => i,
            (None, _) => 0,
        };
        let found = (0..n).map(|k| (start + k) % n).find(|&i| key_of(self, &self.proc_rows[i]).is_some() && title_of(self, &self.proc_rows[i]).starts_with(&prefix));
        if let Some(i) = found {
            self.proc_sel = key_of(self, &self.proc_rows[i]);
            self.svc_sel = None;
            self.proc_scroll.scroll_to_item(i, gpui::ScrollStrategy::Nearest);
            cx.notify();
        }
    }

    fn render_proc_row(&mut self, ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some(row) = self.proc_rows.get(ix).copied() else { return div().into_any_element() };
        if let Row::Service(pid, k) = row {
            return self.render_service_row(ix, pid, k, cx);
        }
        if let Row::Window(i) = row {
            return self.render_window_row(ix, i, cx);
        }
        let total_mem = self.snap.mem.total.max(1) as f32;
        let (threat, weak) = match row {
            Row::Group(gi) => (self.groups[gi].threat > 0, self.groups[gi].weak),
            Row::Child(_, i) => {
                let f = self.findings.get(&(self.snap.procs[i].pid, self.snap.procs[i].create));
                (f.is_some_and(|f| f.flagged()), f.is_some_and(|f| !f.flagged()))
            }
            Row::Service(..) | Row::Window(_) => (false, false),
        };
        let (key, title, icon, count, cpu, mem, io, eff, susp, expandable, child) = match row {
            Row::Group(gi) => {
                let gr = &self.groups[gi];
                let title = if gr.members.len() > 1 { format!("{} ({})", gr.title, gr.members.len()) } else { gr.title.clone() };
                let has_services = gr.members.iter().any(|&i| self.proc_services.get(&self.snap.procs[i].pid).is_some_and(|v| !v.is_empty()));
                (gr.key, title, gr.icon.clone(), gr.members.len(), gr.cpu, gr.mem, gr.io, gr.efficiency, gr.suspended, gr.members.len() > 1 || gr.windowed || has_services, false)
            }
            Row::Child(_, i) => {
                let p = &self.snap.procs[i];
                ((p.pid, p.create), p.title().to_string(), p.info.path.clone(), 1, p.cpu, p.private_ws, p.io, p.efficiency, p.suspended, false, true)
            }
            Row::Service(..) | Row::Window(_) => return div().into_any_element(),
        };
        let _ = count;
        let selected = self.proc_sel == Some(key);
        let expanded = self.expanded.contains(&key);
        // "Percents" for Disk: the row's share of all I/O, scaled to the busiest disk's active time.
        let total_io: f64 = self.snap.procs.iter().map(|p| p.io).sum();
        let max_active = self.snap.disks.iter().map(|d| d.active).fold(0.0, f32::max);
        let disk_pct = if total_io > 0.0 { (io / total_io) as f32 * max_active } else { 0.0 };
        // Service Host processes: Task Manager's service-host icon (blue gear), like native.
        let svchost = icon.to_lowercase().ends_with(r"\svchost.exe");
        let icon_img = if svchost { super::icons::small_icon(cx, &tm_icon(3), false) } else if icon.is_empty() { super::icons::small_icon(cx, "__exe", false) } else { super::icons::small_icon(cx, &icon, false) };
        let chevron = div()
            .id(SharedString::from(format!("chev-{}-{}", key.0, key.1)))
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(px(16.))
            .when(expandable, |el| {
                el.child(glyph(if expanded { g::CHEVRON_DOWN } else { g::CHEVRON_RIGHT }, 12., c(0xd0d0d0))).on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if !this.expanded.remove(&key) {
                        this.expanded.insert(key);
                    }
                    this.rebuild_rows();
                    cx.notify();
                }))
            });
        let name = div()
            .flex()
            .flex_none()
            .items_center()
            .w(px(self.col_w(Col::Name)))
            .h_full()
            .pl(px(if child { 31. } else { 7. }))
            .pr(px(6.))
            .gap(px(5.))
            .overflow_hidden()
            .child(chevron)
            .child(div().flex_none().size(px(16.)).when_some(icon_img, |el, i| el.child(img(i).size(px(16.)))))
            .child(div().ml(px(2.)).flex_1().min_w_0().truncate().child(title));
        let status = div().flex().flex_none().items_center().justify_end().gap(px(6.)).w(px(self.col_w(Col::Status))).overflow_hidden().h_full().pr(px(10.));
        let status = if threat {
            // "Possibly malware" mark and the compact "Not a virus" button.
            status.pr(px(6.)).child(glyph(0xE7BA, 14., gpui::rgb(0xff6b6b))).child(
                div()
                    .id(SharedString::from(format!("notvirus-{}-{}", key.0, key.1)))
                    .flex_none()
                    .h(px(18.))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .rounded(px(3.))
                    .text_size(px(11.))
                    .text_color(c(style::TEXT))
                    .bg(gpui::rgba(0x00000040))
                    .hover(|s| s.bg(gpui::rgba(0x00000070)))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.sec_not_virus(key, cx);
                    }))
                    .child("Not a virus?"),
            )
        } else if weak {
            // A weak signal only: a quiet amber mark (details: right-click > Security details).
            status.child(glyph(0xE7BA, 13., gpui::rgb(0xe0c000))).when(eff, |el| el.child(glyph(g::LEAF, 16., c(0x6ccb5f))))
        } else {
            status.when(eff, |el| el.child(glyph(g::LEAF, 16., c(0x6ccb5f)))).when(susp && !eff, |el| {
                el.child(div().flex().items_center().justify_center().size(px(14.)).rounded_full().border_1().border_color(c(0xe0c000)).child(glyph(g::PAUSE, 8., c(0xe0c000))))
            })
        };
        let heat_cell = |text: String, w: f32, level: f32| {
            let cell = table::cell(text, w, true);
            if threat {
                cell
            } else {
                cell.bg(style::heat(level))
            }
        };
        let row_el = div()
            .id(("pr", ix))
            .flex()
            // Selection and hover stop at the last column, like Task Manager.
            .w(px(self.cols_width()))
            .h(px(style::ROW_H))
            .pl(px(8.))
            .font_family(style::FONT_LIST)
            .text_size(px(12.))
            .when(selected && !threat, |el| el.bg(c(style::ROW_SELECTED)))
            .when(!selected && !threat, |el| el.hover(|s| s.bg(c(style::ROW_HOVER))))
            .when(threat, |el| el.text_color(gpui::rgb(if style::is_light() { 0x5a0000 } else { 0xffffff })))
            .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
                this.proc_sel = Some(key);
                this.proc_menu(key, cx);
                cx.notify();
            }))
            .on_click(cx.listener(move |this, e: &ClickEvent, _, cx| {
                this.proc_sel = Some(key);
                this.svc_sel = None;
                if e.click_count() == 2 && expandable {
                    if !this.expanded.remove(&key) {
                        this.expanded.insert(key);
                    }
                    this.rebuild_rows();
                }
                cx.notify();
            }))
            .children({
                let mut name = Some(name.into_any_element());
                let mut status = Some(status.into_any_element());
                let cols = self.proc_cols.clone();
                cols.into_iter()
                    .map(|(col, w)| match col {
                        Col::Name => name.take().unwrap_or_else(|| div().into_any_element()),
                        Col::Status => status.take().unwrap_or_else(|| div().into_any_element()),
                        Col::Cpu => heat_cell(table::pct(cpu), w, cpu / 100.0).into_any_element(),
                        Col::Memory => heat_cell(if self.res_pct[0] { table::pct(mem as f32 / total_mem * 100.0) } else { style::mb(mem) }, w, mem as f32 / total_mem * 0.67).into_any_element(),
                        Col::Disk => heat_cell(if self.res_pct[1] { table::pct(disk_pct) } else { table::mb_s(io) }, w, (io / (100.0 * 1024.0 * 1024.0)) as f32).into_any_element(),
                        Col::Network => heat_cell(if self.res_pct[2] { "0%".into() } else { "0 Mbps".into() }, w, 0.0).into_any_element(),
                    })
                    .collect::<Vec<_>>()
            })
            ;
        if !threat {
            return row_el.into_any_element();
        }
        // Red, blinking with each sample: the color switches on the frame the snapshot already
        // draws, so blinking costs no extra frames (an animated fade repainted the window at 60 fps).
        let (a, b) = if style::is_light() { (0xffc9c9u32, 0xff9a9au32) } else { (0x5c1a1au32, 0x9a2626u32) };
        let color = if self.ticks % 2 == 0 { b } else { a };
        let color = if selected { style::mix(color, 0xffffff, 0.12) } else { color };
        row_el.bg(gpui::rgb(color)).into_any_element()
    }

    pub(super) fn render_processes(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let count = self.proc_rows.len();
        let list = uniform_list("proc-list", count, cx.processor(|this, range: std::ops::Range<usize>, _window, cx| range.map(|ix| this.render_proc_row(ix, cx)).collect::<Vec<_>>()))
            .track_scroll(&self.proc_scroll)
            .flex_1()
            .min_h_0();
        let handle = self.proc_scroll.0.borrow().base_handle.clone();
        let scrollbar = self.scrollbar("sb-proc", &handle, cx);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(self.render_proc_header(cx))
            .child(div().relative().flex().flex_col().flex_1().min_h_0().child(list).child(column_lines(&self.proc_cols.iter().map(|c| c.1).collect::<Vec<_>>())).when_some(scrollbar, |el, s| el.child(s)))
            .into_any_element()
    }
}

/// An icon of Task Manager's resources (`Taskmgr.exe.mun`): 2 = service, 3 = service host.
pub(super) fn tm_icon(index: u32) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"__spec:{root}\SystemResources\Taskmgr.exe.mun,{index}")
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

impl Rusk {
    /// The process context menu, with Task Manager's items and enabled states.
    pub(super) fn proc_menu(&mut self, key: (u32, i64), cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let group = self.groups.iter().find(|g| g.key == key).cloned();
        let single: Option<Proc> = match &group {
            Some(g) if g.members.len() == 1 => Some(self.snap.procs[g.members[0]].clone()),
            Some(_) => None,
            None => self.snap.procs.iter().find(|p| (p.pid, p.create) == key).cloned(),
        };
        let pids: Vec<u32> = match &group {
            Some(g) => g.members.iter().map(|&i| self.snap.procs[i].pid).collect(),
            None => vec![key.0],
        };
        let multi = group.as_ref().is_some_and(|g| g.members.len() > 1);
        let windowed = group.as_ref().map(|g| g.windowed).unwrap_or_else(|| single.as_ref().is_some_and(|p| p.window.is_some()));
        let expandable = group.as_ref().is_some_and(|g| g.members.len() > 1 || g.windowed);
        let expanded = self.expanded.contains(&key);
        let path = single.as_ref().map(|p| p.info.path.clone()).unwrap_or_default();
        let res = |kind: usize, base: u32| Item::Sub {
            text: ["Memory", "Disk", "Network"][kind].to_string(),
            items: vec![Item::radio(base, "Values", true, !self.res_pct[kind]), Item::radio(base + 1, "Percents", true, self.res_pct[kind])],
        };
        let mut items = Vec::new();
        let flagged = group.as_ref().map(|g| g.threat > 0).unwrap_or_else(|| self.findings.get(&key).is_some_and(|f| f.flagged()));
        let any_finding = flagged || group.as_ref().map(|g| g.weak).unwrap_or_else(|| self.findings.contains_key(&key));
        let tool_path = if path.is_empty() { group.as_ref().map(|g| g.icon.clone()).unwrap_or_default() } else { path.clone() };
        // The member to inspect: the flagged one in a group, else the root.
        let inspect: (u32, i64) = group.as_ref().and_then(|g| g.members.iter().map(|&i| &self.snap.procs[i]).find(|p| self.findings.contains_key(&(p.pid, p.create))).map(|p| (p.pid, p.create))).unwrap_or(single.as_ref().map(|p| (p.pid, p.create)).unwrap_or(key));
        let security = vec![
            Item::cmd(100, if any_finding { "Why is this flagged?" } else { "Security details" }, true),
            Item::cmd(104, "Scan memory", true),
            Item::cmd(105, "Quarantine file…", !tool_path.is_empty()),
            Item::Sep,
            Item::cmd(101, "Scan with Microsoft Defender", !tool_path.is_empty()),
            Item::cmd(102, "Check on VirusTotal", !tool_path.is_empty()),
        ];
        if flagged {
            items.extend(security.iter().take(3).cloned());
            items.push(Item::cmd(101, "Scan with Microsoft Defender", !tool_path.is_empty()));
            items.push(Item::cmd(102, "Check on VirusTotal", !tool_path.is_empty()));
            items.push(Item::cmd(103, "Not a virus?", true));
            items.push(Item::Sep);
        }
        if expandable {
            items.push(Item::cmd(1, if expanded { "Collapse" } else { "Expand" }, true).default_item());
        }
        if multi || windowed {
            items.push(Item::cmd(2, "Switch to", windowed));
        }
        items.push(Item::cmd(3, "End task", true));
        items.push(Item::Sub { text: "Resource values".into(), items: vec![res(0, 20), res(1, 22), res(2, 24)] });
        items.push(Item::cmd(4, "Provide feedback", false));
        items.push(Item::Sep);
        items.push(Item::cmd(5, "Efficiency mode", single.is_some()).checked(single.as_ref().is_some_and(|p| p.efficiency)));
        if multi {
            items.push(Item::cmd(6, "Debug", false));
        }
        items.push(Item::cmd(7, "Create memory dump file", single.is_some()));
        items.push(Item::Sep);
        items.push(Item::cmd(8, "Go to details", single.is_some()));
        items.push(Item::cmd(9, "Open file location", single.is_some() && !path.is_empty()));
        items.push(Item::cmd(10, "Search online", true));
        items.push(Item::cmd(11, "Properties", single.is_some() && !path.is_empty()));
        if !flagged {
            items.push(Item::Sep);
            items.push(Item::Sub { text: "Security".into(), items: security });
        }
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| {
                    if (100..=105).contains(&cmd) {
                        let pids_all = pids.clone();
                        this.threat_command(cmd, key, inspect, tool_path, pids_all, cx);
                        return;
                    }
                    this.proc_command(cmd, key, single, group, pids, path, cx)
                });
            }
        })
        .detach();
    }

    fn threat_command(&mut self, cmd: u32, key: (u32, i64), inspect: (u32, i64), path: String, pids: Vec<u32>, cx: &mut Context<Self>) {
        let hwnd = self.hwnd;
        match cmd {
            100 => self.open_detail(super::security::Detail::Process(inspect), cx),
            101 => crate::win32::shell_run::defender_scan(&path),
            102 => {
                std::thread::spawn(move || match crate::av::util::sha256(&path, u64::MAX) {
                    Ok(hash) => crate::win32::shell_run::open(&format!("https://www.virustotal.com/gui/file/{hash}")),
                    Err(e) => crate::win32::shell_run::message(hwnd, "Check on VirusTotal", &format!("The file could not be read: {e}")),
                });
            }
            103 => self.sec_not_virus(key, cx),
            104 => {
                self.av.send(crate::av::engine::Request::MemoryScan(inspect.0, inspect.1));
                self.open_detail(super::security::Detail::Process(inspect), cx);
            }
            105 => {
                let rules = self.findings.get(&inspect).map(|f| f.rule_ids().iter().map(|r| r.to_string()).collect()).unwrap_or_default();
                let same: Vec<u32> = self.snap.procs.iter().filter(|p| p.info.path.eq_ignore_ascii_case(&path)).map(|p| p.pid).collect();
                let _ = pids;
                self.sec_quarantine(path, rules, same, cx);
            }
            _ => {}
        }
        cx.notify();
    }

    fn proc_command(&mut self, cmd: u32, key: (u32, i64), single: Option<Proc>, group: Option<Group>, pids: Vec<u32>, path: String, cx: &mut Context<Self>) {
        match cmd {
            1 => {
                if !self.expanded.remove(&key) {
                    self.expanded.insert(key);
                }
                self.rebuild_rows();
            }
            2 => {
                if crate::win32::procinfo::switch_to(&pids) && super::settings::flag("minimizeOnUse") {
                    crate::win32::shell_run::minimize(self.hwnd);
                }
            }
            3 => {
                for pid in &pids {
                    crate::win32::procinfo::terminate(*pid);
                }
                self.proc_sel = None;
            }
            5 => {
                if let Some(p) = &single {
                    self.apply_efficiency(vec![p.pid], !p.efficiency, cx);
                }
            }
            7 => {
                if let Some(p) = single.clone() {
                    let hwnd = self.hwnd;
                    std::thread::spawn(move || {
                        let text = match crate::win32::procinfo::memory_dump(p.pid, &p.name) {
                            Ok(path) => format!("The file has been successfully created.\n\n{path}"),
                            Err(e) => format!("The dump file could not be created.\n\n{e}"),
                        };
                        crate::win32::shell_run::message(hwnd, "Dump process", &text);
                    });
                }
            }
            8 => {
                if let Some(p) = &single {
                    self.det_sel = Some(p.pid);
                    self.set_page(super::app::Page::Details, cx);
                    self.reveal_detail(p.pid);
                }
            }
            9 => crate::win32::shell_run::reveal(&path),
            10 => {
                let (name, desc) = match &single {
                    Some(p) => (p.name.clone(), p.info.description.clone()),
                    None => group.as_ref().map(|g| (self.snap.procs[g.members[0]].name.clone(), g.title.clone())).unwrap_or_default(),
                };
                let q = if desc.is_empty() || desc.eq_ignore_ascii_case(&name) { name } else { format!("{name} {desc}") };
                crate::win32::shell_run::open(&format!("https://www.bing.com/search?q={}", url_encode(&q)));
            }
            11 => crate::win32::shell_run::properties(&path),
            20..=25 => {
                let kind = ((cmd - 20) / 2) as usize;
                self.res_pct[kind] = (cmd - 20) % 2 == 1;
                super::prefs::set_raw("resValues", &self.res_pct.iter().map(|b| if *b { '1' } else { '0' }).collect::<String>());
            }
            _ => {}
        }
        cx.notify();
    }
}

/// Task Manager's column lines run down through every row (over the heat colors).
pub fn column_lines(widths: &[f32]) -> AnyElement {
    let mut layer = div().absolute().top_0().bottom_0().left_0().right_0();
    let mut x = 8.0;
    for w in widths {
        x += w;
        layer = layer.child(div().absolute().top_0().bottom_0().left(px(x - 1.)).w(px(1.)).bg(if style::is_light() { gpui::rgba(0x0000001a) } else { gpui::rgba(0x41414180) }));
    }
    layer.into_any_element()
}
