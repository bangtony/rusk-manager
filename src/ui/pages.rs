//! App history, Startup apps, Users, Details, Services and Settings pages.

use std::collections::HashMap;

use gpui::{div, img, prelude::*, px, uniform_list, AnyElement, ClickEvent, Context, Div, MouseButton, SharedString};

use super::app::Rusk;
use super::style::{self, c, g, glyph};
use super::table;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DetCol {
    Name,
    Pid,
    Status,
    User,
    Cpu,
    Memory,
    Arch,
    Description,
}

const DET_COLS: [(DetCol, &str, f32, bool); 8] = [
    (DetCol::Name, "Name", 142.0, false),
    (DetCol::Pid, "PID", 50.0, false),
    (DetCol::Status, "Status", 95.0, false),
    (DetCol::User, "User name", 154.0, false),
    (DetCol::Cpu, "CPU", 45.0, true),
    (DetCol::Memory, "Memory (active private working set)", 74.0, true),
    (DetCol::Arch, "Architecture", 62.0, false),
    (DetCol::Description, "Description", 180.0, false),
];

fn row_base(id: impl Into<gpui::ElementId>, selected: bool, h: f32) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .font_family(style::FONT_LIST)
        .flex()
        .w_full()
        .h(px(h))
        .flex_none()
        .items_center()
        .text_size(px(12.))
        .when(selected, |el| el.bg(c(style::ROW_SELECTED)))
        .when(!selected, |el| el.hover(|s| s.bg(c(style::ROW_HOVER))))
}

fn icon_cell(cx: &mut Context<Rusk>, path: &str, text: impl Into<SharedString>, width: f32, left: f32) -> Div {
    let icon = if path.is_empty() { super::icons::small_icon(cx, "__exe", false) } else { super::icons::small_icon(cx, path, false) };
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(6.))
        .w(px(width))
        .h_full()
        .pl(px(left))
        .overflow_hidden()
        .child(div().flex_none().size(px(16.)).when_some(icon, |el, i| el.child(img(i).size(px(16.)))))
        .child(div().flex_1().min_w_0().truncate().child(text.into()))
}

fn page_note(text: impl Into<SharedString>) -> Div {
    div().px(px(16.)).py(px(12.)).text_size(px(12.)).text_color(c(style::TEXT2)).child(text.into())
}

impl Rusk {
    // ------------------------------------------------------------ App history

    pub(super) fn render_history(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let mut apps: Vec<(String, u64, String)> = self.app_history.iter().filter(|(k, _)| self.matches(&[k.as_str()], 0)).map(|(k, (cpu, path))| (k.clone(), *cpu, path.clone())).collect();
        apps.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
        let header = div()
            .flex()
            .flex_none()
            .pl(px(8.))
            .border_b_1()
            .border_color(c(style::LINE))
            .child(table::header("Name", 182.0, false, Some(false), 32.0))
            .child(table::header("CPU time", 107.0, true, None, 32.0))
            .child(table::header("Network", 107.0, true, None, 32.0))
            .child(table::header("Notifications", 107.0, true, None, 32.0));
        let mut body = div().id("history-list").flex().flex_col().flex_1().overflow_y_scroll();
        for (i, (name, cpu, path)) in apps.into_iter().enumerate() {
            let secs = cpu / 10_000_000;
            let time = format!("{}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60);
            let heat = style::heat(0.0);
            body = body.child(
                row_base(("hist", i), false, 28.)
                    .pl(px(8.))
                    .child(icon_cell(cx, &path, name, 182.0, 22.0))
                    .child(table::cell(time, 107.0, true).bg(heat))
                    .child(table::cell("0 MB", 107.0, true).bg(heat))
                    .child(table::cell("0 MB", 107.0, true).bg(heat)),
            );
        }
        let since = self.history_since.clone();
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(
                div()
                    .px(px(16.))
                    .pt(px(2.))
                    .pb(px(6.))
                    .text_size(px(12.))
                    .child(format!("Resource usage since {since} for current user account."))
                    .child(
                        div()
                            .id("delete-history")
                            .text_color(style::accent_light())
                            .hover(|s| s.underline())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.app_history.clear();
                                this.history_since = super::prefs::reset_app_history();
                                cx.notify();
                            }))
                            .child("Delete usage history"),
                    ),
            )
            .child(header)
            .child(body)
            .into_any_element()
    }

    // ------------------------------------------------------------ Startup apps

    pub(super) fn set_startup(&mut self, on: bool, cx: &mut Context<Self>) {
        let Some(i) = self.startup_sel else { return };
        if let Some(item) = self.startup.get(i) {
            if crate::win32::startup::set_enabled(item, on) {
                self.startup[i].enabled = on;
            }
        }
        cx.notify();
    }

    pub(super) fn startup_properties(&self) {
        if let Some(item) = self.startup_sel.and_then(|i| self.startup.get(i)) {
            crate::win32::shell_run::properties(&item.target);
        }
    }

    fn startup_menu(&mut self, i: usize, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let Some(item) = self.startup.get(i).cloned() else { return };
        let has_file = !item.target.is_empty() && std::path::Path::new(&item.target).exists();
        let items = vec![
            Item::cmd(1, if item.enabled { "Disable" } else { "Enable" }, true),
            Item::Sep,
            Item::cmd(2, "Open file location", has_file),
            Item::cmd(3, "Search online", true),
            Item::cmd(4, "Properties", has_file),
        ];
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| {
                    match cmd {
                        1 => this.set_startup(!item.enabled, cx),
                        2 => crate::win32::shell_run::reveal(&item.target),
                        3 => crate::win32::shell_run::open(&format!("https://www.bing.com/search?q={}", item.name.replace(' ', "+"))),
                        4 => crate::win32::shell_run::properties(&item.target),
                        _ => {}
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(super) fn render_startup(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let bios = self.bios_s.map(|s| format!("Last BIOS time:  {s:.1} seconds")).unwrap_or_default();
        let header = div()
            .flex()
            .flex_none()
            .pl(px(8.))
            .border_b_1()
            .border_color(c(style::LINE))
            .child(table::header("Name", 206.0, false, None, 32.0))
            .child(table::header("Publisher", 144.0, false, None, 32.0))
            .child(table::header("Status", 100.0, false, Some(true), 32.0))
            .child(table::header("Startup impact", 100.0, false, None, 32.0));
        let mut order: Vec<usize> = (0..self.startup.len()).filter(|&i| self.matches(&[&self.startup[i].name, &self.startup[i].publisher], 0)).collect();
        order.sort_by_key(|&i| !self.startup[i].enabled);
        let mut body = div().id("startup-list").flex().flex_col().flex_1().overflow_y_scroll();
        for i in order {
            let item = self.startup[i].clone();
            let selected = self.startup_sel == Some(i);
            body = body.child(
                row_base(("startup", i), selected, 28.)
                    .pl(px(8.))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.startup_sel = Some(i);
                        cx.notify();
                    }))
                    .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
                        this.startup_sel = Some(i);
                        this.startup_menu(i, cx);
                        cx.notify();
                    }))
                    .child(icon_cell(cx, &item.target, item.name.clone(), 206.0, 22.0))
                    .child(table::cell(item.publisher.clone(), 144.0, false))
                    .child(table::cell(if item.enabled { "Enabled" } else { "Disabled" }, 100.0, false))
                    .child(table::cell(if item.enabled { "Not measured" } else { "None" }, 100.0, false)),
            );
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(div().flex().justify_end().px(px(16.)).pb(px(12.)).text_size(px(12.)).child(bios))
            .child(header)
            .child(body)
            .into_any_element()
    }

    // ------------------------------------------------------------ Users

    pub(super) fn disconnect_user(&mut self, cx: &mut Context<Self>) {
        if let Some(id) = self.user_sel {
            crate::win32::users::disconnect(id);
        }
        cx.notify();
    }

    fn user_menu(&mut self, id: u32, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let expanded = self.users_expanded.contains(&id);
        let items = vec![Item::cmd(1, if expanded { "Collapse" } else { "Expand" }, true).default_item(), Item::cmd(2, "Disconnect", true), Item::Sep, Item::cmd(3, "Manage user accounts", true)];
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| {
                    match cmd {
                        1 => {
                            if !this.users_expanded.remove(&id) {
                                this.users_expanded.insert(id);
                            }
                        }
                        2 => this.disconnect_user(cx),
                        3 => crate::win32::shell_run::open("ms-settings:otherusers"),
                        _ => {}
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(super) fn render_users(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let s = &self.snap;
        let mem_pct = if s.mem.total > 0 { (s.mem.total - s.mem.avail) as f32 / s.mem.total as f32 * 100.0 } else { 0.0 };
        let disk_pct = s.disks.iter().map(|d| d.active).fold(0.0, f32::max);
        let header = div()
            .flex()
            .flex_none()
            .pl(px(8.))
            .border_b_1()
            .border_color(c(style::LINE))
            .child(table::tall_header("User", 208.0, false, None, Some(false), 8.))
            .child(table::tall_header("Status", 120.0, false, None, None, 5.))
            .child(table::tall_header("CPU", 73.0, true, Some(format!("{:.0}%", s.cpu_total)), None, 0.))
            .child(table::tall_header("Memory", 73.0, true, Some(format!("{mem_pct:.0}%")), None, 0.))
            .child(table::tall_header("Disk", 73.0, true, Some(format!("{disk_pct:.0}%")), None, 0.))
            .child(table::tall_header("Network", 73.0, true, Some("0%".into()), None, 0.));
        let total_mem = s.mem.total.max(1) as f32;
        let mut by_session: HashMap<u32, (usize, f32, u64, f64)> = HashMap::new();
        for p in &s.procs {
            let e = by_session.entry(p.session).or_default();
            e.0 += 1;
            e.1 += p.cpu;
            e.2 += p.private_ws;
            e.3 += p.io;
        }
        let heat_cell = |text: String, w: f32, level: f32| table::cell(text, w, true).bg(style::heat(level));
        let mut body = div().id("users-list").flex().flex_col().flex_1().overflow_y_scroll();
        let sessions = self.sessions.clone();
        for sess in sessions {
            let (count, cpu, mem, io) = by_session.get(&sess.id).copied().unwrap_or_default();
            let id = sess.id;
            let expanded = self.users_expanded.contains(&id);
            let selected = self.user_sel == Some(id);
            body = body.child(
                row_base(("user", id as usize), selected, 28.)
                    .w(px(8. + 208. + 120. + 4. * 73.))
                    .pl(px(8.))
                    .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
                        this.user_sel = Some(id);
                        this.user_menu(id, cx);
                        cx.notify();
                    }))
                    .on_click(cx.listener(move |this, e: &ClickEvent, _, cx| {
                        this.user_sel = Some(id);
                        if e.click_count() == 2 && !this.users_expanded.remove(&id) {
                            this.users_expanded.insert(id);
                        }
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_none()
                            .items_center()
                            .gap(px(5.))
                            .w(px(208.))
                            .pl(px(6.))
                            .child(
                                div()
                                    .id(("user-chev", id as usize))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size(px(16.))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        if !this.users_expanded.remove(&id) {
                                            this.users_expanded.insert(id);
                                        }
                                        cx.notify();
                                    }))
                                    .child(glyph(if expanded { g::CHEVRON_DOWN } else { g::CHEVRON_RIGHT }, 8., c(0xd0d0d0))),
                            )
                            .child(div().flex().items_center().justify_center().size(px(16.)).rounded(px(2.)).bg(c(0xe0e0e0)).child(glyph(g::USER, 12., c(0x5a5a5a))))
                            .child(div().ml(px(4.)).truncate().child(format!("{} ({count})", sess.user))),
                    )
                    .child(table::cell(if sess.state == 4 { "Disconnected" } else { "" }, 120.0, false))
                    .child(heat_cell(table::pct(cpu), 73.0, cpu / 100.0))
                    .child(heat_cell(style::mb(mem), 73.0, mem as f32 / total_mem))
                    .child(heat_cell(table::mb_s(io), 73.0, (io / 104857600.0) as f32))
                    .child(heat_cell("0 Mbps".into(), 73.0, 0.0)),
            );
            if expanded {
                let mut procs: Vec<&crate::win32::sys::Proc> = s.procs.iter().filter(|p| p.session == id).collect();
                procs.sort_by(|a, b| b.private_ws.cmp(&a.private_ws));
                for (k, p) in procs.into_iter().enumerate() {
                    body = body.child(
                        row_base(("user-proc", id as usize * 100000 + k), false, 28.)
                            .w(px(8. + 208. + 120. + 4. * 73.))
                            .pl(px(8.))
                            .child(icon_cell(cx, &p.info.path.clone(), p.title().to_string(), 208.0, 46.0))
                            .child(table::cell("", 120.0, false))
                            .child(heat_cell(table::pct(p.cpu), 73.0, p.cpu / 100.0))
                            .child(heat_cell(style::mb(p.private_ws), 73.0, p.private_ws as f32 / total_mem))
                            .child(heat_cell(table::mb_s(p.io), 73.0, (p.io / 104857600.0) as f32))
                            .child(heat_cell("0 Mbps".into(), 73.0, 0.0)),
                    );
                }
            }
        }
        div().flex().flex_col().flex_1().min_h_0().child(header).child(body).into_any_element()
    }

    // ------------------------------------------------------------ Details

    pub(super) fn end_detail(&mut self, cx: &mut Context<Self>) {
        if let Some(pid) = self.det_sel.take() {
            crate::win32::procinfo::terminate(pid);
        }
        cx.notify();
    }

    /// Scrolls Details to a process ("Go to details").
    pub(super) fn reveal_detail(&mut self, pid: u32) {
        let order = self.detail_order();
        if let Some(ix) = order.iter().position(|&i| self.snap.procs[i].pid == pid) {
            self.det_scroll.scroll_to_item(ix, gpui::ScrollStrategy::Center);
        }
    }

    /// The Details context menu, with Task Manager's items.
    fn detail_menu(&mut self, pid: u32, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        use crate::win32::procinfo::PRIORITIES;
        let Some(p) = self.snap.procs.iter().find(|p| p.pid == pid).cloned() else { return };
        let prio = crate::win32::procinfo::priority(pid);
        let has_services = crate::win32::services::services().iter().any(|s| s.pid == pid && s.pid != 0);
        let path = p.info.path.clone();
        let items = vec![
            Item::cmd(1, "End task", pid > 4),
            Item::cmd(2, "End process tree", pid > 4),
            Item::cmd(3, "Provide feedback", false),
            Item::Sep,
            Item::cmd(4, "Efficiency mode", pid > 4).checked(p.efficiency),
            Item::Sub { text: "Set priority".into(), items: PRIORITIES.iter().enumerate().map(|(i, (name, class))| Item::radio(20 + i as u32, name, prio.is_some(), prio == Some(*class))).collect() },
            Item::cmd(5, "Set affinity", false),
            Item::Sep,
            Item::cmd(6, "Analyze wait chain", false),
            Item::cmd(7, "UAC virtualization", false),
            Item::cmd(8, "Create memory dump file", pid > 4),
            Item::Sep,
            Item::cmd(9, "Open file location", !path.is_empty()),
            Item::cmd(10, "Search online", true),
            Item::cmd(11, "Properties", !path.is_empty()),
            Item::cmd(12, "Go to service(s)", has_services),
        ];
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| this.detail_command(cmd, p, cx));
            }
        })
        .detach();
    }

    fn detail_command(&mut self, cmd: u32, p: crate::win32::sys::Proc, cx: &mut Context<Self>) {
        let path = p.info.path.clone();
        match cmd {
            1 => {
                crate::win32::procinfo::terminate(p.pid);
                self.det_sel = None;
            }
            2 => {
                // The process and everything it started (parent links checked by start time).
                let procs = &self.snap.procs;
                let mut tree = vec![(p.pid, p.create)];
                let mut i = 0;
                while i < tree.len() {
                    let (pid, created) = tree[i];
                    for q in procs.iter().filter(|q| q.ppid == pid && q.create >= created && q.pid != pid) {
                        if !tree.iter().any(|t| t.0 == q.pid) {
                            tree.push((q.pid, q.create));
                        }
                    }
                    i += 1;
                }
                for (pid, _) in tree.iter().rev() {
                    crate::win32::procinfo::terminate(*pid);
                }
                self.det_sel = None;
            }
            4 => self.apply_efficiency(vec![p.pid], !p.efficiency, cx),
            8 => {
                let hwnd = self.hwnd;
                std::thread::spawn(move || {
                    let text = match crate::win32::procinfo::memory_dump(p.pid, &p.name) {
                        Ok(path) => format!("The file has been successfully created.\n\n{path}"),
                        Err(e) => format!("The dump file could not be created.\n\n{e}"),
                    };
                    crate::win32::shell_run::message(hwnd, "Dump process", &text);
                });
            }
            9 => crate::win32::shell_run::reveal(&path),
            10 => {
                let q = if p.info.description.is_empty() || p.info.description.eq_ignore_ascii_case(&p.name) { p.name.clone() } else { format!("{} {}", p.name, p.info.description) };
                let enc: String = q.bytes().map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
                    b' ' => "+".to_string(),
                    _ => format!("%{b:02X}"),
                }).collect();
                crate::win32::shell_run::open(&format!("https://www.bing.com/search?q={enc}"));
            }
            11 => crate::win32::shell_run::properties(&path),
            12 => {
                self.service_pid = Some(p.pid);
                self.service_sel = None;
                self.set_page(super::app::Page::Services, cx);
            }
            20..=25 => {
                crate::win32::procinfo::set_priority(p.pid, crate::win32::procinfo::PRIORITIES[(cmd - 20) as usize].1);
            }
            _ => {}
        }
        cx.notify();
    }

    fn detail_order(&self) -> Vec<usize> {
        let procs = &self.snap.procs;
        let mut order: Vec<usize> = (0..procs.len()).filter(|&i| self.matches(&[&procs[i].name, &procs[i].info.description, &procs[i].info.company], procs[i].pid)).collect();
        let (col, desc) = self.det_sort;
        order.sort_by(|&a, &b| {
            let (p, q) = (&procs[a], &procs[b]);
            let o = match col {
                DetCol::Name => p.name.to_lowercase().cmp(&q.name.to_lowercase()),
                DetCol::Pid => p.pid.cmp(&q.pid),
                DetCol::Status => p.suspended.cmp(&q.suspended),
                DetCol::User => p.info.user.to_lowercase().cmp(&q.info.user.to_lowercase()),
                DetCol::Cpu => p.cpu.partial_cmp(&q.cpu).unwrap_or(std::cmp::Ordering::Equal),
                DetCol::Memory => p.private_ws.cmp(&q.private_ws),
                DetCol::Arch => p.info.arch.cmp(q.info.arch),
                DetCol::Description => p.info.description.to_lowercase().cmp(&q.info.description.to_lowercase()),
            }
            .then_with(|| p.pid.cmp(&q.pid));
            if desc {
                o.reverse()
            } else {
                o
            }
        });
        order
    }

    fn render_detail_row(&mut self, order: &[usize], ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some(&i) = order.get(ix) else { return div().into_any_element() };
        let p = self.snap.procs[i].clone();
        let selected = self.det_sel == Some(p.pid);
        let pid = p.pid;
        let mem_k = style::group_decimal((p.private_ws / 1024) as f64, 0) + " K";
        row_base(("det", ix), selected, 19.)
            .pl(px(4.))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.det_sel = Some(pid);
                cx.notify();
            }))
            .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
                this.det_sel = Some(pid);
                this.detail_menu(pid, cx);
                cx.notify();
            }))
            .child(icon_cell(cx, &p.info.path, p.name.clone(), DET_COLS[0].2, 2.0))
            .child(table::cell(p.pid.to_string(), DET_COLS[1].2, false))
            .child(table::cell(if p.suspended { "Suspended" } else { "Running" }, DET_COLS[2].2, false))
            .child(table::cell(if super::settings::flag("fullAccountName") && !p.info.user_full.is_empty() { p.info.user_full.clone() } else { p.info.user.clone() }, DET_COLS[3].2, false))
            .child(table::cell(format!("{:02.0}", p.cpu.min(99.0)), DET_COLS[4].2, true))
            .child(table::cell(mem_k, DET_COLS[5].2, true))
            .child(table::cell(p.info.arch, DET_COLS[6].2, false))
            .child(table::cell(p.title().to_string(), DET_COLS[7].2, false))
            .into_any_element()
    }

    pub(super) fn render_details(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let mut header = div().flex().flex_none().pl(px(4.)).border_b_1().border_color(c(style::LINE));
        for (col, title, w, right) in DET_COLS {
            let sort = (self.det_sort.0 == col).then_some(self.det_sort.1);
            header = header.child(table::header(title, w, right, sort, 26.0).id(SharedString::from(format!("dh-{col:?}"))).hover(|s| s.bg(c(0x262626))).on_click(cx.listener(move |this, _, _, cx| {
                this.det_sort = if this.det_sort.0 == col { (col, !this.det_sort.1) } else { (col, matches!(col, DetCol::Cpu | DetCol::Memory)) };
                cx.notify();
            })));
        }
        let order = std::rc::Rc::new(self.detail_order());
        let count = order.len();
        let list = uniform_list("det-list", count, cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| range.map(|ix| this.render_detail_row(&order, ix, cx)).collect::<Vec<_>>()))
            .track_scroll(&self.det_scroll)
            .flex_1()
            .min_h_0();
        let handle = self.det_scroll.0.borrow().base_handle.clone();
        let scrollbar = self.scrollbar("sb-det", &handle, cx);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(header)
            .child(div().relative().flex().flex_col().flex_1().min_h_0().child(list).when_some(scrollbar, |el, s| el.child(s)))
            .into_any_element()
    }

    // ------------------------------------------------------------ Services

    /// Start / Stop / Restart off the UI thread; errors in a message box; the list refreshes.
    pub(super) fn service_action(&mut self, s: crate::win32::services::Service, action: crate::win32::services::Action, cx: &mut Context<Self>) {
        let hwnd = self.hwnd;
        let name = s.name.clone();
        let task = cx.background_executor().spawn(async move { crate::win32::services::control(&name, action) });
        cx.spawn(async move |this, cx| {
            if let Err(e) = task.await {
                let title = s.display.clone();
                std::thread::spawn(move || crate::win32::shell_run::message(hwnd, &title, &e));
            }
            let _ = this.update(cx, |this, cx| this.load_page_data(cx));
        })
        .detach();
    }

    pub(super) fn service_action_selected(&mut self, action: crate::win32::services::Action, cx: &mut Context<Self>) {
        if let Some(s) = self.service_sel.as_ref().and_then(|n| self.services.iter().find(|s| &s.name == n)).cloned() {
            self.service_action(s, action, cx);
        }
    }

    fn service_menu(&mut self, s: crate::win32::services::Service, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        use crate::win32::services::Action;
        let running = s.state == 4;
        let stopped = s.state == 1;
        let items = vec![
            Item::cmd(1, "Start", stopped),
            Item::cmd(2, "Stop", running),
            Item::cmd(3, "Restart", running),
            Item::Sep,
            Item::cmd(4, "Open Services", true),
            Item::cmd(5, "Search online", true),
            Item::cmd(6, "Go to details", s.pid != 0),
        ];
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            let Ok(Some(cmd)) = rx.await else { return };
            let action = match cmd {
                1 => Some(Action::Start),
                2 => Some(Action::Stop),
                3 => Some(Action::Restart),
                _ => None,
            };
            if let Some(action) = action {
                let _ = this.update(cx, |this, cx| this.service_action(s.clone(), action, cx));
                return;
            }
            let _ = this.update(cx, |this, cx| {
                match cmd {
                    4 => crate::win32::shell_run::open("services.msc"),
                    5 => crate::win32::shell_run::open(&format!("https://www.bing.com/search?q={}", s.display.replace(' ', "+"))),
                    6 => {
                        this.det_sel = Some(s.pid);
                        this.set_page(super::app::Page::Details, cx);
                        this.reveal_detail(s.pid);
                    }
                    _ => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn render_services(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let header = div()
            .flex()
            .flex_none()
            .pl(px(4.))
            .border_b_1()
            .border_color(c(style::LINE))
            .child(table::header("Name", 170.0, false, Some(false), 26.0))
            .child(table::header("PID", 60.0, false, None, 26.0))
            .child(table::header("Description", 300.0, false, None, 26.0))
            .child(table::header("Status", 90.0, false, None, 26.0))
            .child(table::header("Group", 180.0, false, None, 26.0));
        let list: std::rc::Rc<Vec<crate::win32::services::Service>> = std::rc::Rc::new(self.services.iter().filter(|s| self.matches(&[&s.name, &s.display], s.pid)).cloned().collect());
        let count = list.len();
        let rows = uniform_list(
            "svc-list",
            count,
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                range
                    .map(|ix| {
                        let s = &list[ix];
                        let name = s.name.clone();
                        // "Go to service(s)" selects every service of that process.
                        let selected = this.service_sel.as_deref() == Some(name.as_str()) || (this.service_sel.is_none() && this.service_pid.is_some_and(|p| p == s.pid));
                        let svc = s.clone();
                        let icon = super::icons::small_icon(cx, &super::processes::tm_icon(2), false);
                        row_base(("svc", ix), selected, 19.)
                            .pl(px(4.))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.service_pid = None;
                                this.service_sel = Some(name.clone());
                                cx.notify();
                            }))
                            .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
                                this.service_pid = None;
                                this.service_sel = Some(svc.name.clone());
                                this.service_menu(svc.clone(), cx);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_none()
                                    .items_center()
                                    .gap(px(5.))
                                    .w(px(170.))
                                    .h_full()
                                    .pl(px(6.))
                                    .overflow_hidden()
                                    .child(div().flex_none().size(px(16.)).when_some(icon, |el, i| el.child(img(i).size(px(16.)))))
                                    .child(div().flex_1().min_w_0().truncate().child(s.name.clone())),
                            )
                            .child(table::cell(if s.pid != 0 { s.pid.to_string() } else { String::new() }, 60.0, false))
                            .child(table::cell(s.display.clone(), 300.0, false))
                            .child(table::cell(s.status(), 90.0, false))
                            .child(table::cell(s.group.clone(), 180.0, false))
                            .into_any_element()
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(&self.services_scroll)
        .flex_1()
        .min_h_0();
        let handle = self.services_scroll.0.borrow().base_handle.clone();
        let scrollbar = self.scrollbar("sb-svc", &handle, cx);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(header)
            .child(div().relative().flex().flex_col().flex_1().min_h_0().child(rows).when_some(scrollbar, |el, s| el.child(s)))
            .into_any_element()
    }
}
