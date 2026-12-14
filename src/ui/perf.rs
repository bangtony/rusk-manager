//! Performance page: the resource list with mini graphs, and the CPU / Memory / Disk / Ethernet /
//! GPU views. Spacing, sizes and colors were measured from Windows 11 Task Manager screenshots.

use gpui::{div, prelude::*, px, AnyElement, ClickEvent, Context, Div, MouseButton, SharedString};

use super::app::{PerfSel, Ring, Rusk, Summary};
use super::graph::{self, Opts, Series};
use super::style::{self, c, glyph};

fn data(r: Option<&Ring>) -> Vec<f32> {
    r.map(|r| r.0.iter().copied().collect()).unwrap_or_default()
}

/// "0:04:09:11" (days:hours:minutes:seconds).
fn uptime(s: u64) -> String {
    format!("{}:{:02}:{:02}:{:02}", s / 86400, (s / 3600) % 24, (s / 60) % 60, s % 60)
}

/// Small gray caption line above / below a graph: left and right text (11.5 px).
fn caption(left: impl Into<SharedString>, right: impl Into<SharedString>) -> Div {
    div().flex().flex_none().justify_between().h(px(18.)).items_end().text_size(px(11.5)).text_color(c(style::TEXT2)).child(left.into()).child(right.into())
}

/// A statistic: small gray label over a 20 px value.
fn stat(label: &str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .flex_none()
        .child(div().text_size(px(12.)).text_color(c(style::TEXT2)).line_height(px(18.)).child(label.to_string()))
        .child(div().font_family(style::FONT_DISPLAY).text_size(px(20.)).line_height(px(28.)).child(value.into()))
}

/// A stat with the legend bar of Disk / Ethernet (solid = read / receive, dotted = write / send).
fn legend_stat(label: &str, value: impl Into<SharedString>, color: u32, dotted: bool) -> Div {
    let bar = if dotted {
        let mut col = div().flex().flex_col().flex_none().gap(px(3.)).w(px(2.)).h(px(40.)).mt(px(5.));
        for _ in 0..7 {
            col = col.child(div().w(px(2.)).h(px(3.)).bg(c(color)));
        }
        col
    } else {
        div().flex_none().w(px(2.)).h(px(40.)).mt(px(5.)).bg(c(color))
    };
    div().flex().flex_none().gap(px(8.)).child(bar).child(stat(label, value))
}

fn stats_row(items: Vec<Div>) -> Div {
    let mut row = div().flex().gap(px(19.));
    for i in items {
        row = row.child(i);
    }
    row
}

/// Key / value table right of the stats: keys column, values 15 px after the longest key.
fn kv_table(rows: Vec<(&'static str, String)>) -> Div {
    let mut keys = div().flex().flex_col().flex_none();
    let mut vals = div().flex().flex_col().ml(px(14.));
    for (k, v) in rows {
        keys = keys.child(div().h(px(18.)).text_color(c(style::TEXT2)).child(k));
        vals = vals.child(div().h(px(18.)).child(v));
    }
    div().flex().flex_none().ml(px(9.)).text_size(px(12.)).child(keys).child(vals)
}

fn stats_block(left: Div, table: Div) -> Div {
    div().flex().flex_none().items_start().child(left).child(table)
}

/// A graph with an optional peak marker label above its line (Ethernet / disk transfer rate).
fn marked_graph(series: Vec<Series>, o: Opts, marker: Option<(f32, String)>) -> Div {
    let color = series.first().map(|s| s.palette.stroke).unwrap_or(graph::NET.stroke);
    let label = marker.as_ref().map(|(_, l)| l.clone());
    let frac = marker.map(|(f, _)| f);
    div()
        .relative()
        .size_full()
        .child(graph::graph(series, Opts { marker: frac, marker_color: color, ..o }))
        .when_some(label.zip(frac), |el, (l, f)| {
            el.child(div().absolute().right(px(2.)).top(gpui::relative((1.0 - f).clamp(0.0, 1.0))).mt(px(-17.)).text_size(px(11.5)).text_color(c(style::TEXT2)).child(l))
        })
}

impl Rusk {
    fn perf_entries(&self) -> Vec<PerfSel> {
        let mut v = vec![PerfSel::Cpu, PerfSel::Memory];
        v.extend((0..self.statics.disks.len()).map(PerfSel::Disk));
        v.extend(self.snap.nets.iter().map(|n| PerfSel::Net(n.luid)));
        v.extend((0..self.statics.gpus.len()).map(PerfSel::Gpu));
        v
    }

    fn net_scale(&self, luid: u64) -> (Vec<f32>, Vec<f32>, f32, String, Option<String>) {
        let send = data(self.hist.net_send.get(&luid));
        let recv = data(self.hist.net_recv.get(&luid));
        let peak = send.iter().chain(recv.iter()).cloned().fold(0.0, f32::max);
        let (top, label, marker) = graph::rate_scale(peak, true);
        (send, recv, top, label, marker.filter(|_| peak > 0.0))
    }

    fn sidebar_entry(&self, sel: PerfSel, cx: &mut Context<Self>) -> AnyElement {
        let s = &self.snap;
        let h = &self.hist;
        let mut marker = None;
        let (title, l1, l2, series): (String, String, String, Vec<Series>) = match sel {
            PerfSel::Cpu => ("CPU".into(), format!("{:.0}% {:.2} GHz", s.cpu_total, s.cpu_mhz as f32 / 1000.0), String::new(), vec![Series::new(data(Some(&h.cpu)), 100.0, graph::CPU)]),
            PerfSel::Memory => {
                let used = s.mem.total.saturating_sub(s.mem.avail);
                let pct = if s.mem.total > 0 { used as f64 / s.mem.total as f64 * 100.0 } else { 0.0 };
                ("Memory".into(), format!("{:.1}/{:.1} GB ({:.0}%)", used as f64 / 1073741824.0, s.mem.total as f64 / 1073741824.0, pct), String::new(), vec![Series::new(data(Some(&h.mem)), 100.0, graph::MEMORY)])
            }
            PerfSel::Disk(i) => {
                let d = self.statics.disks.get(i).cloned().unwrap_or_default();
                let active = s.disks.get(i).map(|d| d.active).unwrap_or(0.0);
                (d.title(), if d.ssd { "SSD".into() } else { "HDD".into() }, format!("{active:.0}%"), vec![Series::new(data(h.disk_active.get(i)), 100.0, graph::DISK)])
            }
            PerfSel::Net(luid) => {
                let n = s.nets.iter().find(|n| n.luid == luid).cloned().unwrap_or_default();
                let (send, recv, top, _, m) = self.net_scale(luid);
                if m.is_some() {
                    let peak = send.iter().chain(recv.iter()).cloned().fold(0.0, f32::max);
                    marker = Some(peak / top);
                }
                // "S: 32.0 R: 104 Kbps": the unit once, at the end.
                let big = n.recv_bps.max(n.send_bps);
                let (div_by, unit) = if big >= 1e6 { (1e6, "Mbps") } else { (1e3, "Kbps") };
                let num = |v: f64| {
                    let x = v / div_by;
                    if x < 0.05 {
                        "0".to_string()
                    } else if x >= 100.0 {
                        format!("{x:.0}")
                    } else {
                        format!("{x:.1}")
                    }
                };
                (n.kind.clone(), n.alias.clone(), format!("S: {} R: {} {unit}", num(n.send_bps), num(n.recv_bps)), vec![Series::new(recv, top, graph::NET), Series::new(send, top, graph::NET).dashed()])
            }
            PerfSel::Gpu(i) => {
                let g = self.statics.gpus.get(i).cloned().unwrap_or_default();
                let snap = s.gpus.get(i).cloned().unwrap_or_default();
                let util: Vec<f32> = h.gpu_engines.get(i).map(|e| (0..e[0].0.len()).map(|k| e.iter().map(|r| r.0.get(k).copied().unwrap_or(0.0)).fold(0.0, f32::max)).collect()).unwrap_or_default();
                let temp = snap.temperature.map(|t| format!(" ({t:.0} °C)")).unwrap_or_default();
                (format!("GPU {i}"), g.name.clone(), format!("{:.0}%{temp}", snap.utilization()), vec![Series::new(util, 100.0, graph::GPU)])
            }
        };
        let selected = self.perf_sel == sel;
        div()
            .id(SharedString::from(format!("perf-{sel:?}")))
            .flex()
            .flex_none()
            .items_start()
            .gap(px(10.))
            .h(px(60.))
            .pl(px(10.))
            .pr(px(20.))
            .pt(px(7.))
            .rounded(px(4.))
            .when(selected, |el| el.bg(c(0x272727)))
            .when(!selected, |el| el.hover(|s| s.bg(c(0x202020))))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.perf_sel = sel;
                cx.notify();
            }))
            .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.perf_sel = sel;
                this.perf_list_menu(cx);
                cx.notify();
            }))
            .when(!self.hide_graphs, |el| el.child(div().flex_none().w(px(60.)).h(px(40.)).mt(px(3.)).child(graph::mini(series, marker))))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .child(div().text_size(px(15.)).line_height(px(18.)).truncate().child(title))
                    .child(div().text_size(px(12.)).line_height(px(16.)).text_color(c(style::TEXT2)).truncate().child(l1))
                    .when(!l2.is_empty(), |el| el.child(div().text_size(px(12.)).line_height(px(16.)).text_color(c(style::TEXT2)).truncate().child(l2))),
            )
            .into_any_element()
    }

    fn perf_title(title: impl Into<SharedString>, right: impl Into<SharedString>) -> Div {
        div()
            .flex()
            .flex_none()
            .justify_between()
            .items_end()
            .h(px(45.))
            .child(div().font_family(style::FONT_DISPLAY).text_size(px(28.)).line_height(px(36.)).pb(px(5.)).ml(px(-2.)).child(title.into()))
            .child(div().text_size(px(16.)).pb(px(5.)).pr(px(3.)).truncate().child(right.into()))
    }

    fn cpu_view(&self, cx: &mut Context<Self>) -> Div {
        let st = &self.statics.cpu;
        let s = &self.snap;
        let tick = self.ticks;
        let graphs: AnyElement = if self.cpu_logical && !self.hist.cores.is_empty() {
            let n = self.hist.cores.len();
            let cols = (n as f32).sqrt().ceil() as usize;
            let rows_n = n.div_ceil(cols);
            let mut grid = div().flex().flex_col().gap(px(4.)).size_full().px(px(2.));
            for r in 0..rows_n {
                let mut row = div().flex().gap(px(4.)).flex_1();
                for k in 0..cols {
                    let i = r * cols + k;
                    let mut series = vec![Series::new(data(self.hist.cores.get(i)), 100.0, graph::CPU)];
                    if self.kernel_times {
                        series.push(Series::new(data(self.hist.cores_kernel.get(i)), 100.0, graph::CPU_KERNEL));
                    }
                    let cell = if i < n { div().flex_1().child(graph::graph(series, Opts::grid(10, 6, tick))) } else { div().flex_1() };
                    row = row.child(cell);
                }
                grid = grid.child(row);
            }
            grid.into_any_element()
        } else {
            let mut series = vec![Series::new(data(Some(&self.hist.cpu)), 100.0, graph::CPU)];
            if self.kernel_times {
                series.push(Series::new(data(Some(&self.hist.cpu_kernel)), 100.0, graph::CPU_KERNEL));
            }
            graph::graph(series, Opts::grid(10, 20, tick)).into_any_element()
        };
        let left = div()
            .flex()
            .flex_col()
            .flex_none()
            .child(stats_row(vec![stat("Utilization", format!("{:.0}%", s.cpu_total)), stat("Speed", format!("{:.2} GHz", s.cpu_mhz as f32 / 1000.0))]))
            .child(stats_row(vec![stat("Processes", s.procs.len().to_string()), stat("Threads", s.threads.to_string()), stat("Handles", s.handles.to_string())]).mt(px(5.)))
            .child(stats_row(vec![stat("Up time", uptime(s.uptime_s))]).mt(px(5.)));
        let mb = |b: u64| if b >= 1048576 { format!("{:.1} MB", b as f64 / 1048576.0) } else { format!("{} KB", b / 1024) };
        div()
            .flex()
            .flex_col()
            .flex_1()
            .child(Self::perf_title("CPU", st.name.clone()))
            .child(
                div()
                    .id("cpu-graph-mode")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cpu_logical = !this.cpu_logical;
                        super::prefs::set_raw("cpuGraph", if this.cpu_logical { "logical" } else { "overall" });
                        cx.notify();
                    }))
                    .child(caption("% Utilization over 60 seconds", "100%")),
            )
            .child(div().flex_1().min_h(px(120.)).mt(px(-1.)).child(graphs))
            .child(
                stats_block(
                    left,
                    kv_table(vec![
                        ("Base speed:", format!("{:.2} GHz", st.base_mhz as f32 / 1000.0)),
                        ("Sockets:", st.sockets.to_string()),
                        ("Cores:", st.cores.to_string()),
                        ("Logical processors:", st.logical.to_string()),
                        ("Virtualization:", if st.virtualization { "Enabled" } else { "Disabled" }.into()),
                        ("L1 cache:", mb(st.l1)),
                        ("L2 cache:", mb(st.l2)),
                        ("L3 cache:", mb(st.l3)),
                    ]),
                )
                .mt(px(22.)),
            )
    }

    fn memory_view(&self) -> Div {
        let st = &self.statics.mem;
        let m = &self.snap.mem;
        let used = m.total.saturating_sub(m.avail);
        let total = m.total.max(1) as f32;
        let modified = m.modified as f32 / total;
        let in_use = (used as f32 / total - modified).max(0.0);
        let standby = (m.standby as f32 / total).min((1.0 - in_use - modified).max(0.0));
        let installed = if st.installed > 0 { st.installed } else { m.total };
        let segment = |w: f32, fill: bool| {
            let d = div().h_full().flex_none().border_r_1().border_color(c(graph::MEMORY.stroke)).w(gpui::relative(w.max(0.0)));
            if fill {
                d.bg(c(graph::MEMORY.fill))
            } else {
                d
            }
        };
        let left = div()
            .flex()
            .flex_col()
            .flex_none()
            .child(stats_row(vec![stat("In use (Compressed)", format!("{} ({:.0} MB)", style::gb(used), self.snap.compressed as f64 / 1048576.0)), stat("Available", style::gb(m.avail))]))
            .child(stats_row(vec![stat("Committed", format!("{:.1}/{:.1} GB", m.commit as f64 / 1073741824.0, m.commit_limit as f64 / 1073741824.0)), stat("Cached", style::gb(m.cached))]).mt(px(5.)))
            .child(stats_row(vec![stat("Paged pool", style::size(m.paged_pool)), stat("Non-paged pool", style::size(m.nonpaged_pool))]).mt(px(5.)));
        div()
            .flex()
            .flex_col()
            .flex_1()
            .child(Self::perf_title("Memory", style::gb(installed)))
            .child(caption("Memory usage", style::gb(m.total)))
            .child(div().flex_1().min_h(px(100.)).mt(px(-1.)).child(graph::graph(vec![Series::new(data(Some(&self.hist.mem)), 100.0, graph::MEMORY)], Opts::grid(10, 20, self.ticks))))
            .child(caption("60 seconds", "0").mt(px(1.)))
            .child(caption("Memory composition", "").mt(px(1.)))
            .child(
                div()
                    .flex()
                    .flex_none()
                    .h(px(52.))
                    .mt(px(1.))
                    .border_1()
                    .border_color(c(graph::MEMORY.stroke))
                    .child(segment(in_use, true))
                    .child(segment(modified, true))
                    .child(segment(standby, false))
                    .child(div().flex_1()),
            )
            .child(
                stats_block(
                    left,
                    kv_table(vec![
                        ("Speed:", if st.speed_mhz > 0 { format!("{} MHz", st.speed_mhz) } else { String::new() }),
                        ("Slots used:", if st.slots_total > 0 { format!("{} of {}", st.slots_used, st.slots_total) } else { String::new() }),
                        ("Form factor:", st.form_factor.clone()),
                        ("Hardware reserved:", format!("{:.1} MB", installed.saturating_sub(m.total) as f64 / 1048576.0)),
                    ]),
                )
                .mt(px(22.)),
            )
    }

    fn disk_view(&self, i: usize) -> Div {
        let d = self.statics.disks.get(i).cloned().unwrap_or_default();
        let snap = self.snap.disks.get(i).cloned().unwrap_or_default();
        let read = data(self.hist.disk_read.get(i));
        let write = data(self.hist.disk_write.get(i));
        let peak = read.iter().chain(write.iter()).cloned().fold(0.0, f32::max);
        let (top, label, marker) = graph::rate_scale(peak, false);
        let legend = 0x218b8b;
        let left = div()
            .flex()
            .flex_col()
            .flex_none()
            .child(stats_row(vec![stat("Active time", format!("{:.0}%", snap.active)), stat("Average response time", if snap.resp_ms >= 0.05 { format!("{:.1} ms", snap.resp_ms) } else { "0 ms".into() })]))
            .child(stats_row(vec![legend_stat("Read speed", style::bytes_rate(snap.read_bps), legend, false), legend_stat("Write speed", style::bytes_rate(snap.write_bps), legend, true)]).mt(px(5.)));
        div()
            .flex()
            .flex_col()
            .flex_1()
            .child(Self::perf_title(d.title(), d.model.clone()))
            .child(caption("Active time", "100%"))
            .child(div().flex_1().min_h(px(100.)).mt(px(-1.)).px(px(2.)).child(graph::graph(vec![Series::new(data(self.hist.disk_active.get(i)), 100.0, graph::DISK)], Opts::grid(10, 20, self.ticks))))
            .child(caption("60 seconds", "0").mt(px(1.)))
            .child(caption("Disk transfer rate", label).mt(px(1.)))
            .child(div().flex_none().h(px(67.)).mt(px(-1.)).child(marked_graph(vec![Series::new(read, top, graph::DISK), Series::new(write, top, graph::DISK).dashed()], Opts::grid(10, 20, self.ticks), marker.map(|l| (peak / top, l)))))
            .child(caption("60 seconds", "0").mt(px(1.)))
            .child(
                stats_block(
                    left,
                    kv_table(vec![
                        ("Capacity:", format!("{:.0} GB", d.capacity as f64 / 1073741824.0)),
                        ("Formatted:", format!("{:.0} GB", d.formatted as f64 / 1073741824.0)),
                        ("System disk:", if d.system { "Yes" } else { "No" }.into()),
                        ("Page file:", if d.pagefile { "Yes" } else { "No" }.into()),
                        ("Type:", if d.ssd { "SSD" } else { "HDD" }.into()),
                    ]),
                )
                .mt(px(4.)),
            )
    }

    fn net_view(&self, luid: u64) -> Div {
        let n = self.snap.nets.iter().find(|n| n.luid == luid).cloned().unwrap_or_default();
        let (send, recv, top, label, marker) = self.net_scale(luid);
        let peak = send.iter().chain(recv.iter()).cloned().fold(0.0, f32::max);
        let legend = 0xef8ccb;
        let left = div()
            .flex()
            .flex_col()
            .flex_none()
            .child(legend_stat("Send", style::bps(n.send_bps), legend, true))
            .child(div().mt(px(5.)).flex().child(legend_stat("Receive", style::bps(n.recv_bps), legend, false)));
        div()
            .flex()
            .flex_col()
            .flex_1()
            .child(Self::perf_title(n.kind.clone(), n.description.clone()))
            .child(caption("Throughput", label))
            .child(div().flex_1().min_h(px(120.)).mt(px(-1.)).child(marked_graph(vec![Series::new(recv, top, graph::NET), Series::new(send, top, graph::NET).dashed()], Opts::grid(10, 20, self.ticks), marker.map(|l| (peak / top, l)))))
            .child(caption("60 seconds", "0").mt(px(1.)))
            .child(stats_block(left, kv_table(vec![("Adapter name:", n.alias.clone()), ("Connection type:", n.kind.clone()), ("IPv4 address:", n.ipv4.clone()), ("IPv6 address:", n.ipv6.clone())])).mt(px(4.)))
    }

    fn gpu_view(&self, i: usize) -> Div {
        let g = self.statics.gpus.get(i).cloned().unwrap_or_default();
        let snap = self.snap.gpus.get(i).cloned().unwrap_or_default();
        let engines = self.hist.gpu_engines.get(i).cloned().unwrap_or_default();
        let tick = self.ticks;
        let label = |k: usize| {
            div()
                .flex()
                .flex_1()
                .justify_between()
                .items_end()
                .child(div().flex().items_center().gap(px(5.)).child(glyph(0xE70D, 8., c(0xa8a8a8))).child(crate::win32::gpu::ENGINE_NAMES[k]))
                .child(format!("{:.0}%", snap.engines[k]))
        };
        let label_row = |a: usize, b: usize, top: f32| div().flex().flex_none().gap(px(8.)).h(px(18.)).mt(px(top)).text_size(px(11.5)).text_color(c(style::TEXT2)).child(label(a)).child(label(b));
        let graph_cell = |k: usize| div().flex_1().child(graph::graph(vec![Series::new(data(Some(&engines[k])), 100.0, graph::GPU)], Opts::grid(10, 6, tick)));
        let graph_row = |a: usize, b: usize, top: f32| div().flex().flex_1().gap(px(8.)).mt(px(top)).child(graph_cell(a)).child(graph_cell(b));
        let ded_max = g.dedicated_total.max(1) as f32;
        let sh_max = g.shared_total.max(1) as f32;
        let gbf = |b: u64| format!("{:.1}", b as f64 / 1073741824.0);
        let cell = |d: Div| div().w(px(121.)).flex_none().child(d);
        let left = div()
            .flex()
            .flex_col()
            .flex_none()
            .child(div().flex().child(cell(stat("Utilization", format!("{:.0}%", snap.utilization())))).child(stat("Dedicated GPU memory", format!("{}/{} GB", gbf(snap.dedicated_used), gbf(g.dedicated_total)))))
            .child(
                div()
                    .flex()
                    .mt(px(5.))
                    .child(cell(stat("GPU Memory", format!("{}/{} GB", gbf(snap.dedicated_used + snap.shared_used), gbf(g.dedicated_total + g.shared_total)))))
                    .child(stat("Shared GPU memory", format!("{}/{} GB", gbf(snap.shared_used), gbf(g.shared_total)))),
            )
            .when_some(snap.temperature, |el, t| el.child(div().flex().mt(px(5.)).child(cell(div())).child(stat("Temperature", format!("{t:.0} °C")))));
        div()
            .flex()
            .flex_col()
            .flex_1()
            .child(Self::perf_title("GPU", g.name.clone()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(160.))
                    .px(px(4.))
                    .child(label_row(0, 1, 4.))
                    .child(graph_row(0, 1, 3.))
                    .child(label_row(2, 3, 6.))
                    .child(graph_row(2, 3, 4.)),
            )
            .child(caption("Dedicated GPU memory", format!("{} GB", gbf(g.dedicated_total))).mt(px(10.)))
            .child(div().flex_none().h(px(67.)).mt(px(-1.)).child(graph::graph(vec![Series::new(data(self.hist.gpu_dedicated.get(i)), ded_max, graph::GPU)], Opts::grid(10, 20, tick))))
            .child(caption("Shared GPU memory", format!("{} GB", gbf(g.shared_total))).mt(px(3.)))
            .child(div().flex_none().h(px(66.)).child(graph::graph(vec![Series::new(data(self.hist.gpu_shared.get(i)), sh_max, graph::GPU)], Opts::grid(10, 20, tick))))
            .child(
                stats_block(
                    left,
                    kv_table(vec![
                        ("Driver version:", g.driver_version.clone()),
                        ("Driver date:", g.driver_date.clone()),
                        ("DirectX version:", g.directx.clone()),
                        ("Physical location:", g.location.clone()),
                        ("Hardware reserved memory:", format!("{:.0} MB", g.reserved as f64 / 1048576.0)),
                    ]),
                )
                .mt(px(9.)),
            )
    }

    pub(super) fn render_performance(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let entries = self.perf_entries();
        if !entries.contains(&self.perf_sel) {
            self.perf_sel = PerfSel::Cpu;
        }
        let mut side = div().id("perf-side").flex().flex_col().flex_none().w(px(212.)).h_full().pl(px(4.)).pr(px(4.)).overflow_y_scroll();
        for e in entries {
            side = side.child(self.sidebar_entry(e, cx));
        }
        let view = match self.perf_sel {
            PerfSel::Cpu => self.cpu_view(cx),
            PerfSel::Memory => self.memory_view(),
            PerfSel::Disk(i) => self.disk_view(i),
            PerfSel::Net(l) => self.net_view(l),
            PerfSel::Gpu(i) => self.gpu_view(i),
        };
        div()
            .flex()
            .flex_1()
            .min_h_0()
            .pt(px(7.))
            .child(side)
            .child(
                div()
                    .id("perf-view")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .pl(px(26.))
                    .pr(px(24.))
                    .pb(px(20.))
                    .overflow_y_scroll()
                    .on_mouse_down(MouseButton::Right, cx.listener(|this, _, _, cx| this.perf_graph_menu(cx)))
                    .child(view),
            )
            .into_any_element()
    }

    /// Right click on the resource list: Summary view / Hide graphs / Copy.
    fn perf_list_menu(&mut self, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let items = vec![
            Item::cmd(1, "Summary view", true).checked(self.summary == Some(Summary::List)),
            Item::cmd(2, "Hide graphs", true).checked(self.hide_graphs),
            Item::Sep,
            Item::cmd(3, "Copy\tCtrl+C", true),
        ];
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| this.perf_command(cmd, cx));
            }
        })
        .detach();
    }

    /// Right click on the graphs: Change graph to (CPU) / Show kernel times / Graph summary view /
    /// View / Copy.
    pub(super) fn perf_graph_menu(&mut self, cx: &mut Context<Self>) {
        use crate::win32::menu::Item;
        let kind = match self.perf_sel {
            PerfSel::Cpu => 0,
            PerfSel::Memory => 1,
            PerfSel::Disk(_) => 2,
            PerfSel::Net(_) => 3,
            PerfSel::Gpu(_) => 4,
        };
        let mut items = Vec::new();
        if kind == 0 {
            items.push(Item::Sub {
                text: "Change graph to".into(),
                items: vec![Item::radio(10, "Overall utilization", true, !self.cpu_logical), Item::radio(11, "Logical processors", true, self.cpu_logical), Item::radio(12, "NUMA nodes", false, false)],
            });
            items.push(Item::cmd(13, "Show kernel times", true).checked(self.kernel_times));
            items.push(Item::Sep);
        }
        items.push(Item::cmd(14, "Graph summary view", true).checked(self.summary == Some(Summary::Graph)));
        let has = [true, true, !self.statics.disks.is_empty(), !self.snap.nets.is_empty(), !self.statics.gpus.is_empty()];
        items.push(Item::Sub {
            text: "View".into(),
            items: ["CPU", "Memory", "Disk", "Network", "GPU"].iter().enumerate().map(|(i, t)| Item::radio(20 + i as u32, t, has[i], kind == i)).collect(),
        });
        items.push(Item::Sep);
        items.push(Item::cmd(3, "Copy\tCtrl+C", true));
        let rx = super::popup_menu(self.hwnd, items);
        cx.spawn(async move |this, cx| {
            if let Ok(Some(cmd)) = rx.await {
                let _ = this.update(cx, |this, cx| this.perf_command(cmd, cx));
            }
        })
        .detach();
    }

    fn perf_command(&mut self, cmd: u32, cx: &mut Context<Self>) {
        match cmd {
            1 => self.summary = if self.summary == Some(Summary::List) { None } else { Some(Summary::List) },
            2 => {
                self.hide_graphs = !self.hide_graphs;
                super::prefs::set_raw("hideGraphs", if self.hide_graphs { "1" } else { "0" });
            }
            3 => cx.write_to_clipboard(gpui::ClipboardItem::new_string(self.perf_text())),
            10 | 11 => {
                self.cpu_logical = cmd == 11;
                super::prefs::set_raw("cpuGraph", if self.cpu_logical { "logical" } else { "overall" });
            }
            13 => {
                self.kernel_times = !self.kernel_times;
                super::prefs::set_raw("kernelTimes", if self.kernel_times { "1" } else { "0" });
            }
            14 => self.summary = if self.summary == Some(Summary::Graph) { None } else { Some(Summary::Graph) },
            20 => self.perf_sel = PerfSel::Cpu,
            21 => self.perf_sel = PerfSel::Memory,
            22 => self.perf_sel = PerfSel::Disk(match self.perf_sel { PerfSel::Disk(i) => i, _ => 0 }),
            23 => {
                if let Some(n) = self.snap.nets.first() {
                    self.perf_sel = PerfSel::Net(n.luid);
                }
            }
            24 => self.perf_sel = PerfSel::Gpu(0),
            _ => {}
        }
        cx.notify();
    }

    /// "Copy": the selected resource's details as text, like Task Manager.
    fn perf_text(&self) -> String {
        let s = &self.snap;
        let mut lines: Vec<String> = Vec::new();
        let mut kv = |k: &str, v: String| lines.push(format!("\t{k}\t{v}"));
        let title;
        let name;
        match self.perf_sel {
            PerfSel::Cpu => {
                let st = &self.statics.cpu;
                title = "CPU".to_string();
                name = st.name.clone();
                kv("Utilization", format!("{:.0}%", s.cpu_total));
                kv("Speed", format!("{:.2} GHz", s.cpu_mhz as f32 / 1000.0));
                kv("Base speed:", format!("{:.2} GHz", st.base_mhz as f32 / 1000.0));
                kv("Sockets:", st.sockets.to_string());
                kv("Cores:", st.cores.to_string());
                kv("Logical processors:", st.logical.to_string());
                kv("Virtualization:", if st.virtualization { "Enabled" } else { "Disabled" }.into());
                kv("Processes", s.procs.len().to_string());
                kv("Threads", s.threads.to_string());
                kv("Handles", s.handles.to_string());
                kv("Up time", uptime(s.uptime_s));
            }
            PerfSel::Memory => {
                let m = &s.mem;
                title = "Memory".to_string();
                name = style::gb(self.statics.mem.installed.max(m.total));
                kv("In use (Compressed)", style::gb(m.total.saturating_sub(m.avail)));
                kv("Available", style::gb(m.avail));
                kv("Committed", format!("{:.1}/{:.1} GB", m.commit as f64 / 1073741824.0, m.commit_limit as f64 / 1073741824.0));
                kv("Cached", style::gb(m.cached));
                kv("Paged pool", style::size(m.paged_pool));
                kv("Non-paged pool", style::size(m.nonpaged_pool));
            }
            PerfSel::Disk(i) => {
                let d = self.statics.disks.get(i).cloned().unwrap_or_default();
                let n = s.disks.get(i).cloned().unwrap_or_default();
                title = d.title();
                name = d.model.clone();
                kv("Active time", format!("{:.0}%", n.active));
                kv("Average response time", format!("{:.1} ms", n.resp_ms));
                kv("Read speed", style::bytes_rate(n.read_bps));
                kv("Write speed", style::bytes_rate(n.write_bps));
                kv("Capacity:", format!("{:.0} GB", d.capacity as f64 / 1073741824.0));
                kv("Type:", if d.ssd { "SSD" } else { "HDD" }.into());
            }
            PerfSel::Net(luid) => {
                let n = s.nets.iter().find(|n| n.luid == luid).cloned().unwrap_or_default();
                title = n.kind.clone();
                name = n.description.clone();
                kv("Send", style::bps(n.send_bps));
                kv("Receive", style::bps(n.recv_bps));
                kv("Adapter name:", n.alias.clone());
                kv("IPv4 address:", n.ipv4.clone());
                kv("IPv6 address:", n.ipv6.clone());
            }
            PerfSel::Gpu(i) => {
                let g = self.statics.gpus.get(i).cloned().unwrap_or_default();
                let n = s.gpus.get(i).cloned().unwrap_or_default();
                title = format!("GPU {i}");
                name = g.name.clone();
                kv("Utilization", format!("{:.0}%", n.utilization()));
                kv("Dedicated GPU memory", format!("{:.1}/{:.1} GB", n.dedicated_used as f64 / 1073741824.0, g.dedicated_total as f64 / 1073741824.0));
                kv("Shared GPU memory", format!("{:.1}/{:.1} GB", n.shared_used as f64 / 1073741824.0, g.shared_total as f64 / 1073741824.0));
                kv("Driver version:", g.driver_version.clone());
                kv("Driver date:", g.driver_date.clone());
            }
        }
        format!("{title}\r\n\r\n\t{name}\r\n\r\n{}\r\n", lines.join("\r\n"))
    }

    /// Summary views: the resource list alone, or the selected graph alone (double click returns).
    pub(super) fn render_summary(&mut self, kind: Summary, cx: &mut Context<Self>) -> AnyElement {
        let body: AnyElement = match kind {
            Summary::List => {
                let mut list = div().id("summary-list").flex().flex_col().size_full().p(px(4.)).overflow_y_scroll();
                for e in self.perf_entries() {
                    list = list.child(self.sidebar_entry(e, cx));
                }
                list.into_any_element()
            }
            Summary::Graph => {
                let view = match self.perf_sel {
                    PerfSel::Cpu => self.cpu_view(cx),
                    PerfSel::Memory => self.memory_view(),
                    PerfSel::Disk(i) => self.disk_view(i),
                    PerfSel::Net(l) => self.net_view(l),
                    PerfSel::Gpu(i) => self.gpu_view(i),
                };
                div().id("summary-graph").flex().flex_col().size_full().p(px(12.)).on_mouse_down(MouseButton::Right, cx.listener(|this, _, _, cx| this.perf_graph_menu(cx))).child(view).into_any_element()
            }
        };
        div()
            .id("summary")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .bg(c(style::BG))
            .on_click(cx.listener(|this, e: &ClickEvent, _, cx| {
                if e.click_count() == 2 {
                    this.summary = None;
                    cx.notify();
                }
            }))
            .child(body)
            .into_any_element()
    }
}
