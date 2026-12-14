//! Performance graphs drawn on a canvas like Task Manager's: a grid whose vertical lines scroll
//! with time (one line per 3 samples), a filled area, 1 px lines (solid or dashed), an optional
//! peak marker line, and the 757575 border. Colors are Task Manager's dark-mode ones.

use gpui::{canvas, point, px, rgb, rgba, size, BorderStyle, Bounds, IntoElement, PathBuilder, Pixels, Styled};

use super::app::HISTORY_LEN;
use super::style;

#[derive(Clone, Copy)]
pub struct Palette {
    pub stroke: u32,
    pub fill: u32,
}

pub const CPU: Palette = Palette { stroke: 0x38b4de, fill: 0x0f313b };
pub const MEMORY: Palette = Palette { stroke: 0x5c9efa, fill: 0x0f1d34 };
pub const DISK: Palette = Palette { stroke: 0x84c718, fill: 0x1a2806 };
pub const NET: Palette = Palette { stroke: 0xf5628e, fill: 0x430f22 };
pub const GPU: Palette = Palette { stroke: 0xde68f2, fill: 0x410f46 };
/// "Show kernel times": the privileged part of the CPU graph, a deeper shade under the line.
pub const CPU_KERNEL: Palette = Palette { stroke: 0x1f7fa3, fill: 0x16495b };

/// Inside a fill the grid shows as the fill color lifted by 0x0b.
fn lift(c: u32, by: u32) -> u32 {
    let ch = |s: u32| (((c >> s) & 0xff) + by).min(255) << s;
    ch(16) | ch(8) | ch(0)
}

#[derive(Clone)]
pub struct Series {
    pub data: Vec<f32>,
    pub max: f32,
    pub palette: Palette,
    pub filled: bool,
    pub dashed: bool,
}

impl Series {
    pub fn new(data: impl IntoIterator<Item = f32>, max: f32, palette: Palette) -> Series {
        Series { data: data.into_iter().collect(), max, palette, filled: true, dashed: false }
    }
    pub fn dashed(mut self) -> Series {
        self.dashed = true;
        self.filled = false;
        self
    }
}

#[derive(Clone, Copy)]
pub struct Opts {
    pub rows: usize,
    pub cols: usize,
    /// Samples taken so far (scrolls the vertical grid lines).
    pub tick: u64,
    /// Peak marker line, as a fraction of the height.
    pub marker: Option<f32>,
    /// Mini graph of the Performance list: 292929 inside, no grid.
    pub mini: bool,
    pub marker_color: u32,
}

impl Opts {
    pub fn grid(rows: usize, cols: usize, tick: u64) -> Opts {
        Opts { rows, cols, tick, marker: None, mini: false, marker_color: NET.stroke }
    }
}

pub fn graph(series: Vec<Series>, o: Opts) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |b, _, window, _| {
            let inner = Bounds::new(point(b.origin.x + px(1.), b.origin.y + px(1.)), size(b.size.width - px(2.), b.size.height - px(2.)));
            let (x0, y0, w, h) = (f32::from(inner.origin.x), f32::from(inner.origin.y), f32::from(inner.size.width), f32::from(inner.size.height));
            if o.mini {
                window.paint_quad(gpui::fill(inner, style::c(0x292929)));
            }
            let step = w / (HISTORY_LEN - 1) as f32;
            let pts = |s: &Series| -> Vec<(f32, f32)> {
                let n = s.data.len();
                s.data
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let k = if s.max > 0.0 { (v / s.max).clamp(0.0, 1.0) } else { 0.0 };
                        (x0 + w - (n - 1 - i) as f32 * step, y0 + h - k * h)
                    })
                    .collect()
            };
            // Top of the (first) filled area at x, if any.
            let filled: Option<(Vec<(f32, f32)>, u32)> = series.iter().find(|s| s.filled && s.data.len() >= 2).map(|s| (pts(s), s.palette.fill));
            let fill_top = |x: f32| -> Option<f32> {
                let (p, _) = filled.as_ref()?;
                if x < p[0].0 || x > p[p.len() - 1].0 {
                    return None;
                }
                let i = p.partition_point(|q| q.0 <= x).clamp(1, p.len() - 1);
                let (a, c) = (p[i - 1], p[i]);
                let t = if c.0 > a.0 { (x - a.0) / (c.0 - a.0) } else { 0.0 };
                Some(a.1 + (c.1 - a.1) * t)
            };
            let line = |window: &mut gpui::Window, x: f32, y: f32, ww: f32, hh: f32, color: u32| {
                if ww > 0.0 && hh > 0.0 {
                    window.paint_quad(gpui::fill(Bounds::new(point(px(x), px(y)), size(px(ww), px(hh))), style::c(color)));
                }
            };
            // Fill first, the grid over it (lifted inside the fill).
            // Every filled series, in order (CPU: total, then kernel time over it).
            for s in series.iter().filter(|s| s.filled && s.data.len() >= 2) {
                let p = pts(s);
                let mut path = PathBuilder::fill();
                path.move_to(point(px(p[0].0), px(y0 + h)));
                for q in &p {
                    path.line_to(point(px(q.0), px(q.1)));
                }
                path.line_to(point(px(p[p.len() - 1].0), px(y0 + h)));
                path.close();
                if let Ok(path) = path.build() {
                    window.paint_path(path, style::c(s.palette.fill));
                }
            }
            // Light theme: the grid keeps its color inside the (pale) fill.
            let inside = if style::is_light() { style::GRAPH_GRID } else { filled.as_ref().map(|f| lift(f.1, 0x0b)).unwrap_or(style::GRAPH_GRID) };
            if !o.mini {
                for r in 1..o.rows {
                    let y = (y0 + h * r as f32 / o.rows as f32).floor();
                    match filled.as_ref() {
                        None => line(window, x0, y, w, 1.0, style::GRAPH_GRID),
                        Some((p, _)) => {
                            // Split the line where it enters / leaves the filled area.
                            let mut cur = x0;
                            let mut state = fill_top(x0).is_some_and(|t| t <= y);
                            let mut cuts: Vec<(f32, bool)> = Vec::new();
                            for k in 1..p.len() {
                                let (a, c) = (p[k - 1], p[k]);
                                let ia = a.1 <= y;
                                let ic = c.1 <= y;
                                if ia != ic {
                                    let t = (y - a.1) / (c.1 - a.1);
                                    cuts.push((a.0 + (c.0 - a.0) * t, ic));
                                }
                            }
                            if p[0].0 > x0 {
                                state = false;
                                cuts.insert(0, (p[0].0, p[0].1 <= y));
                            }
                            for (x, s) in cuts {
                                line(window, cur, y, x - cur, 1.0, if state { inside } else { style::GRAPH_GRID });
                                cur = x;
                                state = s;
                            }
                            line(window, cur, y, x0 + w - cur, 1.0, if state { inside } else { style::GRAPH_GRID });
                        }
                    }
                }
                let per_col = (HISTORY_LEN - 1) as f32 / o.cols as f32;
                let col_w = w / o.cols as f32;
                let shift = (o.tick as f32 % per_col.max(1.0)) * step;
                for c in 1..=o.cols {
                    let x = (x0 + c as f32 * col_w - shift).floor();
                    if x <= x0 || x >= x0 + w {
                        continue;
                    }
                    match fill_top(x) {
                        Some(t) => {
                            line(window, x, y0, 1.0, t - y0, style::GRAPH_GRID);
                            line(window, x, t, 1.0, y0 + h - t, inside);
                        }
                        None => line(window, x, y0, 1.0, h, style::GRAPH_GRID),
                    }
                }
            }
            if let Some(m) = o.marker {
                let y = (y0 + h - m.clamp(0.0, 1.0) * h).floor();
                line(window, x0, y, w, 1.0, o.marker_color);
            }
            for s in series.iter().filter(|s| s.data.len() >= 2) {
                let p = pts(s);
                let mut path = if s.dashed { PathBuilder::stroke(px(1.)).dash_array(&[px(3.), px(2.)]) } else { PathBuilder::stroke(px(1.)) };
                path.move_to(point(px(p[0].0), px(p[0].1)));
                for q in &p[1..] {
                    path.line_to(point(px(q.0), px(q.1)));
                }
                if let Ok(path) = path.build() {
                    window.paint_path(path, style::c(s.palette.stroke));
                }
            }
            let _ = rgba;
            window.paint_quad(gpui::outline(b, style::c(style::GRAPH_BORDER), BorderStyle::Solid));
        },
    )
    .size_full()
}

/// The 60 x 40 graph of a Performance list entry.
pub fn mini(series: Vec<Series>, marker: Option<f32>) -> impl IntoElement {
    let series = series
        .into_iter()
        .map(|mut s| {
            s.palette.fill = lift(s.palette.fill, 0x0a);
            s
        })
        .collect();
    graph(series, Opts { rows: 1, cols: 1, tick: 0, marker, mini: true, marker_color: NET.stroke })
}

/// Task Manager's rate scale: the peak over the window is drawn at 70 % of the height, the top
/// is that value rounded to a whole unit (at least 100 K). Returns (top, top label, marker label).
pub fn rate_scale(peak: f32, bits: bool) -> (f32, String, Option<String>) {
    let (k, m, g) = if bits { (1e3, 1e6, 1e9) } else { (1024.0, 1048576.0, 1073741824.0) };
    let unit = |v: f32| -> (f32, &'static str) {
        if v >= g {
            (g, if bits { "Gbps" } else { "GB/s" })
        } else if v >= m {
            (m, if bits { "Mbps" } else { "MB/s" })
        } else {
            (k, if bits { "Kbps" } else { "KB/s" })
        }
    };
    let want = peak / 0.7;
    let (u, name) = unit(want);
    let top = ((want / u).round().max(1.0) * u).max(100.0 * k);
    let (tu, tname) = unit(top);
    let label = format!("{} {tname}", (top / tu).round());
    if top <= 100.0 * k {
        return (top, label, None);
    }
    let (pu, pname) = unit(peak);
    let _ = name;
    let pv = peak / pu;
    let marker = if pv >= 100.0 { format!("{pv:.0} {pname}") } else { format!("{pv:.1} {pname}") };
    let _ = u;
    (top, label, Some(marker))
}
