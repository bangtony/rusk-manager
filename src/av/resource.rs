//! ResourceAbuseDetector (guide §15.7): per-process CPU history (cumulative CPU time deltas over
//! the real interval, per process identity so PID reuse starts a new series), and two
//! independent rules:
//! * RESOURCE_ABUSE_CANDIDATE — sustained background CPU from a windowless process;
//! * MONITOR_CORRELATED_ACTIVITY_CHANGE — load drops (or the process exits) right after an
//!   observer appears (Rusk Manager brought to the front, or taskmgr.exe started) and comes back
//!   after it goes away. Wording: "load dropped after the observer appeared", not "it hides".
//! History exists only while Rusk Manager runs (no background service); per-process GPU
//! utilization is not collected (coverage gap shown in the UI); missing samples are gaps, not 0 %.

use std::collections::{HashMap, VecDeque};

use super::model::{Family, Signal};
use crate::win32::sys::Proc;

const HISTORY_MS: i64 = 600_000;
const PRE_MS: i64 = 30_000;
const POST_MS: i64 = 15_000;
const RESUME_MS: i64 = 60_000;
const MIN_SAMPLES: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserverEvent {
    Started,
    Exited,
}

#[derive(Clone, Debug)]
pub struct Case {
    pub key: (u32, i64),
    pub name: String,
    pub observer: String,
    pub t1_ms: i64,
    pub pre: f32,
    pub post: Option<f32>,
    pub exited_near_t1: bool,
    pub t2_ms: Option<i64>,
    pub resumed: Option<f32>,
    pub phase: &'static str,
    pub cycles: u32,
}

impl Case {
    pub fn describe(&self) -> String {
        let mut s = format!("Before {} appeared: {:.2} cores (30 s average).", self.observer, self.pre);
        if self.exited_near_t1 {
            s.push_str(" The process exited right after.");
        } else if let Some(p) = self.post {
            s.push_str(&format!(" After: {p:.2} cores."));
        }
        if let Some(r) = self.resumed {
            s.push_str(&format!(" After the observer went away the load came back to {r:.2} cores."));
        }
        s
    }
}

struct Series {
    name: String,
    windowed: bool,
    samples: VecDeque<(i64, f32)>,
    last: Option<(i64, u64)>,
    alive: bool,
}

#[derive(Default)]
pub struct Monitor {
    series: HashMap<(u32, i64), Series>,
    observers: VecDeque<(i64, ObserverEvent, String)>,
    observer_on: bool,
    pub cases: Vec<Case>,
    pub abuse: HashMap<(u32, i64), (f32, i64)>,
    rusk_bg_since: Option<i64>,
    taskmgr: Option<(u32, i64)>,
    cpus: usize,
}

fn mean(v: &[(i64, f32)]) -> Option<f32> {
    (v.len() >= MIN_SAMPLES).then(|| v.iter().map(|s| s.1).sum::<f32>() / v.len() as f32)
}

impl Monitor {
    pub fn new() -> Monitor {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        Monitor { cpus, ..Default::default() }
    }

    fn window(&self, key: &(u32, i64), from: i64, to: i64) -> Vec<(i64, f32)> {
        self.series.get(key).map(|s| s.samples.iter().filter(|(t, _)| *t >= from && *t < to).copied().collect()).unwrap_or_default()
    }

    /// Rusk Manager's own window came to the front / went to the background.
    pub fn rusk_foreground(&mut self, fg: bool, now: i64) {
        if fg {
            // Only an appearance after ≥ 30 s in the background has a "before" period.
            if self.rusk_bg_since.is_some_and(|t| now - t >= PRE_MS) {
                self.observer(ObserverEvent::Started, "Rusk Manager", now);
            }
            self.rusk_bg_since = None;
        } else {
            if self.observer_on && self.taskmgr.is_none() {
                self.observer(ObserverEvent::Exited, "Rusk Manager", now);
            }
            self.rusk_bg_since = Some(now);
        }
    }

    fn observer(&mut self, ev: ObserverEvent, who: &str, now: i64) {
        self.observers.push_back((now, ev, who.to_string()));
        while self.observers.len() > 200 {
            self.observers.pop_front();
        }
        match ev {
            ObserverEvent::Started => {
                self.observer_on = true;
                let keys: Vec<(u32, i64)> = self.series.keys().copied().collect();
                for key in keys {
                    let s = &self.series[&key];
                    if s.windowed || !s.alive {
                        continue; // games / windowed apps legitimately drop when they lose focus
                    }
                    let pre = self.window(&key, now - PRE_MS, now);
                    if let Some(m) = mean(&pre) {
                        if m >= 0.4 {
                            let cycles = self.cases.iter().filter(|c| c.key == key && c.phase == "Resumed").count() as u32;
                            self.cases.push(Case { key, name: s.name.clone(), observer: who.into(), t1_ms: now, pre: m, post: None, exited_near_t1: false, t2_ms: None, resumed: None, phase: "Observed", cycles });
                        }
                    }
                }
            }
            ObserverEvent::Exited => {
                self.observer_on = false;
                for c in self.cases.iter_mut().filter(|c| c.phase == "Dropped" && c.t2_ms.is_none()) {
                    c.t2_ms = Some(now);
                }
            }
        }
    }

    /// One snapshot (`now`: wall ms of the sample).
    pub fn sample(&mut self, procs: &[Proc], now: i64) {
        let cpus = self.cpus.max(1) as f32;
        let _ = cpus;
        for s in self.series.values_mut() {
            s.alive = false;
        }
        let mut seen_taskmgr = None;
        for p in procs {
            if p.pid <= 4 {
                continue;
            }
            let key = (p.pid, p.create);
            if p.name.eq_ignore_ascii_case("taskmgr.exe") && p.info.path.to_lowercase().ends_with(r"\system32\taskmgr.exe") {
                seen_taskmgr = Some(key);
            }
            let s = self.series.entry(key).or_insert_with(|| Series { name: p.name.clone(), windowed: false, samples: VecDeque::new(), last: None, alive: true });
            s.alive = true;
            s.windowed |= p.window.is_some();
            if p.cpu_time != u64::MAX {
                if let Some((t0, c0)) = s.last {
                    let dt = now - t0;
                    if dt >= 200 && p.cpu_time >= c0 {
                        let cores = (p.cpu_time - c0) as f32 / 10_000.0 / dt as f32;
                        s.samples.push_back((now, cores));
                    }
                }
                s.last = Some((now, p.cpu_time));
            }
            while s.samples.front().is_some_and(|(t, _)| now - *t > HISTORY_MS) {
                s.samples.pop_front();
            }
        }
        // taskmgr.exe lifecycle as observer events.
        match (self.taskmgr, seen_taskmgr) {
            (None, Some(k)) => {
                self.taskmgr = Some(k);
                self.observer(ObserverEvent::Started, "Task Manager (taskmgr.exe)", now);
            }
            (Some(_), None) => {
                self.taskmgr = None;
                self.observer(ObserverEvent::Exited, "Task Manager (taskmgr.exe)", now);
            }
            _ => {}
        }
        // Advance cases.
        let mut updates = Vec::new();
        for (i, c) in self.cases.iter().enumerate() {
            let alive = self.series.get(&c.key).is_some_and(|s| s.alive);
            match c.phase {
                "Observed" if now - c.t1_ms >= POST_MS || !alive => {
                    if !alive && now - c.t1_ms <= POST_MS + 2_000 {
                        updates.push((i, "Dropped", None, true));
                    } else {
                        let post = self.window(&c.key, c.t1_ms, c.t1_ms + POST_MS);
                        match mean(&post) {
                            Some(m) if m <= c.pre * 0.3 => updates.push((i, "Dropped", Some(m), false)),
                            Some(m) => updates.push((i, "No change", Some(m), false)),
                            None => updates.push((i, "Incomplete", None, false)),
                        }
                    }
                }
                "Dropped" => {
                    if let Some(t2) = c.t2_ms {
                        if now - t2 >= RESUME_MS {
                            let w = self.window(&c.key, t2, t2 + RESUME_MS);
                            match mean(&w) {
                                Some(m) if m >= c.pre * 0.7 => updates.push((i, "Resumed", Some(m), false)),
                                _ => updates.push((i, "Dropped (no resume)", None, false)),
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        for (i, phase, v, exited) in updates {
            let c = &mut self.cases[i];
            match phase {
                "Resumed" | "Dropped (no resume)" => c.resumed = v,
                _ => {
                    c.post = v;
                    c.exited_near_t1 = exited;
                }
            }
            c.phase = phase;
        }
        self.cases.retain(|c| now - c.t1_ms < 3_600_000 && c.phase != "No change" && c.phase != "Incomplete");
        // Sustained background load.
        self.abuse.clear();
        for (key, s) in &self.series {
            if !s.alive || s.windowed {
                continue;
            }
            let recent: Vec<&(i64, f32)> = s.samples.iter().filter(|(t, _)| now - *t <= 120_000).collect();
            if recent.len() < 20 || recent.first().is_some_and(|(t, _)| now - *t < 90_000) {
                continue;
            }
            let m = recent.iter().map(|x| x.1).sum::<f32>() / recent.len() as f32;
            let busy = recent.iter().filter(|x| x.1 >= 0.3).count() as f32 / recent.len() as f32;
            if m >= 0.5 && busy >= 0.8 {
                self.abuse.insert(*key, (m, now - recent[0].0));
            }
        }
        self.series.retain(|_, s| s.alive || s.samples.back().is_some_and(|(t, _)| now - *t < HISTORY_MS));
    }

    /// Signals for the process rules.
    pub fn signals(&self) -> HashMap<(u32, i64), Vec<Signal>> {
        let mut out: HashMap<(u32, i64), Vec<Signal>> = HashMap::new();
        for (key, (m, dur)) in &self.abuse {
            out.entry(*key).or_default().push(Signal::new("RESOURCE_ABUSE_CANDIDATE", Family::Resource, 15, format!("Sustained background CPU: {m:.1} cores for {} s with no window", dur / 1000), "A resource fact, not proof of a miner".to_string()).t("T1496"));
        }
        for c in &self.cases {
            match c.phase {
                "Resumed" => {
                    let w = if c.cycles >= 1 { 40 } else { 30 };
                    out.entry(c.key).or_default().push(Signal::new("MONITOR_CORRELATED_ACTIVITY_CHANGE", Family::Behavior, w, format!("Load dropped after {} appeared and came back after it closed{}", c.observer, if c.cycles >= 1 { " (repeated)" } else { "" }), c.describe()).t("T1497"));
                }
                "Dropped" | "Dropped (no resume)" => {
                    out.entry(c.key).or_default().push(Signal::new("MONITOR_CORRELATED_ACTIVITY_CHANGE", Family::Resource, 15, format!("Load dropped right after {} appeared (partial case)", c.observer), c.describe()).t("T1497"));
                }
                _ => {}
            }
        }
        out
    }
}
