//! Process timeline and Windows event log ingestion (guide §7, §31): process start / exit from
//! consecutive snapshots (short-lived processes between samples are missed — stated), plus the
//! security-relevant event logs when present: Sysmon (process create, network, file create,
//! registry, DNS, tampering, remote threads), Security 4688 (process creation auditing) and
//! Microsoft Defender detections. Each channel keeps a bookmark (last record ID) on disk, so a
//! restart neither loses nor duplicates events; a missing channel is reported as unavailable.

use std::collections::{HashMap, VecDeque};

use windows::core::PCWSTR;
use windows::Win32::System::EventLog::{EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EVT_HANDLE};

use super::model::Status;
use super::util;
use crate::win32::fs::to_wide_null;
use crate::win32::sys::Proc;

#[derive(Clone, Debug)]
pub struct Event {
    pub at_ms: i64,
    pub source: &'static str,
    pub kind: String,
    pub pid: u32,
    pub text: String,
    /// Image path when the event names one (Sysmon / 4688).
    pub image: String,
}

pub struct Timeline {
    pub events: VecDeque<Event>,
    prev: HashMap<(u32, i64), (String, String, u32)>,
    pub first_ms: i64,
    pub channels: Vec<(&'static str, Status, String)>,
    bookmarks: HashMap<String, u64>,
}

const MAX_EVENTS: usize = 5000;

fn bookmark_file() -> std::path::PathBuf {
    util::data_dir().join("event_bookmarks.json")
}

impl Timeline {
    pub fn new() -> Timeline {
        let bookmarks = std::fs::read(bookmark_file()).ok().and_then(|b| serde_json::from_slice::<HashMap<String, u64>>(&b).ok()).unwrap_or_default();
        Timeline { events: VecDeque::new(), prev: HashMap::new(), first_ms: 0, channels: Vec::new(), bookmarks }
    }

    fn push(&mut self, e: Event) {
        self.events.push_back(e);
        while self.events.len() > MAX_EVENTS {
            self.events.pop_front();
        }
    }

    pub fn sample(&mut self, procs: &[Proc], now: i64) {
        let cur: HashMap<(u32, i64), (String, String, u32)> = procs.iter().filter(|p| p.pid > 4).map(|p| ((p.pid, p.create), (p.name.clone(), p.info.path.clone(), p.ppid))).collect();
        if self.first_ms == 0 {
            self.first_ms = now;
            self.prev = cur;
            return;
        }
        let names: HashMap<u32, &str> = procs.iter().map(|p| (p.pid, p.name.as_str())).collect();
        let mut new_events = Vec::new();
        for (k, (name, path, ppid)) in &cur {
            if !self.prev.contains_key(k) {
                let parent = names.get(ppid).copied().unwrap_or("exited process");
                new_events.push(Event { at_ms: util::filetime_ms(k.1).max(now - 5000), source: "Snapshot", kind: "Process started".into(), pid: k.0, text: format!("{name} (parent {parent}, PID {ppid})"), image: path.clone() });
            }
        }
        for (k, (name, path, _)) in &self.prev {
            if !cur.contains_key(k) {
                new_events.push(Event { at_ms: now, source: "Snapshot", kind: "Process exited".into(), pid: k.0, text: name.clone(), image: path.clone() });
            }
        }
        new_events.sort_by_key(|e| e.at_ms);
        for e in new_events {
            self.push(e);
        }
        self.prev = cur;
    }

    /// Reads new records of the event log channels (on the engine thread, occasionally).
    pub fn ingest_logs(&mut self) {
        self.channels.clear();
        let specs: [(&'static str, &str, &str); 3] = [
            ("Sysmon", "Microsoft-Windows-Sysmon/Operational", "*[System[(EventID=1 or EventID=3 or EventID=6 or EventID=7 or EventID=8 or EventID=10 or EventID=11 or EventID=12 or EventID=13 or EventID=15 or EventID=19 or EventID=20 or EventID=21 or EventID=22 or EventID=23 or EventID=25 or EventID=29)]]"),
            ("Security 4688", "Security", "*[System[(EventID=4688)]]"),
            ("Microsoft Defender", "Microsoft-Windows-Windows Defender/Operational", "*[System[(EventID=1116 or EventID=1117 or EventID=1006 or EventID=1007 or EventID=5001 or EventID=5007)]]"),
        ];
        for (label, channel, query) in specs {
            match read_channel(channel, query, self.bookmarks.get(channel).copied(), 400) {
                Ok((events, last)) => {
                    let n = events.len();
                    for e in events {
                        let ev = to_event(label, &e);
                        self.push(ev);
                    }
                    if let Some(l) = last {
                        self.bookmarks.insert(channel.to_string(), l);
                    }
                    self.channels.push((label, Status::Complete, format!("{n} new event(s)")));
                }
                Err((st, msg)) => self.channels.push((label, st, msg)),
            }
        }
        let mut sorted: Vec<Event> = self.events.drain(..).collect();
        sorted.sort_by_key(|e| e.at_ms);
        self.events = sorted.into_iter().collect();
        if let Ok(s) = serde_json::to_string(&self.bookmarks) {
            let _ = std::fs::write(bookmark_file(), s);
        }
    }
}

struct RawEvent {
    id: u32,
    record: u64,
    time_ms: i64,
    data: Vec<(String, String)>,
}

fn attr(xml: &str, tag: &str, name: &str) -> Option<String> {
    let i = xml.find(&format!("<{tag} "))?;
    let rest = &xml[i..];
    let end = rest.find('>')?;
    let head = &rest[..end];
    let k = head.find(&format!("{name}='")).map(|k| (k, '\'')).or_else(|| head.find(&format!("{name}=\"")).map(|k| (k, '"')))?;
    let start = k.0 + name.len() + 2;
    let stop = head[start..].find(k.1)? + start;
    Some(head[start..stop].to_string())
}

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let i = xml.find(&open)? + open.len();
    let j = xml[i..].find(&format!("</{tag}>"))? + i;
    Some(xml[i..j].to_string())
}

fn iso_ms(s: &str) -> i64 {
    // 2026-12-14T01:12:54.1234567Z or 2026-12-14T01:12:54Z
    let p = |a: usize, b: usize| s.get(a..b).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (y, mo, d, h, mi, se) = (p(0, 4), p(5, 7), p(8, 10), p(11, 13), p(14, 16), p(17, 19));
    let ms = s
        .get(19..)
        .and_then(|rest| rest.strip_prefix('.'))
        .map(|frac| {
            let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).take(3).collect();
            match digits.len() {
                1 => digits.parse::<i64>().unwrap_or(0) * 100,
                2 => digits.parse::<i64>().unwrap_or(0) * 10,
                3 => digits.parse::<i64>().unwrap_or(0),
                _ => 0,
            }
        })
        .unwrap_or(0);
    // Days from civil (Howard Hinnant).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (mo + if mo > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    ((days * 86_400 + h * 3600 + mi * 60 + se) * 1000) + ms
}

fn unescape(s: &str) -> String {
    s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'")
}

fn parse_xml(xml: &str) -> RawEvent {
    let id = tag_text(xml, "EventID").and_then(|v| v.parse().ok()).or_else(|| {
        let i = xml.find("<EventID")?;
        let r = &xml[i..];
        let a = r.find('>')? + 1;
        let b = r.find("</EventID>")?;
        r[a..b].parse().ok()
    }).unwrap_or(0);
    let record = tag_text(xml, "EventRecordID").and_then(|v| v.parse().ok()).unwrap_or(0);
    let time_ms = attr(xml, "TimeCreated", "SystemTime").map(|t| iso_ms(&t)).unwrap_or(0);
    let mut data = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Data Name=") {
        rest = &rest[i + 11..];
        let q = rest.chars().next().unwrap_or('\'');
        let Some(ne) = rest[1..].find(q) else { break };
        let name = rest[1..1 + ne].to_string();
        let after = &rest[1 + ne + 1..];
        let Some(gt) = after.find('>') else { break };
        if after[..gt].trim_end().ends_with('/') {
            data.push((name, String::new()));
            rest = &after[gt + 1..];
            continue;
        }
        let Some(end) = after[gt + 1..].find("</Data>").map(|j| gt + 1 + j) else { break };
        data.push((name, unescape(&after[gt + 1..end])));
        rest = &after[end + 7..];
    }
    RawEvent { id, record, time_ms, data }
}

fn read_channel(channel: &str, query: &str, after: Option<u64>, max: usize) -> Result<(Vec<RawEvent>, Option<u64>), (Status, String)> {
    let c = to_wide_null(channel);
    let q = to_wide_null(query);
    unsafe {
        let rs = match EvtQuery(EVT_HANDLE::default(), PCWSTR(c.as_ptr()), PCWSTR(q.as_ptr()), (EvtQueryChannelPath.0 | EvtQueryReverseDirection.0) as u32) {
            Ok(h) => h,
            Err(e) => {
                let code = e.code().0 as u32;
                return Err(match code {
                    0x80070005 => (Status::AccessDenied, "Needs administrator rights".into()),
                    0x80073AA1 | 0x80070002 | 0x80073A9A => (Status::Unavailable, "Not installed / channel missing".into()),
                    _ => (Status::Failed, e.message()),
                });
            }
        };
        let mut out = Vec::new();
        let mut newest = None;
        'outer: loop {
            let mut handles = [0isize; 32];
            let mut got = 0u32;
            if EvtNext(rs, &mut handles, 1000, 0, &mut got).is_err() || got == 0 {
                break;
            }
            let batch = &handles[..got as usize];
            for (idx, &h) in batch.iter().enumerate() {
                let eh = EVT_HANDLE(h);
                let mut used = 0u32;
                let mut props = 0u32;
                let _ = EvtRender(EVT_HANDLE::default(), eh, EvtRenderEventXml.0 as u32, 0, None, &mut used, &mut props);
                let mut buf = vec![0u16; used as usize / 2 + 1];
                let xml = if EvtRender(EVT_HANDLE::default(), eh, EvtRenderEventXml.0 as u32, (buf.len() * 2) as u32, Some(buf.as_mut_ptr() as *mut _), &mut used, &mut props).is_ok() {
                    crate::win32::fs::from_wide(&buf)
                } else {
                    String::new()
                };
                let _ = EvtClose(eh);
                if xml.is_empty() {
                    continue;
                }
                let ev = parse_xml(&xml);
                if newest.is_none() {
                    newest = Some(ev.record);
                }
                if after.is_some_and(|a| ev.record <= a) || out.len() >= max {
                    // Close the remaining handles of this batch.
                    for &rem in &batch[idx + 1..] {
                        let _ = EvtClose(EVT_HANDLE(rem));
                    }
                    break 'outer;
                }
                out.push(ev);
            }
        }
        let _ = EvtClose(rs);
        out.reverse();
        Ok((out, newest.or(after)))
    }
}

fn get<'a>(d: &'a [(String, String)], k: &str) -> &'a str {
    d.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn to_event(source: &'static str, e: &RawEvent) -> Event {
    let d = &e.data;
    let pid: u32 = get(d, "ProcessId").parse().or_else(|_| u32::from_str_radix(get(d, "NewProcessId").trim_start_matches("0x"), 16)).unwrap_or(0);
    let (kind, text, image) = match (source, e.id) {
        ("Sysmon", 1) => ("Process create".to_string(), format!("{} ← {} | {}", get(d, "Image"), get(d, "ParentImage"), util::redact(&get(d, "CommandLine").chars().take(300).collect::<String>())), get(d, "Image").to_string()),
        ("Sysmon", 3) => ("Network connect".into(), format!("{} → {}:{} ({})", get(d, "Image"), get(d, "DestinationIp"), get(d, "DestinationPort"), get(d, "DestinationHostname")), get(d, "Image").to_string()),
        ("Sysmon", 6) => ("Driver load".into(), format!("{} — signed: {} {}", get(d, "ImageLoaded"), get(d, "Signed"), get(d, "Signature")), get(d, "ImageLoaded").to_string()),
        ("Sysmon", 7) => ("Image load".into(), format!("{} loads {}", get(d, "Image"), get(d, "ImageLoaded")), get(d, "Image").to_string()),
        ("Sysmon", 8) => ("CreateRemoteThread".into(), format!("{} → {}", get(d, "SourceImage"), get(d, "TargetImage")), get(d, "SourceImage").to_string()),
        ("Sysmon", 10) => ("Process access".into(), format!("{} → {} (access {})", get(d, "SourceImage"), get(d, "TargetImage"), get(d, "GrantedAccess")), get(d, "SourceImage").to_string()),
        ("Sysmon", 11) => ("File create".into(), format!("{} created {}", get(d, "Image"), util::redact(get(d, "TargetFilename"))), get(d, "Image").to_string()),
        ("Sysmon", 12) | ("Sysmon", 13) | ("Sysmon", 14) => ("Registry".into(), format!("{} {} {}", get(d, "Image"), get(d, "EventType"), get(d, "TargetObject")), get(d, "Image").to_string()),
        ("Sysmon", 15) => ("Stream hash".into(), format!("{} {}", get(d, "Image"), util::redact(get(d, "TargetFilename"))), get(d, "Image").to_string()),
        ("Sysmon", 19) | ("Sysmon", 20) | ("Sysmon", 21) => ("WMI subscription".into(), format!("{} {}", get(d, "Operation"), get(d, "Name")), String::new()),
        ("Sysmon", 22) => ("DNS query".into(), format!("{} → {}", get(d, "Image"), get(d, "QueryName")), get(d, "Image").to_string()),
        ("Sysmon", 23) | ("Sysmon", 26) => ("File delete".into(), format!("{} deleted {}", get(d, "Image"), util::redact(get(d, "TargetFilename"))), get(d, "Image").to_string()),
        ("Sysmon", 25) => ("Process tampering".into(), format!("{} {}", get(d, "Image"), get(d, "Type")), get(d, "Image").to_string()),
        ("Sysmon", 29) => ("Executable written".into(), format!("{} wrote {}", get(d, "Image"), util::redact(get(d, "TargetFilename"))), get(d, "Image").to_string()),
        ("Security 4688", _) => ("Process create".into(), format!("{} ← {} | {}", get(d, "NewProcessName"), get(d, "ParentProcessName"), util::redact(&get(d, "CommandLine").chars().take(300).collect::<String>())), get(d, "NewProcessName").to_string()),
        ("Microsoft Defender", 1116) | ("Microsoft Defender", 1006) => ("Defender detection".into(), format!("{} — {} ({})", get(d, "Threat Name"), util::redact(get(d, "Path")), get(d, "Severity Name")), String::new()),
        ("Microsoft Defender", 1117) | ("Microsoft Defender", 1007) => ("Defender action".into(), format!("{} — {} → {}", get(d, "Threat Name"), util::redact(get(d, "Path")), get(d, "Action Name")), String::new()),
        ("Microsoft Defender", 5001) => ("Defender real-time protection disabled".into(), String::new(), String::new()),
        ("Microsoft Defender", 5007) => ("Defender configuration changed".into(), format!("{} → {}", get(d, "Old Value"), get(d, "New Value")), String::new()),
        (_, id) => (format!("Event {id}"), String::new(), String::new()),
    };
    Event { at_ms: e.time_ms, source, kind, pid, text, image }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_ms_and_self_closing_xml_data() {
        let t0 = iso_ms("2026-12-14T01:12:54Z");
        assert_eq!(iso_ms("2026-12-14T01:12:54.5Z") - t0, 500);
        assert_eq!(iso_ms("2026-12-14T01:12:54.05Z") - t0, 50);
        assert_eq!(iso_ms("2026-12-14T01:12:54.1234567Z") - t0, 123);

        let xml = r#"<Event><System><EventID>1</EventID><EventRecordID>42</EventRecordID><TimeCreated SystemTime='2026-12-14T01:12:54.5Z'/></System><EventData><Data Name='Empty' /><Data Name='Image'>C:\a.exe</Data></EventData></Event>"#;
        let ev = parse_xml(xml);
        assert_eq!(ev.id, 1);
        assert_eq!(ev.record, 42);
        assert_eq!(get(&ev.data, "Empty"), "");
        assert_eq!(get(&ev.data, "Image"), r"C:\a.exe");
    }
}
