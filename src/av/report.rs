//! Report export (guide §23, §29): Markdown + JSON, with the user's profile path and name
//! redacted, coverage and limitations stated, and "suspicious" kept apart from "confirmed".

use super::engine::Shared;
use super::model::{Assessment, Finding};
use super::util;
use crate::win32::sys::Snapshot;

fn finding_md(f: &Finding, out: &mut String) {
    out.push_str(&format!("### {} — {}\n\n", util::redact(&f.name), f.severity.label()));
    if !f.path.is_empty() {
        out.push_str(&format!("- Path: `{}`\n", util::redact(&f.path)));
    }
    out.push_str(&format!("- Score: {} · Confidence: {} · Assessment: {} · Category: {}\n", f.score, f.confidence.label(), f.assessment.label(), f.category.label()));
    out.push_str(&format!("- Recommended: {}\n- Rule set: {}\n\nEvidence:\n\n", f.severity.action(), f.ruleset));
    for s in &f.signals {
        out.push_str(&format!("- `[{}]` (+{}, {}) {}{}{}\n", s.rule_id, s.weight, s.family.label(), s.title, if s.evidence.is_empty() { String::new() } else { format!(" — {}", util::redact(&s.evidence)) }, s.technique.map(|t| format!(" · MITRE {t}")).unwrap_or_default()));
    }
    if !f.limitations.is_empty() {
        out.push_str("\nData limitations:\n\n");
        for l in &f.limitations {
            out.push_str(&format!("- {l}\n"));
        }
    }
    out.push('\n');
}

fn finding_json(f: &Finding) -> serde_json::Value {
    serde_json::json!({
        "subject": util::redact(&f.subject.to_string()),
        "name": util::redact(&f.name),
        "path": util::redact(&f.path),
        "score": f.score,
        "severity": f.severity.label(),
        "assessment": f.assessment.label(),
        "confidence": f.confidence.label(),
        "category": f.category.label(),
        "ruleset": f.ruleset,
        "signals": f.signals.iter().map(|s| serde_json::json!({"rule_id": s.rule_id, "family": s.family.label(), "weight": s.weight, "title": s.title, "evidence": util::redact(&s.evidence), "technique": s.technique})).collect::<Vec<_>>(),
        "limitations": f.limitations,
    })
}

pub fn export(s: &Shared, snap: Option<&Snapshot>) -> Result<String, String> {
    use windows::Win32::UI::Shell::FOLDERID_Documents;
    let docs = util::known_folder(&FOLDERID_Documents).ok_or("Documents folder not found")?;
    let dir = std::path::Path::new(&docs).join("Rusk Manager Reports");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let now = util::now_ms();
    let stamp = util::fmt_time(now).replace([':', ' '], "-");
    let files: Vec<Finding> = s.job.as_ref().map(|job| job.lock().results.iter().filter_map(|r| r.finding.clone()).collect()).unwrap_or_default();
    let mut all: Vec<&Finding> = Vec::new();
    // One entry per program: several processes of one image, or the same file found by the
    // file scan, are reported once (the highest score).
    let mut best: std::collections::HashMap<String, &Finding> = std::collections::HashMap::new();
    for f in s.procs.values().filter(|f| f.score >= 20) {
        let id = if f.path.is_empty() { f.name.to_lowercase() } else { f.path.to_lowercase() };
        let e = best.entry(id).or_insert(f);
        if f.score > e.score {
            *e = f;
        }
    }
    all.extend(best.values().copied());
    let running: std::collections::HashSet<String> = best.keys().cloned().collect();
    let files: Vec<Finding> = files.into_iter().filter(|f| !running.contains(&f.path.to_lowercase())).collect();
    if let Some(inv) = &s.persistence {
        all.extend(inv.entries.iter().filter_map(|e| e.finding.as_ref()).filter(|f| f.score >= 20));
    }
    all.extend(s.drivers.iter().filter_map(|d| d.finding.as_ref()));
    all.extend(s.host.iter());
    all.extend(files.iter());
    all.sort_by(|a, b| b.score.cmp(&a.score));
    let suspicious = all.iter().filter(|f| f.assessment == Assessment::Suspicious).count();
    let confirmed = all.iter().filter(|f| f.assessment == Assessment::Malicious).count();
    let mut md = String::new();
    md.push_str("# Rusk Manager security report\n\n");
    md.push_str(&format!("- Created: {}\n- Rule set: {}\n- Mode: process audit + persistence + integrity{}\n", util::fmt_time(now), super::model::RULESET_VERSION, if s.job.is_some() { " + file scan" } else { "" }));
    md.push_str(&format!("- Processes observed: {} (partially readable: {})\n", s.procs_total, s.procs_partial));
    if let Some(inv) = &s.persistence {
        md.push_str(&format!("- Autostart entries: {} (new since baseline: {}, removed: {})\n", inv.entries.len(), inv.entries.iter().filter(|e| e.change == "New").count(), inv.removed.len()));
    }
    md.push_str(&format!("- Findings needing review: {suspicious} · Confirmed by indicator: {confirmed}\n"));
    md.push_str("\n> Heuristic findings are suspicions, not verdicts. Rusk Manager does not replace an antivirus.\n\n## Findings\n\n");
    for f in &all {
        finding_md(f, &mut md);
    }
    md.push_str("## Coverage\n\n");
    if let Some(inv) = &s.persistence {
        for (name, st, note) in &inv.sources {
            md.push_str(&format!("- {name}: {}{}\n", st.label(), if note.is_empty() { String::new() } else { format!(" ({note})") }));
        }
    }
    for (name, st, note) in &s.channels {
        md.push_str(&format!("- Event log {name}: {}{}\n", st.label(), if note.is_empty() { String::new() } else { format!(" ({note})") }));
    }
    md.push_str(&format!("- Ransomware folder monitor: {}\n- Per-process GPU history: not collected\n- Memory: scanned automatically for High / Critical processes and on request ({} process(es))\n- Running as administrator: {}\n", if s.ransom_on { "On" } else { "Off" }, s.mem.len(), if s.admin { "yes" } else { "no (some data needs elevation)" }));
    if !s.ransom_alerts.is_empty() {
        md.push_str("\n## Ransomware candidates\n\n");
        for a in &s.ransom_alerts {
            md.push_str(&format!("- {} — {}: {} documents changed, {} extension changes, {} note-like files in {} folders. I/O candidates (not proven): {}\n", util::fmt_time(a.at_ms), a.folder, a.changed, a.renamed_ext, a.notes, a.dirs, a.candidates.join(", ")));
        }
    }
    if !s.cases.is_empty() {
        md.push_str("\n## Resource cases\n\n");
        for c in &s.cases {
            md.push_str(&format!("- {} (PID {}): {} — {}\n", c.name, c.key.0, c.phase, c.describe()));
        }
    }
    let _ = snap;
    let json = serde_json::json!({
        "created": util::fmt_time(now),
        "ruleset": super::model::RULESET_VERSION,
        "processes_observed": s.procs_total,
        "processes_partial": s.procs_partial,
        "findings": all.iter().map(|f| finding_json(f)).collect::<Vec<_>>(),
        "ransomware_candidates": s.ransom_alerts.iter().map(|a| serde_json::json!({"at": util::fmt_time(a.at_ms), "folder": a.folder, "changed": a.changed, "renamed": a.renamed_ext, "notes": a.notes, "candidates": a.candidates})).collect::<Vec<_>>(),
        "resource_cases": s.cases.iter().map(|c| serde_json::json!({"process": c.name, "pid": c.key.0, "phase": c.phase, "description": c.describe()})).collect::<Vec<_>>(),
    });
    let md_path = dir.join(format!("report-{stamp}.md"));
    std::fs::write(&md_path, md).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(format!("report-{stamp}.json")), serde_json::to_string_pretty(&json).unwrap_or_default()).map_err(|e| e.to_string())?;
    super::quarantine::audit("REPORT_EXPORT", &util::redact(&md_path.to_string_lossy()));
    Ok(md_path.to_string_lossy().to_string())
}
