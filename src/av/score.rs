//! Risk scoring (guide §16.4): signals are grouped by family, dependent signals inside one family
//! are discounted (the strongest counts fully, the rest at 25 %), weak families alone can't make a
//! finding suspicious, and assessment / severity / confidence / category are separate results.

use std::collections::BTreeMap;

use super::model::{Assessment, Category, Confidence, Family, Finding, Severity};

pub fn evaluate(f: &mut Finding) {
    // Unique per rule (guide §3.8: dedup by rule ID, not only neighbours).
    let mut seen = std::collections::HashSet::new();
    f.signals.retain(|s| seen.insert((s.rule_id, s.evidence.clone())));
    f.signals.sort_by(|a, b| b.weight.cmp(&a.weight));

    let mut by_family: BTreeMap<Family, Vec<u32>> = BTreeMap::new();
    for s in &f.signals {
        by_family.entry(s.family).or_default().push(s.weight);
    }
    let mut total = 0f32;
    let mut strong = 0usize;
    for (family, mut weights) in by_family.clone() {
        weights.sort_unstable_by(|a, b| b.cmp(a));
        let fam = weights[0] as f32 + weights[1..].iter().map(|w| *w as f32 * 0.25).sum::<f32>();
        total += fam;
        if !family.weak() {
            strong += 1;
        }
    }
    // A renamed Windows utility that also imitates a system name ("ping.exe" running as
    // "svch0st.exe") is two independent disguises: the imitation counts fully, not at 25 %.
    if f.signals.iter().any(|s| s.rule_id == "PROC_RENAMED_SYSTEM_BINARY") {
        if let Some(name) = f.signals.iter().filter(|s| matches!(s.rule_id, "NAME_DIGIT_SUBSTITUTION" | "NAME_UNICODE_CONFUSABLE" | "NAME_EDIT_DISTANCE" | "PROC_SYSTEM_NAME_WRONG_PATH")).map(|s| s.weight).max() {
            total += name as f32 * 0.75;
        }
    }
    let confirmed = f.signals.iter().any(|s| s.category == Some(Category::ConfirmedMalware));
    let mut score = total.round() as u32;
    // Only weak context (location, missing signature, network, load): at most a weak signal.
    if strong == 0 && !confirmed {
        score = score.min(35);
    }
    if confirmed {
        score = score.max(90);
    }
    f.score = score.min(100);
    f.severity = Severity::from_score(f.score);
    f.assessment = if confirmed {
        Assessment::Malicious
    } else if f.severity >= Severity::Medium {
        Assessment::Suspicious
    } else if f.signals.is_empty() && !f.limitations.is_empty() {
        Assessment::Unassessed
    } else {
        Assessment::NoIndicators
    };
    let families = by_family.len();
    f.confidence = if confirmed || (strong >= 2 && families >= 3) {
        Confidence::High
    } else if strong >= 1 && families >= 2 {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    if !f.limitations.is_empty() && f.confidence == Confidence::High && !confirmed {
        f.confidence = Confidence::Medium;
    }
    f.category = if confirmed {
        Category::ConfirmedMalware
    } else if let Some(c) = f.signals.iter().filter_map(|s| s.category).next() {
        c
    } else if f.severity >= Severity::Medium {
        Category::SuspiciousActivity
    } else {
        Category::Unknown
    };
}
