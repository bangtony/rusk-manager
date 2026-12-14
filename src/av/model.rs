//! The engine's data model (guide §6, §16, §19): signals with stable rule IDs and evidence,
//! findings per subject, assessment / severity / confidence kept apart, and explicit collection
//! status so that "not checked" never reads as "clean".

use std::fmt;

/// Version of the built-in rule set; every finding records it.
pub const RULESET_VERSION: &str = "2026.12.14-1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    Identity,
    Location,
    Signature,
    Lineage,
    Behavior,
    Persistence,
    Network,
    Memory,
    Reputation,
    Resource,
    File,
    Integrity,
}

impl Family {
    pub fn label(self) -> &'static str {
        match self {
            Family::Identity => "Identity",
            Family::Location => "Location",
            Family::Signature => "Signature",
            Family::Lineage => "Parent / lineage",
            Family::Behavior => "Behavior",
            Family::Persistence => "Persistence",
            Family::Network => "Network",
            Family::Memory => "Memory",
            Family::Reputation => "Reputation",
            Family::Resource => "Resource use",
            Family::File => "File content",
            Family::Integrity => "System integrity",
        }
    }
    /// Weak families only add context: alone they never make a finding "suspicious".
    pub fn weak(self) -> bool {
        matches!(self, Family::Location | Family::Signature | Family::Network | Family::Resource)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_score(score: u32) -> Severity {
        match score {
            0..=19 => Severity::Informational,
            20..=39 => Severity::Low,
            40..=59 => Severity::Medium,
            60..=79 => Severity::High,
            _ => Severity::Critical,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Severity::Informational => "Informational",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }
    /// Recommended action (guide §16.5 / §17), never an automatic one.
    pub fn action(self) -> &'static str {
        match self {
            Severity::Informational => "Logged only",
            Severity::Low => "Weak signal: more data needed",
            Severity::Medium => "Needs review: scan the file",
            Severity::High => "High suspicion: review and consider quarantine",
            Severity::Critical => "Very high suspicion: quarantine after review",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assessment {
    Unassessed,
    NoIndicators,
    Suspicious,
    Malicious,
}

impl Assessment {
    pub fn label(self) -> &'static str {
        match self {
            Assessment::Unassessed => "Not assessed",
            Assessment::NoIndicators => "No indicators in the checks that ran",
            Assessment::Suspicious => "Suspicious — not confirmed",
            Assessment::Malicious => "Malicious (confirmed by a trusted indicator)",
        }
    }
}

/// Guide §3.5: a name or a heuristic never makes something "confirmed malware".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    ConfirmedMalware,
    PotentiallyUnwanted,
    DualUseTool,
    SuspiciousActivity,
    Unknown,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::ConfirmedMalware => "Confirmed malware",
            Category::PotentiallyUnwanted => "Potentially unwanted (PUA)",
            Category::DualUseTool => "Dual-use tool",
            Category::SuspiciousActivity => "Suspicious activity",
            Category::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "Low",
            Confidence::Medium => "Medium",
            Confidence::High => "High",
        }
    }
}

/// Guide §6 CollectionStatus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Complete,
    Partial,
    NotRequested,
    Unsupported,
    Unavailable,
    AccessDenied,
    TimedOut,
    Failed,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Complete => "Complete",
            Status::Partial => "Partial",
            Status::NotRequested => "Not requested",
            Status::Unsupported => "Unsupported",
            Status::Unavailable => "Unavailable",
            Status::AccessDenied => "Access denied",
            Status::TimedOut => "Timed out",
            Status::Failed => "Failed",
        }
    }
}

/// One rule hit with its evidence.
#[derive(Clone, Debug)]
pub struct Signal {
    pub rule_id: &'static str,
    pub family: Family,
    pub weight: u32,
    pub title: String,
    pub evidence: String,
    pub technique: Option<&'static str>,
    pub category: Option<Category>,
}

impl Signal {
    pub fn new(rule_id: &'static str, family: Family, weight: u32, title: impl Into<String>, evidence: impl Into<String>) -> Signal {
        Signal { rule_id, family, weight, title: title.into(), evidence: evidence.into(), technique: None, category: None }
    }
    pub fn t(mut self, technique: &'static str) -> Signal {
        self.technique = Some(technique);
        self
    }
    pub fn cat(mut self, c: Category) -> Signal {
        self.category = Some(c);
        self
    }
}

/// What a finding is about.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Subject {
    Process { pid: u32, create: i64 },
    File(String),
    Persistence(String),
    Driver(String),
    Host,
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Process { pid, .. } => write!(f, "Process {pid}"),
            Subject::File(p) => write!(f, "{p}"),
            Subject::Persistence(id) => write!(f, "{id}"),
            Subject::Driver(p) => write!(f, "{p}"),
            Subject::Host => write!(f, "This PC"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub subject: Subject,
    pub name: String,
    pub path: String,
    pub signals: Vec<Signal>,
    pub score: u32,
    pub severity: Severity,
    pub assessment: Assessment,
    pub confidence: Confidence,
    pub category: Category,
    /// What could not be checked (path, signature, parent…).
    pub limitations: Vec<String>,
    pub ruleset: &'static str,
    pub at_ms: i64,
}

impl Finding {
    pub fn new(subject: Subject, name: impl Into<String>, path: impl Into<String>, signals: Vec<Signal>, limitations: Vec<String>) -> Finding {
        let mut f = Finding {
            subject,
            name: name.into(),
            path: path.into(),
            signals,
            score: 0,
            severity: Severity::Informational,
            assessment: Assessment::Unassessed,
            confidence: Confidence::Low,
            category: Category::Unknown,
            limitations,
            ruleset: RULESET_VERSION,
            at_ms: super::util::now_ms(),
        };
        super::score::evaluate(&mut f);
        f
    }
    /// Shown in red at the top of Processes.
    pub fn flagged(&self) -> bool {
        self.severity >= Severity::Medium
    }
    pub fn rule_ids(&self) -> Vec<&'static str> {
        self.signals.iter().map(|s| s.rule_id).collect()
    }
}
