//! User exceptions (guide §33.3): "Not a virus?" creates a SuppressAlert exception — checks keep
//! running and the finding stays visible in Security, only the red alert is muted. An exception
//! records the file's SHA-256 when it could be read, so an updated / replaced file is judged
//! again; it has an author, a reason, a creation time and an optional expiry.

use super::util;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    SuppressAlert,
    DisableRule,
}

#[derive(Clone, Debug)]
pub struct Exception {
    pub id: String,
    pub kind: Kind,
    /// Lowercase path (or process name when the path is unknown).
    pub scope: String,
    pub sha256: Option<String>,
    pub rule: Option<String>,
    pub reason: String,
    pub created_ms: i64,
    pub expires_ms: Option<i64>,
}

impl Exception {
    pub fn active(&self, now: i64) -> bool {
        self.expires_ms.is_none_or(|e| e > now)
    }
    /// Matches a subject; `sha`: the file's current hash when known.
    pub fn matches(&self, scope: &str, sha: Option<&str>) -> bool {
        if self.scope != scope.to_lowercase() {
            return false;
        }
        match (&self.sha256, sha) {
            (Some(want), Some(have)) => want == have,
            _ => true,
        }
    }
}

fn file() -> std::path::PathBuf {
    util::data_dir().join("exceptions.json")
}

pub fn load() -> Vec<Exception> {
    let mut out = Vec::new();
    if let Some(arr) = std::fs::read(file()).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).and_then(|v| v.as_array().cloned()) {
        for v in arr {
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
            out.push(Exception {
                id: s("id").unwrap_or_default(),
                kind: if s("kind").as_deref() == Some("DisableRule") { Kind::DisableRule } else { Kind::SuppressAlert },
                scope: s("scope").unwrap_or_default(),
                sha256: s("sha256").filter(|x| !x.is_empty()),
                rule: s("rule").filter(|x| !x.is_empty()),
                reason: s("reason").unwrap_or_default(),
                created_ms: v.get("created").and_then(|x| x.as_i64()).unwrap_or(0),
                expires_ms: v.get("expires").and_then(|x| x.as_i64()),
            });
        }
    }
    out
}

pub fn save(list: &[Exception]) {
    let arr: Vec<serde_json::Value> = list
        .iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id, "kind": if e.kind == Kind::DisableRule { "DisableRule" } else { "SuppressAlert" },
                "scope": e.scope, "sha256": e.sha256, "rule": e.rule, "reason": e.reason, "created": e.created_ms, "expires": e.expires_ms, "author": "user",
            })
        })
        .collect();
    let _ = std::fs::write(file(), serde_json::Value::Array(arr).to_string());
}

/// Moves the old "notVirus" list (paths) into exceptions once.
pub fn migrate(old: &[String]) -> Vec<Exception> {
    let mut list = load();
    let now = util::now_ms();
    let mut changed = false;
    for (i, p) in old.iter().enumerate() {
        if !list.iter().any(|e| e.scope == *p) {
            list.push(Exception { id: format!("x{now}{i}"), kind: Kind::SuppressAlert, scope: p.clone(), sha256: None, rule: None, reason: "Marked \"Not a virus\" (earlier version)".into(), created_ms: now, expires_ms: None });
            changed = true;
        }
    }
    if changed {
        save(&list);
    }
    list
}

pub fn add(scope: &str, sha256: Option<String>, rule: Option<String>, kind: Kind, reason: &str, days: Option<i64>) -> Exception {
    let now = util::now_ms();
    let e = Exception { id: format!("x{now}"), kind, scope: scope.to_lowercase(), sha256, rule, reason: reason.to_string(), created_ms: now, expires_ms: days.map(|d| now + d * 86_400_000) };
    let mut list = load();
    list.push(e.clone());
    save(&list);
    super::quarantine::audit("EXCEPTION_ADD", &format!("{} {} {}", util::redact(&e.scope), e.rule.clone().unwrap_or_default(), e.reason));
    e
}

pub fn remove(id: &str) {
    let mut list = load();
    if let Some(e) = list.iter().find(|e| e.id == id) {
        super::quarantine::audit("EXCEPTION_REMOVE", &util::redact(&e.scope));
    }
    list.retain(|e| e.id != id);
    save(&list);
}
