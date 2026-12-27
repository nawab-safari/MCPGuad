//! Audit Lake — append-only JSONL for every mcpguard invocation.
//! Written to ~/.config/mcpguard/audit.jsonl, PII-free (hashes only, no secrets).
use std::path::PathBuf;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub command: String, // subcommand name only, not args with secrets
    pub policy_source: String,
    pub lockfile_hash: Option<String>,
    pub snapshot_hash: Option<String>,
    pub result: String, // ok | drift | findings
    pub version: String,
}

fn audit_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".config/mcpguard/audit.jsonl")
    } else {
        PathBuf::from(".mcpguard/audit.jsonl")
    }
}

pub fn record(entry: &AuditEntry) {
    let path = audit_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(entry) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(f, "{}", line);
        }
    }
}

pub fn read_tail(n: usize) -> Vec<AuditEntry> {
    let path = audit_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for line in lines.iter().rev().take(n).rev() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(e) = serde_json::from_str::<AuditEntry>(line) {
            out.push(e);
        }
    }
    out
}

pub fn now_timestamp() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audit_roundtrip_does_not_panic() {
        let e = AuditEntry {
            timestamp: now_timestamp(),
            command: "scan".to_string(),
            policy_source: "<default>".to_string(),
            lockfile_hash: None,
            snapshot_hash: Some("abc".to_string()),
            result: "ok".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        };
        record(&e);
        let tail = read_tail(5);
        let _ = tail.len();
    }
}
