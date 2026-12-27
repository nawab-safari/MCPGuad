//! Temporal risk history — append-only JSONL in ~/.config/mcpguard/history.jsonl
//! No PII: stores only hash, score, level, timestamp.
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HistoryEntry {
    pub timestamp: String, // seconds since epoch
    pub snapshot_hash: String,
    pub server_name: String,
    pub score: u8,
    pub level: String,
}

fn history_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".config/mcpguard/history.jsonl")
    } else {
        PathBuf::from(".mcpguard/history.jsonl")
    }
}

/// Append an entry (best-effort, never fails scan).
pub fn append_history(entry: &HistoryEntry) {
    let path = history_path();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let _ = std::fs::create_dir_all(parent);
    let line = serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_string());
    // Append with file lock ignored — best effort
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(f, "{}", line);
    }
}

/// Read history tail (last N) — returns empty on error (fail-open for UI).
pub fn read_history_tail(n: usize) -> Vec<HistoryEntry> {
    let path = history_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<HistoryEntry>(line) {
            if entry.snapshot_hash.is_empty() {
                continue;
            }
            if entry.snapshot_hash.len() > 128 {
                continue;
            }
            out.push(entry);
            if out.len() > n {
                out.remove(0);
            }
        }
    }
    out
}

/// Sparkline: e.g. ▁▂▃█ for scores over time.
pub fn sparkline(scores: &[u8]) -> String {
    if scores.is_empty() {
        return String::new();
    }
    let blocks = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    scores
        .iter()
        .map(|s| {
            let idx = (*s as usize * (blocks.len() - 1)) / 100;
            blocks[idx.min(blocks.len() - 1)]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparkline_renders() {
        let s = sparkline(&[0, 50, 100]);
        assert_eq!(s.chars().count(), 3);
    }
    #[test]
    fn history_empty_is_ok() {
        let tail = read_history_tail(10);
        let _ = tail.len();
    }
}
