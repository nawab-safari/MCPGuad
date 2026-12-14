//! Diff engine: compare snapshots or lockfile vs current.

use crate::canon::check_strict_json;
use crate::error::AppError;
use crate::model::Snapshot;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Result of a diff operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffResult {
    pub has_changes: bool,
    pub summary: String,
    /// Structured details for programmatic use.
    pub added_tools: Vec<String>,
    pub removed_tools: Vec<String>,
    pub modified_tools: Vec<String>,
    pub added_resources: Vec<String>,
    pub removed_resources: Vec<String>,
    pub added_prompts: Vec<String>,
    pub removed_prompts: Vec<String>,
}

impl DiffResult {
    #[must_use]
    pub fn clean() -> Self {
        Self {
            has_changes: false,
            summary: "no changes".to_string(),
            added_tools: Vec::new(),
            removed_tools: Vec::new(),
            modified_tools: Vec::new(),
            added_resources: Vec::new(),
            removed_resources: Vec::new(),
            added_prompts: Vec::new(),
            removed_prompts: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_changes(summary: impl Into<String>) -> Self {
        Self {
            has_changes: true,
            summary: summary.into(),
            added_tools: Vec::new(),
            removed_tools: Vec::new(),
            modified_tools: Vec::new(),
            added_resources: Vec::new(),
            removed_resources: Vec::new(),
            added_prompts: Vec::new(),
            removed_prompts: Vec::new(),
        }
    }
}

/// Stub diff that always reports clean (for backward compat).
pub fn diff_stub() -> Result<DiffResult, AppError> {
    Ok(DiffResult::clean())
}

/// Load a snapshot from file with strict checks and size limits.
pub fn load_snapshot(path: &Path) -> Result<Snapshot, AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::bad_usage("snapshot path is empty"));
    }
    let metadata = std::fs::metadata(path).map_err(|e| {
        AppError::bad_usage(format!("cannot stat snapshot {}: {e}", path.display()))
    })?;
    const MAX_SNAPSHOT_BYTES: u64 = 10 * 1024 * 1024;
    if metadata.len() > MAX_SNAPSHOT_BYTES {
        return Err(AppError::bad_usage(format!(
            "snapshot too large: {} bytes > {}",
            metadata.len(),
            MAX_SNAPSHOT_BYTES
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        AppError::bad_usage(format!("cannot read snapshot {}: {e}", path.display()))
    })?;
    if bytes.is_empty() {
        return Err(AppError::bad_usage(format!(
            "snapshot {} is empty",
            path.display()
        )));
    }
    let text = String::from_utf8_lossy(&bytes);
    check_strict_json(&text)
        .map_err(|e| AppError::bad_usage(format!("snapshot strict JSON check failed: {e}")))?;
    let snap: Snapshot = serde_json::from_slice(&bytes).map_err(|e| {
        AppError::bad_usage(format!("invalid snapshot JSON {}: {e}", path.display()))
    })?;
    if snap.format_version != crate::model::FORMAT_VERSION {
        return Err(AppError::bad_usage(format!(
            "unsupported snapshot format_version {} (expected {})",
            snap.format_version,
            crate::model::FORMAT_VERSION
        )));
    }
    Ok(snap)
}

/// Compare two snapshots and produce a DiffResult.
/// Uses per-item hashes and name sets for detailed breakdown.
pub fn diff_snapshots(a: &Snapshot, b: &Snapshot) -> Result<DiffResult, AppError> {
    // Quick whole hash check
    let ha = a
        .hash_whole()
        .map_err(|e| AppError::bad_usage(format!("cannot hash snapshot A: {e}")))?;
    let hb = b
        .hash_whole()
        .map_err(|e| AppError::bad_usage(format!("cannot hash snapshot B: {e}")))?;
    if ha == hb {
        return Ok(DiffResult::clean());
    }

    // Detailed per-category diff
    let mut result = DiffResult {
        has_changes: true,
        summary: String::new(),
        added_tools: Vec::new(),
        removed_tools: Vec::new(),
        modified_tools: Vec::new(),
        added_resources: Vec::new(),
        removed_resources: Vec::new(),
        added_prompts: Vec::new(),
        removed_prompts: Vec::new(),
    };

    // Tools: compare by name
    let (added, removed, modified) = diff_items(&a.tools, &b.tools, "name")?;
    result.added_tools = added;
    result.removed_tools = removed;
    result.modified_tools = modified;

    let (added_r, removed_r, _) = diff_items(&a.resources, &b.resources, "uri")?;
    result.added_resources = added_r;
    result.removed_resources = removed_r;

    let (added_p, removed_p, _) = diff_items(&a.prompts, &b.prompts, "name")?;
    result.added_prompts = added_p;
    result.removed_prompts = removed_p;

    // Build summary with escaping
    let mut summary = String::new();
    if a.server.instructions != b.server.instructions {
        summary.push_str("instructions changed; ");
    }
    if !result.added_tools.is_empty() {
        summary.push_str(&format!(
            "added tools: {}; ",
            result
                .added_tools
                .iter()
                .map(|s| crate::report::escape_for_display(s))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !result.removed_tools.is_empty() {
        summary.push_str(&format!(
            "removed tools: {}; ",
            result
                .removed_tools
                .iter()
                .map(|s| crate::report::escape_for_display(s))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !result.modified_tools.is_empty() {
        summary.push_str(&format!(
            "modified tools: {}; ",
            result
                .modified_tools
                .iter()
                .map(|s| crate::report::escape_for_display(s))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if summary.is_empty() {
        summary = "definitions changed (hash mismatch)".to_string();
    }
    result.summary = summary.trim().to_string();
    Ok(result)
}

fn diff_items(
    a_items: &[serde_json::Value],
    b_items: &[serde_json::Value],
    key_field: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>), AppError> {
    let a_map: BTreeMap<String, String> = build_hash_map(a_items, key_field)?;
    let b_map: BTreeMap<String, String> = build_hash_map(b_items, key_field)?;

    let a_keys: HashSet<String> = a_map.keys().cloned().collect();
    let b_keys: HashSet<String> = b_map.keys().cloned().collect();

    let mut added: Vec<String> = b_keys.difference(&a_keys).cloned().collect();
    let mut removed: Vec<String> = a_keys.difference(&b_keys).cloned().collect();
    let mut modified: Vec<String> = Vec::new();

    for key in a_keys.intersection(&b_keys) {
        let ha = a_map
            .get(key)
            .ok_or_else(|| AppError::bad_usage(format!("missing hash for key {key} in A")))?;
        let hb = b_map
            .get(key)
            .ok_or_else(|| AppError::bad_usage(format!("missing hash for key {key} in B")))?;
        if ha != hb {
            modified.push(key.clone());
        }
    }

    added.sort();
    removed.sort();
    modified.sort();
    Ok((added, removed, modified))
}

fn build_hash_map(
    items: &[serde_json::Value],
    key_field: &str,
) -> Result<BTreeMap<String, String>, AppError> {
    let mut map = BTreeMap::new();
    for v in items {
        let key = v
            .get(key_field)
            .and_then(|k| k.as_str())
            .ok_or_else(|| {
                AppError::bad_usage(format!(
                    "item missing key field '{key_field}': {}",
                    crate::report::escape_json_value(v)
                ))
            })?
            .to_string();
        // Check for invalid names (control chars, empty)
        if key.is_empty() {
            return Err(AppError::bad_usage(format!(
                "empty key for field '{key_field}'"
            )));
        }
        if key.len() > 256 {
            return Err(AppError::bad_usage(format!(
                "key too long (>{} chars): {}",
                256,
                crate::report::escape_for_display(&key)
            )));
        }
        let h = crate::canon::hash_value(v)
            .map_err(|e| AppError::bad_usage(format!("cannot hash item {key}: {e}")))?;
        if map.insert(key.clone(), h).is_some() {
            return Err(AppError::bad_usage(format!(
                "duplicate key '{key}' in snapshot items"
            )));
        }
    }
    Ok(map)
}

/// High-level diff of two files: returns DiffResult and appropriate exit handling.
pub fn diff_files(from: &Path, to: &Path) -> Result<DiffResult, AppError> {
    let a = load_snapshot(from)?;
    let b = load_snapshot(to)?;
    diff_snapshots(&a, &b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ServerMeta, Snapshot};
    use serde_json::json;

    fn server_meta() -> ServerMeta {
        ServerMeta {
            name: "test".to_string(),
            version: "1.0".to_string(),
            instructions: Some("instr".to_string()),
            protocol_version: "2026-07-28".to_string(),
        }
    }

    #[test]
    fn clean_has_no_changes() {
        let r = DiffResult::clean();
        assert!(!r.has_changes);
    }

    #[test]
    fn with_changes_flag() {
        let r = DiffResult::with_changes("added tool foo");
        assert!(r.has_changes);
        assert!(r.summary.contains("foo"));
    }

    #[test]
    fn stub_returns_clean() {
        let r = diff_stub().expect("stub should succeed");
        assert!(!r.has_changes);
    }

    #[test]
    fn identical_snapshots_clean() {
        let snap = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let diff = diff_snapshots(&snap, &snap).unwrap();
        assert!(!diff.has_changes);
    }

    #[test]
    fn added_tool_detected() {
        let a = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let b = Snapshot::new(
            server_meta(),
            vec![
                json!({"name": "t1", "description": "d"}),
                json!({"name": "t2", "description": "new"}),
            ],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let diff = diff_snapshots(&a, &b).unwrap();
        assert!(diff.has_changes);
        assert_eq!(diff.added_tools, vec!["t2"]);
    }

    #[test]
    fn modified_tool_detected() {
        let a = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "v1"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let b = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "v2"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let diff = diff_snapshots(&a, &b).unwrap();
        assert!(diff.has_changes);
        assert_eq!(diff.modified_tools, vec!["t1"]);
    }

    #[test]
    fn load_snapshot_invalid_path_is_bad_usage() {
        let p = std::path::Path::new("");
        let err = load_snapshot(p).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn build_hash_map_duplicate_error() {
        let items = vec![
            json!({"name": "dup", "description": "a"}),
            json!({"name": "dup", "description": "b"}),
        ];
        let err = build_hash_map(&items, "name").unwrap_err();
        assert!(err.to_string().contains("duplicate"));
        assert_eq!(err.exit_code().as_i32(), 2);
    }
}
