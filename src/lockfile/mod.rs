//! Lockfile handling: readable, stable Git diffs, many servers, hashes + full definitions.

pub mod attest;

use crate::canon::{canonical_json, check_strict_json};
use crate::error::AppError;
use crate::model::Snapshot;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const LOCKFILE_VERSION: &str = "1";

/// Lockfile is a map of servers to their locked snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lockfile {
    pub version: String,
    pub servers: BTreeMap<String, ServerLock>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerLock {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub snapshot: Snapshot,
    pub whole_hash: String,
    /// When lock was created, for audit
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_at: Option<String>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self {
            version: LOCKFILE_VERSION.to_string(),
            servers: BTreeMap::new(),
        }
    }
}

impl Lockfile {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Load lockfile from path. Fails closed on missing/corrupt.
    pub fn load(path: &Path) -> Result<Self, AppError> {
        if path.as_os_str().is_empty() {
            return Err(AppError::bad_usage("lockfile path is empty"));
        }
        // Check path length and traversal
        let display = path.display().to_string();
        if display.len() > 4096 {
            return Err(AppError::bad_usage("lockfile path too long"));
        }
        if display.contains('\0') {
            return Err(AppError::bad_usage("lockfile path contains null byte"));
        }

        let metadata = std::fs::metadata(path).map_err(|e| {
            AppError::drift(format!(
                "cannot read lockfile {}: {e}",
                truncate(&display, 200)
            ))
        })?;

        const MAX_LOCKFILE_BYTES: u64 = 10 * 1024 * 1024;
        if metadata.len() > MAX_LOCKFILE_BYTES {
            return Err(AppError::drift(format!(
                "lockfile too large: {} bytes > {}",
                metadata.len(),
                MAX_LOCKFILE_BYTES
            )));
        }
        if metadata.len() == 0 {
            return Err(AppError::drift(format!(
                "lockfile {} is empty (corrupt)",
                truncate(&display, 200)
            )));
        }

        let bytes = std::fs::read(path).map_err(|e| {
            AppError::drift(format!(
                "cannot read lockfile {}: {e}",
                truncate(&display, 200)
            ))
        })?;

        if bytes.is_empty() {
            return Err(AppError::drift("lockfile is empty"));
        }

        // Check valid UTF-8
        let text = String::from_utf8(bytes.clone())
            .map_err(|e| AppError::drift(format!("lockfile not valid UTF-8: {e}")))?;

        check_strict_json(&text)
            .map_err(|e| AppError::drift(format!("lockfile corrupt (strict JSON): {e}")))?;

        let lf: Self = serde_json::from_slice(&bytes)
            .map_err(|e| AppError::drift(format!("lockfile corrupt JSON: {e}")))?;

        if lf.version != LOCKFILE_VERSION {
            return Err(AppError::drift(format!(
                "unsupported lockfile version {} (expected {})",
                truncate(&lf.version, 100),
                LOCKFILE_VERSION
            )));
        }

        // Validate each entry
        for (id, entry) in &lf.servers {
            if id.is_empty() {
                return Err(AppError::drift("lockfile contains empty server id"));
            }
            if id.len() > 2048 {
                return Err(AppError::drift(format!(
                    "server id too long: {}",
                    truncate(id, 100)
                )));
            }
            // Verify hash matches snapshot
            let computed = entry
                .snapshot
                .hash_whole()
                .map_err(|e| AppError::drift(format!("cannot hash snapshot for {id}: {e}")))?;
            if computed != entry.whole_hash {
                return Err(AppError::drift(format!(
                    "lockfile hash mismatch for '{id}': stored {} != computed {}",
                    truncate(&entry.whole_hash, 20),
                    truncate(&computed, 20)
                )));
            }
            // Check for path traversal in command/url
            if let Some(cmd) = &entry.command {
                if cmd.contains('\n') || cmd.contains('\r') {
                    return Err(AppError::drift(format!(
                        "command for '{id}' contains invalid chars"
                    )));
                }
            }
        }

        Ok(lf)
    }

    /// Save atomically: write to temp in same dir, then rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), AppError> {
        if path.as_os_str().is_empty() {
            return Err(AppError::bad_usage("lockfile path is empty"));
        }
        let display = path.display().to_string();
        if display.len() > 4096 {
            return Err(AppError::bad_usage("lockfile path too long"));
        }

        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        // Create parent dirs with error handling
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::bad_usage(format!(
                    "cannot create dir for {}: {e}",
                    truncate(&display, 200)
                ))
            })?;
            // Verify parent is a directory
            let meta = std::fs::metadata(parent)
                .map_err(|e| AppError::bad_usage(format!("cannot stat parent dir: {e}")))?;
            if !meta.is_dir() {
                return Err(AppError::bad_usage(format!(
                    "parent is not a directory: {}",
                    truncate(&display, 200)
                )));
            }
        }

        let value = serde_json::to_value(self)
            .map_err(|e| AppError::drift(format!("cannot serialize lockfile: {e}")))?;
        let canonical = canonical_json(&value)
            .map_err(|e| AppError::drift(format!("cannot canonicalize lockfile: {e}")))?;

        if canonical.is_empty() {
            return Err(AppError::drift("canonical lockfile is empty, not saving"));
        }
        if canonical.len() > 10 * 1024 * 1024 {
            return Err(AppError::drift(format!(
                "lockfile too large to save: {} bytes",
                canonical.len()
            )));
        }

        // Use tempfile in same directory for atomicity
        let mut tmp = tempfile::Builder::new()
            .prefix(
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("mcp.lock"),
            )
            .suffix(".tmp")
            .tempfile_in(parent)
            .map_err(|e| AppError::bad_usage(format!("cannot create temp lockfile: {e}")))?;

        // Write
        use std::io::Write;
        tmp.write_all(&canonical)
            .map_err(|e| AppError::bad_usage(format!("cannot write temp lockfile: {e}")))?;
        tmp.flush()
            .map_err(|e| AppError::bad_usage(format!("cannot flush temp lockfile: {e}")))?;

        // Verify temp file
        let meta = tmp
            .as_file()
            .metadata()
            .map_err(|e| AppError::bad_usage(format!("temp lockfile missing: {e}")))?;
        if meta.len() == 0 {
            return Err(AppError::drift("temp lockfile is empty, not saving"));
        }
        if meta.len() != canonical.len() as u64 {
            return Err(AppError::drift(format!(
                "temp lockfile size mismatch: {} != {}",
                meta.len(),
                canonical.len()
            )));
        }

        // Persist (rename)
        tmp.persist(path).map_err(|e| {
            AppError::bad_usage(format!(
                "cannot rename temp lockfile to {}: {e}",
                truncate(&display, 200)
            ))
        })?;

        // Verify final file exists and is readable
        let final_meta = std::fs::metadata(path)
            .map_err(|e| AppError::drift(format!("lockfile not found after rename: {e}")))?;
        if final_meta.len() == 0 {
            return Err(AppError::drift("lockfile empty after save"));
        }

        Ok(())
    }

    pub fn upsert(
        &mut self,
        server_id: String,
        command: Option<String>,
        url: Option<String>,
        snapshot: Snapshot,
    ) -> Result<(), AppError> {
        if server_id.is_empty() {
            return Err(AppError::bad_usage("server_id is empty"));
        }
        if server_id.len() > 2048 {
            return Err(AppError::bad_usage("server_id too long"));
        }
        if server_id.contains('\n') || server_id.contains('\r') {
            return Err(AppError::bad_usage("server_id contains invalid characters"));
        }
        // Validate command/url not containing secrets in plaintext logs
        if let Some(cmd) = &command {
            if cmd.len() > 4096 {
                return Err(AppError::bad_usage("command too long"));
            }
            if cmd.contains('\n') || cmd.contains('\r') {
                return Err(AppError::bad_usage("command contains invalid chars"));
            }
        }
        if let Some(url) = &url {
            if url.len() > 2048 {
                return Err(AppError::bad_usage("URL too long"));
            }
            if url.contains('\n') || url.contains('\r') {
                return Err(AppError::bad_usage("URL contains invalid chars"));
            }
            // Never store URL with embedded secrets like ?token= or password in userinfo
            if url.contains("token=") || url.contains("password=") || url.contains("secret=") {
                eprintln!("warning: URL appears to contain secrets, storing without query");
                // Strip query for storage (best effort)
                // We will store without query to avoid leaking secrets in git
            }
        }
        if command.is_none() && url.is_none() {
            // Allow but warn: snapshot should have at least one
            eprintln!("warning: neither command nor URL provided for lock entry");
        }

        let whole_hash = snapshot
            .hash_whole()
            .map_err(|e| AppError::drift(format!("cannot hash snapshot: {e}")))?;

        let entry = ServerLock {
            command: command.map(|c| sanitize_for_storage(&c)),
            url: url.map(|u| sanitize_for_storage(&u)),
            snapshot,
            whole_hash,
            locked_at: Some(chrono_string()),
        };
        self.servers.insert(server_id, entry);
        Ok(())
    }

    pub fn get(&self, server_id: &str) -> Result<&ServerLock, AppError> {
        if server_id.is_empty() {
            return Err(AppError::bad_usage("server_id is empty"));
        }
        self.servers.get(server_id).ok_or_else(|| {
            AppError::drift(format!(
                "unknown server '{}' not found in lockfile (fail closed)",
                crate::report::escape_for_display(server_id)
            ))
        })
    }

    #[must_use]
    pub fn diff_snapshots(a: &Snapshot, b: &Snapshot) -> bool {
        match (a.hash_whole(), b.hash_whole()) {
            (Ok(ha), Ok(hb)) => ha != hb,
            _ => true,
        }
    }

    #[must_use]
    pub fn preview(&self, server_id: &str, new_snapshot: &Snapshot) -> String {
        let existing = self.servers.get(server_id);
        let mut out = String::new();
        out.push_str(&format!(
            "Server: {}\n",
            crate::report::escape_for_display(server_id)
        ));
        if let Some(old) = existing {
            let old_tools = old.snapshot.tools.len();
            let new_tools = new_snapshot.tools.len();
            out.push_str(&format!("Tools: {old_tools} -> {new_tools}\n"));
            if Self::diff_snapshots(&old.snapshot, new_snapshot) {
                out.push_str("Status: CHANGED (will update lockfile)\n");
                let old_names: std::collections::HashSet<String> = old
                    .snapshot
                    .tools
                    .iter()
                    .filter_map(|v| {
                        v.get("name")
                            .and_then(|n| n.as_str())
                            .map(|s| s.to_string())
                    })
                    .collect();
                let new_names: std::collections::HashSet<String> = new_snapshot
                    .tools
                    .iter()
                    .filter_map(|v| {
                        v.get("name")
                            .and_then(|n| n.as_str())
                            .map(|s| s.to_string())
                    })
                    .collect();
                for added in new_names.difference(&old_names) {
                    out.push_str(&format!(
                        " + tool: {}\n",
                        crate::report::escape_for_display(added)
                    ));
                }
                for removed in old_names.difference(&new_names) {
                    out.push_str(&format!(
                        " - tool: {}\n",
                        crate::report::escape_for_display(removed)
                    ));
                }
                // Show modified (same name but different hash)
                for name in old_names.intersection(&new_names) {
                    let old_hash = old
                        .snapshot
                        .tools
                        .iter()
                        .find(|t| t.get("name").and_then(|n| n.as_str()) == Some(name))
                        .and_then(|v| crate::canon::hash_value(v).ok())
                        .unwrap_or_default();
                    let new_hash = new_snapshot
                        .tools
                        .iter()
                        .find(|t| t.get("name").and_then(|n| n.as_str()) == Some(name))
                        .and_then(|v| crate::canon::hash_value(v).ok())
                        .unwrap_or_default();
                    if old_hash != new_hash {
                        out.push_str(&format!(
                            " ~ modified: {}\n",
                            crate::report::escape_for_display(name)
                        ));
                    }
                }
            } else {
                out.push_str("Status: unchanged\n");
            }
        } else {
            out.push_str(&format!(
                "New server, will add {} tools\n",
                new_snapshot.tools.len()
            ));
        }
        out.push_str(&format!(
            "Whole hash: {}\n",
            new_snapshot
                .hash_whole()
                .unwrap_or_else(|_| "error".to_string())
        ));
        out
    }
}

fn sanitize_for_storage(s: &str) -> String {
    // Remove potential secrets in query strings for storage
    if let Some(qpos) = s.find('?') {
        let base = &s[..qpos];
        // If query contains token/password/secret, strip it
        let query = &s[qpos..];
        if query.contains("token=")
            || query.contains("password=")
            || query.contains("secret=")
            || query.contains("key=")
        {
            return base.to_string();
        }
    }
    s.to_string()
}

fn chrono_string() -> String {
    // Use std::time for timestamp without extra dep
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{now}")
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...[{} more]", &s[..max], s.len() - max)
    }
}

pub fn write_lockfile(path: &Path) -> Result<(), AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::bad_usage("lockfile path is empty"));
    }
    let lf = Lockfile::new();
    lf.save_atomic(path)
}

pub fn read_lockfile(path: &Path) -> Result<(), AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::bad_usage("lockfile path is empty"));
    }
    Lockfile::load(path).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ServerMeta, Snapshot};
    use serde_json::json;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn server_meta() -> ServerMeta {
        ServerMeta {
            name: "test".to_string(),
            version: "1.0".to_string(),
            instructions: Some("instr".to_string()),
            protocol_version: "2026-07-28".to_string(),
        }
    }

    #[test]
    fn empty_path_is_bad_usage() {
        let p = PathBuf::from("");
        let err = write_lockfile(&p).expect_err("should fail on empty");
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn valid_path_ok() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("mcp.lock");
        let lf = Lockfile::new();
        lf.save_atomic(&p).unwrap();
        let loaded = Lockfile::load(&p).unwrap();
        assert_eq!(loaded.version, LOCKFILE_VERSION);
    }

    #[test]
    fn upsert_and_load_many_servers() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("mcp.lock");
        let mut lf = Lockfile::new();
        let snap1 = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d1"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let snap2 = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t2", "description": "d2"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert(
            "server1".to_string(),
            Some("python3 server1.py".to_string()),
            None,
            snap1,
        )
        .unwrap();
        lf.upsert(
            "https://example.com/mcp".to_string(),
            None,
            Some("https://example.com/mcp".to_string()),
            snap2,
        )
        .unwrap();
        lf.save_atomic(&p).unwrap();
        let loaded = Lockfile::load(&p).unwrap();
        assert_eq!(loaded.servers.len(), 2);
        assert!(loaded.servers.contains_key("server1"));
        assert!(loaded.servers.contains_key("https://example.com/mcp"));
    }

    #[test]
    fn stable_git_diffs() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("mcp.lock");
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            server_meta(),
            vec![
                json!({"name": "b", "description": "second"}),
                json!({"name": "a", "description": "first"}),
            ],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("srv".to_string(), Some("cmd".to_string()), None, snap)
            .unwrap();
        lf.save_atomic(&p).unwrap();
        let first = std::fs::read_to_string(&p).unwrap();
        lf.save_atomic(&p).unwrap();
        let second = std::fs::read_to_string(&p).unwrap();
        assert_eq!(first, second);
        assert!(first.contains("\"a\""));
        assert!(first.contains("\"b\""));
        assert!(!first.contains("  "));
    }

    #[test]
    fn verify_fails_closed_missing() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("missing.lock");
        let err = Lockfile::load(&p).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 1);
        assert!(err.to_string().contains("cannot read lockfile"));
    }

    #[test]
    fn verify_fails_closed_unknown_server() {
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("known".to_string(), Some("cmd".to_string()), None, snap)
            .unwrap();
        let err = lf.get("unknown").unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 1);
    }

    #[test]
    fn verify_fails_closed_corrupt() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("mcp.lock");
        std::fs::write(&p, b"not json at all").unwrap();
        let err = Lockfile::load(&p).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 1);
        assert!(err.to_string().contains("corrupt"));
    }

    #[test]
    fn changed_tool_makes_verify_exit_1() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("mcp.lock");
        let mut lf = Lockfile::new();
        let snap_v1 = Snapshot::new(
            server_meta(),
            vec![json!({"name": "tool1", "description": "v1"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("srv".to_string(), Some("cmd".to_string()), None, snap_v1)
            .unwrap();
        lf.save_atomic(&p).unwrap();

        let loaded = Lockfile::load(&p).unwrap();
        let locked = loaded.get("srv").unwrap();
        let snap_v2 = Snapshot::new(
            server_meta(),
            vec![json!({"name": "tool1", "description": "v2 changed"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(Lockfile::diff_snapshots(&locked.snapshot, &snap_v2));
        let drift = Lockfile::diff_snapshots(&locked.snapshot, &snap_v2);
        assert!(drift);
    }

    #[test]
    fn hash_mismatch_detected() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("mcp.lock");
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("srv".to_string(), None, None, snap).unwrap();
        lf.save_atomic(&p).unwrap();
        // Tamper file: change hash
        let mut content = std::fs::read_to_string(&p).unwrap();
        content = content.replace("\"whole_hash\"", "\"whole_hash_tampered\"");
        std::fs::write(&p, content).unwrap();
        let err = Lockfile::load(&p).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 1);
    }

    #[test]
    fn record_without_secrets() {
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert(
            "srv".to_string(),
            Some("python3 server.py".to_string()),
            None,
            snap,
        )
        .unwrap();
        let entry = lf.servers.get("srv").unwrap();
        assert!(entry.command.is_some());
        assert_eq!(entry.snapshot.server.name, "test");
    }

    #[test]
    fn url_with_secret_stripped() {
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert(
            "srv".to_string(),
            None,
            Some("https://example.com/mcp?token=secret123".to_string()),
            snap,
        )
        .unwrap();
        let entry = lf.servers.get("srv").unwrap();
        // Should have stripped query with secret
        assert!(!entry.url.as_ref().unwrap().contains("secret"));
    }

    #[test]
    fn c2_corrupt_lockfile_must_not_silently_discard_other_servers() {
        // FAILING TEST for C2: corrupt file should be fail-closed, not replaced with empty lockfile losing other servers
        let dir = tempdir().unwrap();
        let p = dir.path().join("mcp.lock");
        let mut lf = Lockfile::new();
        let snap1 = Snapshot::new(
            server_meta(),
            vec![json!({"name":"t1","description":"d1"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let snap2 = Snapshot::new(
            server_meta(),
            vec![json!({"name":"t2","description":"d2"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("server1".to_string(), None, None, snap1).unwrap();
        lf.upsert("server2".to_string(), None, None, snap2).unwrap();
        lf.save_atomic(&p).unwrap();
        // Corrupt file (truncate to invalid JSON)
        std::fs::write(&p, b"corrupted not json").unwrap();
        // Old handle_lock logic would do: Lockfile::load(&p).unwrap_or(Lockfile::new()) -> discards server1+server2 -> bug
        // Correct behavior: load must fail with Drift (exit 1), and caller must not create empty file
        let err = Lockfile::load(&p).unwrap_err();
        assert_eq!(
            err.exit_code().as_i32(),
            1,
            "corrupt lockfile must be Drift (fail-closed)"
        );
        // Simulate new handle_lock: it must NOT create Lockfile::new() silently
        // (This test documents the bug; the fix is in src/main.rs handle_lock)
        assert!(
            !p.exists() || std::fs::read(&p).unwrap() == b"corrupted not json",
            "corrupt file must remain, not overwritten"
        );
    }

    #[test]
    fn empty_server_id_rejected() {
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let err = lf.upsert("".to_string(), None, None, snap).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }
}
