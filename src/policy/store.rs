//! Policy Store — git-ops registry for mcpguard.toml policies.
//! Offline: network fetch is blocked, only local filesystem.

use crate::error::AppError;
use crate::policy::validate_policy_path;
use std::path::{Path, PathBuf};

/// Where policies are stored locally
fn store_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    // ./policies/*.toml
    dirs.push(PathBuf::from("policies"));
    // ~/.config/mcpguard/policies/*.toml
    if let Some(home) = dirs_home() {
        dirs.push(home.join(".config/mcpguard/policies"));
        dirs.push(home.join(".config/mcpguard").join("policies"));
    }
    // /etc/mcpguard/policies (if exists)
    dirs.push(PathBuf::from("/etc/mcpguard/policies"));
    dirs
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

#[derive(Debug, Clone)]
pub struct StoreEntry {
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
}

/// List available policies in store dirs
pub fn list_store() -> Result<Vec<StoreEntry>, AppError> {
    let mut out = Vec::new();
    for dir in store_dirs() {
        if !dir.exists() {
            continue;
        }
        let read = std::fs::read_dir(&dir).map_err(|e| {
            AppError::bad_usage(format!("cannot read policy store {}: {e}", dir.display()))
        })?;
        for entry in read {
            let entry =
                entry.map_err(|e| AppError::bad_usage(format!("store entry error: {e}")))?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            // Validate path
            if let Err(e) = validate_policy_path(&path) {
                eprintln!(
                    "warning: skipping invalid store policy {}: {e}",
                    path.display()
                );
                continue;
            }
            let meta = std::fs::metadata(&path)
                .map_err(|e| AppError::bad_usage(format!("cannot stat {}: {e}", path.display())))?;
            if !meta.is_file() {
                continue;
            }
            if meta.len() > 64 * 1024 {
                eprintln!(
                    "warning: skipping large policy {} ({} bytes)",
                    path.display(),
                    meta.len()
                );
                continue;
            }
            let fname = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();
            out.push(StoreEntry {
                name: fname,
                path,
                size: meta.len(),
            });
        }
    }
    // Deduplicate by name (prefer first dir)
    let mut seen = std::collections::BTreeSet::new();
    let mut deduped = Vec::new();
    for e in out {
        if seen.insert(e.name.clone()) {
            deduped.push(e);
        }
    }
    deduped.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(deduped)
}

/// Fetch from git URL — blocked in offline tool (security: server must not change policy)
pub fn fetch_from_git(_url: &str, _dest: Option<&str>) -> Result<(), AppError> {
    Err(AppError::bad_usage(
        "policy store fetch from git is disabled in offline build — use local path: cp policies/my.toml ./mcpguard.toml or --policy ./policies/my.toml",
    ))
}

/// Use a stored policy: copy to ./mcpguard.toml or to explicit dest
pub fn use_policy(name: &str, dest: Option<&str>) -> Result<PathBuf, AppError> {
    if name.is_empty() {
        return Err(AppError::bad_usage("policy name is empty"));
    }
    if name.len() > 128 {
        return Err(AppError::bad_usage("policy name too long"));
    }
    if name.contains('\0') || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(AppError::bad_usage(format!(
            "invalid policy name '{}'",
            crate::report::escape_for_display(name)
        )));
    }
    let entries = list_store()?;
    let entry = entries.iter().find(|e| e.name == name).ok_or_else(|| {
        AppError::bad_usage(format!(
            "policy '{}' not found in store (searched {} dirs, found {}) — available: {}",
            crate::report::escape_for_display(name),
            store_dirs().len(),
            entries.len(),
            entries
                .iter()
                .map(|e| e.name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    let dest_path = if let Some(d) = dest {
        if d.is_empty() {
            return Err(AppError::bad_usage("dest path is empty"));
        }
        let p = Path::new(d);
        validate_policy_path(p)?;
        p.to_path_buf()
    } else {
        PathBuf::from("mcpguard.toml")
    };
    // Validate dest not sensitive
    let dest_str = dest_path.display().to_string();
    if dest_str.contains('\0') {
        return Err(AppError::bad_usage("dest contains null"));
    }
    // Copy
    let bytes = std::fs::read(&entry.path).map_err(|e| {
        AppError::bad_usage(format!(
            "cannot read store policy {}: {e}",
            entry.path.display()
        ))
    })?;
    if bytes.len() > 64 * 1024 {
        return Err(AppError::bad_usage("store policy too large"));
    }
    // Ensure parent exists
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::bad_usage(format!("cannot create dir {}: {e}", parent.display()))
            })?;
        }
    }
    // Atomic write via tempfile in same dir
    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(
            dest_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("policy.toml"),
        )
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|e| AppError::bad_usage(format!("cannot create temp policy: {e}")))?;
    use std::io::Write;
    tmp.write_all(&bytes)
        .map_err(|e| AppError::bad_usage(format!("cannot write temp policy: {e}")))?;
    tmp.flush()
        .map_err(|e| AppError::bad_usage(format!("cannot flush temp policy: {e}")))?;
    tmp.persist(&dest_path).map_err(|e| {
        AppError::bad_usage(format!(
            "cannot persist policy to {}: {e}",
            dest_path.display()
        ))
    })?;
    eprintln!(
        "policy '{}' copied to {}",
        crate::report::escape_for_display(&entry.name),
        dest_path.display()
    );
    Ok(dest_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fetch_blocked() {
        let err = fetch_from_git("https://github.com/example/policies.git", None).unwrap_err();
        assert!(err.to_string().contains("disabled"));
        assert_eq!(err.exit_code().as_i32(), 2);
    }
    #[test]
    fn invalid_name_rejected() {
        let err = use_policy("../etc/passwd", None).unwrap_err();
        assert!(err.to_string().contains("invalid policy name"));
    }
    #[test]
    fn empty_name_rejected() {
        let err = use_policy("", None).unwrap_err();
        assert!(err.to_string().contains("empty"));
    }
    #[test]
    fn list_does_not_panic() {
        let res = list_store();
        assert!(res.is_ok());
    }
}
