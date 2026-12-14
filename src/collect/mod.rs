//! Collection of MCP definitions from servers.

pub mod http;
pub mod stdio;

use crate::canon::CanonError;
use crate::error::AppError;
use crate::model::{ServerMeta, Snapshot};

/// Options for snapshot collection, derived from CLI.
#[derive(Debug, Clone)]
pub struct CollectOptions {
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub header_env: Vec<String>,
    pub out: String,
    pub transport: String,
    pub env_allowlist: Option<String>,
    pub yes: bool,
    pub timeout_secs: u64,
    pub max_bytes: usize,
    pub max_pages: usize,
    pub max_tools: usize,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            command: None,
            args: Vec::new(),
            url: None,
            header_env: Vec::new(),
            out: "snapshot.json".to_string(),
            transport: "auto".to_string(),
            env_allowlist: None,
            yes: false,
            timeout_secs: 30,
            max_bytes: 1024 * 1024,
            max_pages: 10,
            max_tools: 100,
        }
    }
}

/// Main entry: collect snapshot from server, applying security rules.
/// This function is the high-level wrapper that chooses transport.
pub async fn collect(options: &CollectOptions) -> Result<Snapshot, AppError> {
    // Validate that exactly one transport is specified
    let is_stdio = options.command.is_some();
    let is_http = options.url.is_some();

    if is_stdio && is_http {
        return Err(AppError::bad_usage(
            "cannot specify both stdio command and --url",
        ));
    }
    if !is_stdio && !is_http {
        return Err(AppError::bad_usage(
            "must specify either stdio command (snapshot -- <cmd>) or --url for HTTP",
        ));
    }

    // Enforce limits early
    if options.max_bytes == 0 || options.max_bytes > 50 * 1024 * 1024 {
        return Err(AppError::bad_usage("max_bytes out of range"));
    }
    if options.max_pages == 0 || options.max_pages > 100 {
        return Err(AppError::bad_usage("max_pages out of range"));
    }
    if options.timeout_secs == 0 || options.timeout_secs > 300 {
        return Err(AppError::bad_usage("timeout out of range (1-300s)"));
    }

    if is_stdio {
        stdio::collect_stdio(options).await
    } else {
        http::collect_http(options).await
    }
}

/// Helper to check size limits on received data.
pub fn check_size_limit(data_len: usize, max_bytes: usize) -> Result<(), AppError> {
    if data_len > max_bytes {
        return Err(AppError::bad_usage(format!(
            "response too large: {data_len} > max_bytes {max_bytes}"
        )));
    }
    Ok(())
}

/// Helper to track pagination and detect loops / limits.
#[derive(Debug, Default)]
pub struct PaginationTracker {
    seen: std::collections::HashSet<String>,
    pages: usize,
    max_pages: usize,
}

impl PaginationTracker {
    pub fn new(max_pages: usize) -> Self {
        Self {
            seen: std::collections::HashSet::new(),
            pages: 0,
            max_pages,
        }
    }

    pub fn next(&mut self, cursor: Option<String>) -> Result<Option<String>, AppError> {
        if cursor.is_none() {
            return Ok(None);
        }
        let c = cursor.unwrap();
        if c.is_empty() {
            return Ok(None);
        }
        if !self.seen.insert(c.clone()) {
            return Err(AppError::connection(format!(
                "repeated cursor detected (looping pagination): {c}"
            )));
        }
        self.pages += 1;
        if self.pages >= self.max_pages {
            return Err(AppError::bad_usage(format!(
                "page limit exceeded: {} pages",
                self.max_pages
            )));
        }
        Ok(Some(c))
    }

    pub fn page_count(&self) -> usize {
        self.pages
    }
}

/// Convert CanonError to AppError.
impl From<CanonError> for AppError {
    fn from(e: CanonError) -> Self {
        match e {
            CanonError::DuplicateKey(k) => AppError::bad_usage(format!("duplicate key: {k}")),
            CanonError::NumberPrecision(s) => AppError::bad_usage(format!("number precision: {s}")),
            CanonError::InvalidJson(s) => AppError::bad_usage(format!("invalid JSON: {s}")),
            CanonError::Canonicalization(s) => {
                AppError::bad_usage(format!("canonicalization: {s}"))
            }
        }
    }
}

/// Safe env set for stdio servers.
pub fn safe_env_set() -> Vec<&'static str> {
    vec![
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "SHELL",
        "LOGNAME",
        "PWD",
    ]
}

/// Build filtered env map: only safe set + allowlist.
pub fn filtered_env(allowlist: Option<&str>) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for key in safe_env_set() {
        if let Ok(val) = std::env::var(key) {
            out.insert(key.to_string(), val);
        }
    }
    if let Some(list) = allowlist {
        for name in list.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if let Ok(val) = std::env::var(name) {
                out.insert(name.to_string(), val);
            }
        }
    }
    out
}

/// Print exact command for confirmation and ask user.
/// Returns Ok(()) if confirmed or --yes given.
/// In non-TTY, requires --yes.
pub fn confirm_spawn(command: &str, args: &[String], yes: bool) -> Result<(), AppError> {
    let full = format!("{} {}", command, args.join(" "));
    // Escape for display
    let escaped = crate::report::escape_for_display(&full);
    eprintln!("Will spawn MCP server: {escaped}");
    eprintln!("Env: filtered to safe set + allowlist");
    if yes {
        return Ok(());
    }
    // Check if stdin is a TTY
    let is_tty = atty_check();
    if !is_tty {
        return Err(AppError::bad_usage(
            "refusing to spawn stdio server without --yes in non-interactive mode; use --yes to confirm",
        ));
    }
    eprint!("Continue? [y/N] ");
    use std::io::Write;
    let _ = std::io::stderr().flush();
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .map_err(|e| AppError::bad_usage(format!("failed to read confirmation: {e}")))?;
    if input.trim().eq_ignore_ascii_case("y") || input.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(AppError::bad_usage("spawn cancelled by user"))
    }
}

#[cfg(unix)]
fn atty_check() -> bool {
    // Simple check: is stdin a tty? Use isatty via libc if available, but we avoid unsafe.
    // Fallback: check if TERM is set and stdin is not piped (we can't do perfectly without unsafe, so assume non-tty when not --yes)
    // For now, treat as non-tty to enforce --yes in CI.
    false
}

#[cfg(not(unix))]
fn atty_check() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_env_contains_path() {
        let safe = safe_env_set();
        assert!(safe.contains(&"PATH"));
        assert!(safe.contains(&"HOME"));
    }

    #[test]
    fn pagination_detects_loop() {
        let mut tracker = PaginationTracker::new(10);
        assert!(tracker.next(Some("a".to_string())).unwrap().is_some());
        assert!(tracker.next(Some("b".to_string())).unwrap().is_some());
        let err = tracker.next(Some("a".to_string())).unwrap_err();
        assert!(err.to_string().contains("repeated cursor"));
    }

    #[test]
    fn pagination_limit() {
        let mut tracker = PaginationTracker::new(2);
        assert!(tracker.next(Some("a".to_string())).is_ok());
        assert!(tracker.next(Some("b".to_string())).is_ok());
        // Third page should exceed limit
        let err = tracker.next(Some("c".to_string())).unwrap_err();
        assert!(err.to_string().contains("page limit"));
    }

    #[test]
    fn check_size_ok() {
        assert!(check_size_limit(100, 1024).is_ok());
    }

    #[test]
    fn check_size_exceeded() {
        let err = check_size_limit(2048, 1024).unwrap_err();
        assert!(err.to_string().contains("too large"));
    }
}
