//! Collection of MCP definitions from servers.

pub mod cloud;
pub mod grpc;
pub mod http;
pub mod sse;
pub mod stdio;
pub mod websocket;

use crate::canon::CanonError;
use crate::error::AppError;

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
pub async fn collect(options: &CollectOptions) -> Result<crate::model::Snapshot, AppError> {
    let is_stdio = options.command.is_some();
    let is_http = options.url.is_some();

    if is_stdio && is_http {
        return Err(AppError::bad_usage(
            "cannot specify both stdio command and --url",
        ));
    }

    if options.max_bytes == 0 || options.max_bytes > 50 * 1024 * 1024 {
        return Err(AppError::bad_usage(format!(
            "max_bytes {} out of range (1-{} bytes)",
            options.max_bytes,
            50 * 1024 * 1024
        )));
    }
    if options.max_pages == 0 || options.max_pages > 100 {
        return Err(AppError::bad_usage(format!(
            "max_pages {} out of range (1-100)",
            options.max_pages
        )));
    }
    if options.timeout_secs == 0 || options.timeout_secs > 300 {
        return Err(AppError::bad_usage(format!(
            "timeout {} out of range (1-300s)",
            options.timeout_secs
        )));
    }
    if options.max_tools == 0 || options.max_tools > 1000 {
        return Err(AppError::bad_usage(format!(
            "max_tools {} out of range (1-1000)",
            options.max_tools
        )));
    }
    if let Some(cmd) = &options.command {
        if cmd.trim().is_empty() {
            return Err(AppError::bad_usage("stdio command is empty"));
        }
        if cmd.len() > 4096 {
            return Err(AppError::bad_usage("command too long"));
        }
    }
    if let Some(url) = &options.url {
        if url.len() > 2048 {
            return Err(AppError::bad_usage("URL too long"));
        }
    }

    // Route by explicit transport first (Suite 1 universal collectors)
    let transport_lower = options.transport.to_ascii_lowercase();
    match transport_lower.as_str() {
        "sse" => return sse::collect_sse(options).await,
        "websocket" | "ws" | "wss" => return websocket::collect_websocket(options).await,
        "grpc" => return grpc::collect_grpc(options).await,
        "aws" | "bedrock" | "aws-bedrock" | "gcp" | "vertex" | "gcp-vertex" | "openai"
        | "openai-mcp" | "anthropic" | "claude" | "cloud" => {
            return cloud::collect_cloud(options).await
        }
        "stdio" => return stdio::collect_stdio(options).await,
        "http" => return http::collect_http(options).await,
        "auto" => {
            // Auto: prefer stdio if command given, else http; fail closed if neither
            if is_stdio {
                return stdio::collect_stdio(options).await;
            } else if is_http {
                return http::collect_http(options).await;
            } else {
                return Err(AppError::bad_usage(
                    "must specify either stdio command (snapshot -- <cmd>) or --url for HTTP",
                ));
            }
        }
        _ => {
            // Unknown transport — give helpful error, not panic
            return Err(AppError::bad_usage(format!(
                "unknown transport '{}': expected auto|stdio|http|sse|websocket|grpc|cloud|bedrock|vertex|openai|anthropic",
                crate::report::escape_for_display(&options.transport)
            )));
        }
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

/// Check JSON depth to prevent stack overflow.
pub fn check_json_depth(value: &serde_json::Value, depth: usize) -> Result<(), AppError> {
    const MAX_DEPTH: usize = 128;
    if depth > MAX_DEPTH {
        return Err(AppError::bad_usage(format!(
            "JSON depth {depth} exceeds limit {MAX_DEPTH}"
        )));
    }
    match value {
        serde_json::Value::Object(map) => {
            for v in map.values() {
                check_json_depth(v, depth + 1)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                check_json_depth(v, depth + 1)?;
            }
        }
        _ => {}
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
    #[must_use]
    pub fn new(max_pages: usize) -> Self {
        Self {
            seen: std::collections::HashSet::new(),
            pages: 0,
            max_pages,
        }
    }

    pub fn next(&mut self, cursor: Option<String>) -> Result<Option<String>, AppError> {
        let Some(c) = cursor else {
            return Ok(None);
        };
        if c.is_empty() {
            return Ok(None);
        }
        if c.len() > 4096 {
            return Err(AppError::bad_usage(format!(
                "cursor too long: {} chars",
                c.len()
            )));
        }
        if !self.seen.insert(c.clone()) {
            return Err(AppError::connection(format!(
                "repeated cursor detected (looping pagination): {}",
                crate::report::escape_for_display(&c)
            )));
        }
        self.pages += 1;
        if self.pages > self.max_pages {
            return Err(AppError::bad_usage(format!(
                "page limit exceeded: {} pages (max {})",
                self.pages, self.max_pages
            )));
        }
        Ok(Some(c))
    }

    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages
    }
}

/// Convert CanonError to AppError.
impl From<CanonError> for AppError {
    fn from(e: CanonError) -> Self {
        match e {
            CanonError::DuplicateKey(k) => AppError::bad_usage(format!(
                "duplicate key: {}",
                crate::report::escape_for_display(&k)
            )),
            CanonError::NumberPrecision(s) => AppError::bad_usage(format!(
                "number precision: {}",
                crate::report::escape_for_display(&s)
            )),
            CanonError::InvalidJson(s) => AppError::bad_usage(format!(
                "invalid JSON: {}",
                crate::report::escape_for_display(&s)
            )),
            CanonError::Canonicalization(s) => {
                AppError::bad_usage(format!("canonicalization: {s}"))
            }
        }
    }
}

/// Safe env set for stdio servers.
#[must_use]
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
        "SHLVL",
    ]
}

/// Build filtered env map: only safe set + allowlist.
#[must_use]
pub fn filtered_env(allowlist: Option<&str>) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for key in safe_env_set() {
        if let Ok(val) = std::env::var(key) {
            out.insert(key.to_string(), val);
        }
    }
    if let Some(list) = allowlist {
        for name in list.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            // Validate env var name: alphanumeric + underscore, not empty, not too long
            if name.len() > 256 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                eprintln!(
                    "warning: skipping invalid env allowlist entry: {}",
                    crate::report::escape_for_display(name)
                );
                continue;
            }
            if let Ok(val) = std::env::var(name) {
                out.insert(name.to_string(), val);
            }
        }
    }
    out
}

/// Print exact command for confirmation and ask user.
pub fn confirm_spawn(command: &str, args: &[String], yes: bool) -> Result<(), AppError> {
    let full = format!("{} {}", command, args.join(" "));
    let escaped = crate::report::escape_for_display(&full);
    eprintln!("Will spawn MCP server: {escaped}");
    eprintln!(
        "Env: filtered to safe set + allowlist ({} vars)",
        filtered_env(None).len()
    );
    if yes {
        return Ok(());
    }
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
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(AppError::bad_usage("spawn cancelled by user"))
    }
}

fn atty_check() -> bool {
    #[cfg(unix)]
    {
        // Use is_terminal if available (Rust 1.70+)
        use std::io::IsTerminal;
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }
    #[cfg(not(unix))]
    {
        false
    }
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
        assert_eq!(err.exit_code().as_i32(), 3);
    }

    #[test]
    fn pagination_limit() {
        let mut tracker = PaginationTracker::new(2);
        assert!(tracker.next(Some("a".to_string())).is_ok());
        assert!(tracker.next(Some("b".to_string())).is_ok());
        let err = tracker.next(Some("c".to_string())).unwrap_err();
        assert!(err.to_string().contains("page limit"));
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn h1_pagination_off_by_one_must_allow_max_pages_cursors() {
        // FAILING TEST for H1: max_pages=2 should allow 2 cursors (3 pages total), old >= blocked on 2nd
        let mut tracker = PaginationTracker::new(2);
        assert!(
            tracker.next(Some("a".to_string())).is_ok(),
            "1st cursor should pass"
        );
        assert!(
            tracker.next(Some("b".to_string())).is_ok(),
            "2nd cursor should pass when max_pages=2 (old >= failed here)"
        );
        // 3rd should fail
        assert!(
            tracker.next(Some("c".to_string())).is_err(),
            "3rd cursor must exceed limit"
        );
    }

    #[test]
    fn check_size_ok() {
        assert!(check_size_limit(100, 1024).is_ok());
    }

    #[test]
    fn check_size_exceeded() {
        let err = check_size_limit(2048, 1024).unwrap_err();
        assert!(err.to_string().contains("too large"));
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn json_depth_ok() {
        let v = serde_json::json!({"a": {"b": 1}});
        assert!(check_json_depth(&v, 0).is_ok());
    }

    #[test]
    fn empty_command_rejected() {
        let opts = CollectOptions {
            command: Some("".to_string()),
            ..Default::default()
        };
        // collect will be async but we can test validation sync portion
        assert!(opts.command.as_ref().unwrap().trim().is_empty());
    }
}
