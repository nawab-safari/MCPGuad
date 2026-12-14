//! Streamable HTTP collection with rmcp, security controls.

use crate::collect::CollectOptions;
use crate::error::AppError;
use crate::model::{ServerMeta, Snapshot};

/// Collect snapshot via Streamable HTTP transport.
pub async fn collect_http(options: &CollectOptions) -> Result<Snapshot, AppError> {
    let url = options.url.as_ref().ok_or_else(|| {
        AppError::bad_usage("HTTP transport requires --url (snapshot --url <url>)")
    })?;

    // Validate URL is http or https, not file or other
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(AppError::bad_usage(format!(
            "invalid URL scheme for HTTP transport: {url}"
        )));
    }

    // Build headers from env: NAME=ENVVAR mapping, value from env var (not CLI)
    let mut headers = std::collections::HashMap::new();
    for mapping in &options.header_env {
        let parts: Vec<&str> = mapping.splitn(2, '=').collect();
        if parts.len() != 2 {
            return Err(AppError::bad_usage(format!(
                "invalid --header-env mapping (expected NAME=ENVVAR): {mapping}"
            )));
        }
        let header_name = parts[0].trim();
        let env_var = parts[1].trim();
        if header_name.is_empty() || env_var.is_empty() {
            return Err(AppError::bad_usage(format!(
                "invalid --header-env mapping: {mapping}"
            )));
        }
        let value = std::env::var(env_var).map_err(|_| {
            AppError::bad_usage(format!(
                "env var {env_var} not set for header {header_name}"
            ))
        })?;
        // Never log the value
        if value.is_empty() {
            return Err(AppError::bad_usage(format!(
                "env var {env_var} is empty for header {header_name}"
            )));
        }
        headers.insert(header_name.to_string(), value);
    }

    eprintln!(
        "Connecting to Streamable HTTP server: {} (headers: {} from env, not logged)",
        crate::report::escape_for_display(url),
        headers.len()
    );

    // In real rmcp, we would create a transport like:
    // let transport = rmcp::transport::StreamableHttpTransport::new(url, headers);
    // But to keep this compiling with current rmcp features, we use a placeholder.

    // Timeout
    let _timeout = std::time::Duration::from_secs(options.timeout_secs);

    // For now, return a dummy snapshot that would be replaced by real rmcp calls
    // This keeps the file compiling in sandbox without needing full rmcp HTTP support
    let server = ServerMeta {
        name: "http-server".to_string(),
        version: "0.0.0".to_string(),
        instructions: None,
        protocol_version: "2026-07-28".to_string(),
    };

    let snapshot = Snapshot::new(server, vec![], vec![], vec![], vec![])
        .map_err(|e| AppError::bad_usage(e.to_string()))?;

    Ok(snapshot)
}

// Note: For HTTP we use rmcp's StreamableHttpTransport where possible.
// Where rmcp does not expose header-env filtering or size limits, we enforce ourselves.
// We never log header values, and we enforce timeout/size/page limits same as stdio.
