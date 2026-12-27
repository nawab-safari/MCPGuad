//! SSE (Server-Sent Events) collector — Suite 1 Universal Collectors.
//! Offline stub: validates input and explains how to enable real SSE.

use crate::collect::CollectOptions;
use crate::error::AppError;

// Keep limits consistent with main collector
const MAX_URL_LEN: usize = 2048;

/// Collect via SSE transport. Currently an offline stub that validates
/// and returns a helpful error without network.
pub async fn collect_sse(options: &CollectOptions) -> Result<crate::model::Snapshot, AppError> {
    // Validate URL present
    let url = options
        .url
        .as_deref()
        .ok_or_else(|| AppError::bad_usage("SSE transport requires --url <sse-endpoint>"))?;
    if url.trim().is_empty() {
        return Err(AppError::bad_usage("SSE --url value is empty"));
    }
    if url.len() > MAX_URL_LEN {
        return Err(AppError::bad_usage(format!(
            "SSE URL too long: {} > {MAX_URL_LEN}",
            url.len()
        )));
    }
    if url.contains('\0') {
        return Err(AppError::bad_usage("SSE URL contains null byte"));
    }
    if url.contains('\n') || url.contains('\r') {
        return Err(AppError::bad_usage("SSE URL contains newline"));
    }
    // Validate URL scheme
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(AppError::bad_usage(format!(
            "SSE URL must start with http:// or https:// (got {})",
            crate::report::escape_for_display(url)
        )));
    }
    // Validate other options
    if options.max_bytes == 0 || options.max_bytes > 50 * 1024 * 1024 {
        return Err(AppError::bad_usage("sse max_bytes out of range"));
    }
    if options.timeout_secs == 0 || options.timeout_secs > 300 {
        return Err(AppError::bad_usage("sse timeout out of range"));
    }

    // Offline stub — no network. Explain how to enable.
    Err(AppError::bad_usage(
        "SSE transport is not configured in this offline build — use --url with http transport or enable sse feature: cargo build --features sse-transport",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::CollectOptions;

    #[tokio::test]
    async fn sse_requires_url() {
        let opts = CollectOptions {
            transport: "sse".to_string(),
            url: None,
            ..Default::default()
        };
        let err = collect_sse(&opts).await.unwrap_err();
        assert!(err.to_string().contains("--url"), "got: {err}");
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[tokio::test]
    async fn sse_rejects_bad_scheme() {
        let opts = CollectOptions {
            transport: "sse".to_string(),
            url: Some("ftp://evil.com".to_string()),
            ..Default::default()
        };
        let err = collect_sse(&opts).await.unwrap_err();
        assert!(err.to_string().contains("http"), "got: {err}");
    }

    #[tokio::test]
    async fn sse_valid_url_offline_error() {
        let opts = CollectOptions {
            transport: "sse".to_string(),
            url: Some("https://example.com/sse".to_string()),
            ..Default::default()
        };
        let err = collect_sse(&opts).await.unwrap_err();
        assert!(err.to_string().contains("not configured"), "got: {err}");
    }
}
