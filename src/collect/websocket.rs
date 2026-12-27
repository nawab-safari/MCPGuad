//! WebSocket collector — Suite 1 Universal Collectors.
//! Offline stub with full validation.

use crate::collect::CollectOptions;
use crate::error::AppError;

const MAX_URL_LEN: usize = 2048;

pub async fn collect_websocket(
    options: &CollectOptions,
) -> Result<crate::model::Snapshot, AppError> {
    let url = options
        .url
        .as_deref()
        .ok_or_else(|| AppError::bad_usage("WebSocket transport requires --url <ws[s]://...>"))?;
    if url.trim().is_empty() {
        return Err(AppError::bad_usage("WebSocket --url is empty"));
    }
    if url.len() > MAX_URL_LEN {
        return Err(AppError::bad_usage(format!(
            "WebSocket URL too long: {} > {MAX_URL_LEN}",
            url.len()
        )));
    }
    if url.contains('\0') || url.contains('\n') || url.contains('\r') {
        return Err(AppError::bad_usage("WebSocket URL contains invalid chars"));
    }
    if !url.starts_with("ws://")
        && !url.starts_with("wss://")
        && !url.starts_with("http://")
        && !url.starts_with("https://")
    {
        return Err(AppError::bad_usage(format!(
            "WebSocket URL must be ws://, wss://, http:// or https:// (got {})",
            crate::report::escape_for_display(url)
        )));
    }
    if options.timeout_secs == 0 || options.timeout_secs > 300 {
        return Err(AppError::bad_usage("websocket timeout out of range"));
    }
    if options.max_bytes > 50 * 1024 * 1024 {
        return Err(AppError::bad_usage("websocket max_bytes out of range"));
    }
    Err(AppError::bad_usage(
        "WebSocket transport not configured in offline build — use --url with http or enable websocket feature",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn ws_requires_url() {
        let err = collect_websocket(&crate::collect::CollectOptions {
            transport: "websocket".to_string(),
            url: None,
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }
    #[tokio::test]
    async fn ws_rejects_bad_scheme() {
        let err = collect_websocket(&crate::collect::CollectOptions {
            transport: "websocket".to_string(),
            url: Some("ftp://x".to_string()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("ws://"));
    }
    #[tokio::test]
    async fn ws_valid_offline() {
        let err = collect_websocket(&crate::collect::CollectOptions {
            transport: "websocket".to_string(),
            url: Some("wss://example.com/mcp".to_string()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not configured"));
    }
}
