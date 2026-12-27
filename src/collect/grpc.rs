//! gRPC collector — Suite 1 Universal Collectors.
//! Offline stub with validation and helpful errors.

use crate::collect::CollectOptions;
use crate::error::AppError;

const MAX_URL_LEN: usize = 2048;

pub async fn collect_grpc(options: &CollectOptions) -> Result<crate::model::Snapshot, AppError> {
    let url = options.url.as_deref().ok_or_else(|| {
        AppError::bad_usage("gRPC transport requires --url <host:port> or grpc://...")
    })?;
    if url.trim().is_empty() {
        return Err(AppError::bad_usage("gRPC --url is empty"));
    }
    if url.len() > MAX_URL_LEN {
        return Err(AppError::bad_usage(format!(
            "gRPC URL too long: {} > {MAX_URL_LEN}",
            url.len()
        )));
    }
    if url.contains('\0') || url.contains('\n') || url.contains('\r') {
        return Err(AppError::bad_usage("gRPC URL contains invalid chars"));
    }
    // Basic host validation
    if url.contains(' ') {
        return Err(AppError::bad_usage("gRPC URL contains space"));
    }
    if options.timeout_secs == 0 || options.timeout_secs > 300 {
        return Err(AppError::bad_usage("grpc timeout out of range"));
    }
    Err(AppError::bad_usage(
        "gRPC transport not configured in offline build — enable with --features grpc-transport or use http/stdio",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn grpc_requires_url() {
        let err = collect_grpc(&crate::collect::CollectOptions {
            transport: "grpc".to_string(),
            url: None,
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }
    #[tokio::test]
    async fn grpc_rejects_space() {
        let err = collect_grpc(&crate::collect::CollectOptions {
            transport: "grpc".to_string(),
            url: Some("grpc://host with space".to_string()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("space") || err.to_string().contains("invalid"));
    }
    #[tokio::test]
    async fn grpc_valid_offline() {
        let err = collect_grpc(&crate::collect::CollectOptions {
            transport: "grpc".to_string(),
            url: Some("grpc://localhost:50051".to_string()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not configured"));
    }
}
