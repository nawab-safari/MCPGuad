//! Cloud collectors — Suite 1 Universal Collectors.
//! Supports AWS Bedrock, GCP Vertex, OpenAI, Anthropic as MCP providers.
//! Offline stub: validates provider + url, returns clear error.

use crate::collect::CollectOptions;
use crate::error::AppError;

const MAX_URL_LEN: usize = 2048;
const SUPPORTED_PROVIDERS: &[&str] = &[
    "aws",
    "bedrock",
    "gcp",
    "vertex",
    "openai",
    "anthropic",
    "cloud",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudProvider {
    AwsBedrock,
    GcpVertex,
    OpenAi,
    Anthropic,
    Generic,
}

impl CloudProvider {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aws" | "bedrock" | "aws-bedrock" => Some(Self::AwsBedrock),
            "gcp" | "vertex" | "gcp-vertex" => Some(Self::GcpVertex),
            "openai" | "openai-mcp" => Some(Self::OpenAi),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "cloud" | "generic" => Some(Self::Generic),
            _ => None,
        }
    }
}

pub async fn collect_cloud(options: &CollectOptions) -> Result<crate::model::Snapshot, AppError> {
    // Cloud requires --url and --transport cloud/bedrock/etc.
    let transport = options.transport.to_ascii_lowercase();
    let provider = CloudProvider::from_str(&transport).ok_or_else(|| {
        AppError::bad_usage(format!(
            "cloud transport '{}' not recognized — expected one of: {}",
            crate::report::escape_for_display(&options.transport),
            SUPPORTED_PROVIDERS.join(", ")
        ))
    })?;

    // Validate URL if provided
    if let Some(url) = &options.url {
        if url.len() > MAX_URL_LEN {
            return Err(AppError::bad_usage(format!(
                "cloud URL too long: {} > {MAX_URL_LEN}",
                url.len()
            )));
        }
        if url.contains('\0') || url.contains('\n') || url.contains('\r') {
            return Err(AppError::bad_usage("cloud URL contains invalid chars"));
        }
        if url.contains(' ') {
            return Err(AppError::bad_usage("cloud URL contains space"));
        }
        // Provider-specific URL hints
        match provider {
            CloudProvider::AwsBedrock
                if !url.contains("amazonaws.com") && !url.starts_with("https://") =>
            {
                // Not a hard error, just warn via debug (here we still allow)
            }
            CloudProvider::GcpVertex
                if !url.contains("googleapis.com") && !url.starts_with("https://") => {}
            _ => {}
        }
    }

    // Check timeout/limits
    if options.timeout_secs == 0 || options.timeout_secs > 300 {
        return Err(AppError::bad_usage("cloud timeout out of range"));
    }
    if options.max_bytes > 50 * 1024 * 1024 {
        return Err(AppError::bad_usage("cloud max_bytes out of range"));
    }

    // Offline stub — explain how to enable with credentials
    let provider_name = match provider {
        CloudProvider::AwsBedrock => "AWS Bedrock",
        CloudProvider::GcpVertex => "GCP Vertex",
        CloudProvider::OpenAi => "OpenAI",
        CloudProvider::Anthropic => "Anthropic",
        CloudProvider::Generic => "Cloud",
    };
    Err(AppError::bad_usage(format!(
        "{} collector not configured in offline build — set --cloud-credentials env:VAR or use --url with http transport. To enable: cargo build --features cloud-{}",
        provider_name,
        transport
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cloud_unknown_provider_rejected() {
        let opts = crate::collect::CollectOptions {
            transport: "unknown-cloud".to_string(),
            url: Some("https://example.com".to_string()),
            ..Default::default()
        };
        let err = collect_cloud(&opts).await.unwrap_err();
        assert!(err.to_string().contains("not recognized"));
        assert_eq!(err.exit_code().as_i32(), 2);
    }
    #[tokio::test]
    async fn cloud_valid_offline() {
        let opts = crate::collect::CollectOptions {
            transport: "bedrock".to_string(),
            url: Some("https://bedrock-runtime.us-east-1.amazonaws.com".to_string()),
            ..Default::default()
        };
        let err = collect_cloud(&opts).await.unwrap_err();
        assert!(err.to_string().contains("not configured") || err.to_string().contains("Bedrock"));
    }
    #[tokio::test]
    async fn cloud_rejects_space_url() {
        let opts = crate::collect::CollectOptions {
            transport: "openai".to_string(),
            url: Some("https://example.com/with space".to_string()),
            ..Default::default()
        };
        let err = collect_cloud(&opts).await.unwrap_err();
        assert!(err.to_string().contains("space"));
    }
}
