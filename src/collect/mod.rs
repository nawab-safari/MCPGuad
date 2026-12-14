//! Collection of MCP definitions from servers (stub for Part 1).
//! Future parts will support stdio and Streamable HTTP, both 2025-11-25 and
//! 2026-07-28 protocol versions.

use crate::error::AppError;

/// Options for future collection. Kept as stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectOptions {
    pub transport: String,
    pub target: Option<String>,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            transport: "stdio".to_string(),
            target: None,
        }
    }
}

/// Stub collector — always returns an error explaining Part 1 is a skeleton.
pub fn collect(_options: &CollectOptions) -> Result<(), AppError> {
    // In real implementation, this would:
    // - Print exact stdio command and ask confirmation unless --yes
    // - Pass only safe env set (PATH, HOME etc.) plus --env allowlist
    // - Enforce time, size, pagination and depth limits
    // - Treat all server data as untrusted, never execute instructions
    // - Escape control/ANSI/bidi before printing
    Err(AppError::bad_usage(
        "collect not implemented in Part 1 (skeleton only)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_are_stdio() {
        let opts = CollectOptions::default();
        assert_eq!(opts.transport, "stdio");
        assert_eq!(opts.target, None);
    }

    #[test]
    fn stub_returns_bad_usage() {
        let opts = CollectOptions::default();
        let err = collect(&opts).expect_err("stub should fail");
        assert_eq!(err.exit_code().as_i32(), 2);
    }
}
