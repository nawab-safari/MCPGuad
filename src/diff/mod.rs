//! Diff engine (stub for Part 1).
//! Will compare two snapshots or a server vs lockfile in later parts.

use crate::error::AppError;

/// Result of a diff operation stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffResult {
    pub has_changes: bool,
    pub summary: String,
}

impl DiffResult {
    #[must_use]
    pub fn clean() -> Self {
        Self {
            has_changes: false,
            summary: "no changes".to_string(),
        }
    }

    #[must_use]
    pub fn with_changes(summary: impl Into<String>) -> Self {
        Self {
            has_changes: true,
            summary: summary.into(),
        }
    }
}

/// Stub diff that always reports clean.
pub fn diff_stub() -> Result<DiffResult, AppError> {
    Ok(DiffResult::clean())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_has_no_changes() {
        let r = DiffResult::clean();
        assert!(!r.has_changes);
    }

    #[test]
    fn with_changes_flag() {
        let r = DiffResult::with_changes("added tool foo");
        assert!(r.has_changes);
        assert!(r.summary.contains("foo"));
    }

    #[test]
    fn stub_returns_clean() {
        let r = diff_stub().expect("stub should succeed");
        assert!(!r.has_changes);
    }
}
