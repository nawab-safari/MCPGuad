//! Scan engine for poisoning and risk checks (stub for Part 1).
//! Will flag suspicious text in tool descriptions etc.

use crate::error::AppError;

/// Severity levels for findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// A single finding stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
}

impl Finding {
    #[must_use]
    pub fn new(rule_id: impl Into<String>, severity: Severity, message: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            severity,
            message: message.into(),
        }
    }
}

/// Stub scanner always returns empty findings.
pub fn scan_stub() -> Result<Vec<Finding>, AppError> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering() {
        assert!(Severity::Low < Severity::High);
        assert!(Severity::Critical > Severity::Medium);
    }

    #[test]
    fn stub_returns_empty() {
        let findings = scan_stub().expect("stub should succeed");
        assert!(findings.is_empty());
    }

    #[test]
    fn finding_creation() {
        let f = Finding::new("TEST001", Severity::High, "example");
        assert_eq!(f.rule_id, "TEST001");
        assert_eq!(f.severity, Severity::High);
    }
}
