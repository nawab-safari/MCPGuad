//! Semantic impact classification for Diff — BREAKING / SAFE / DEPRECATED.
use crate::diff::{DiffResult, DiffSeverity, SchemaChange};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Impact {
    Breaking,
    Safe,
    Deprecated,
    Unknown,
}

impl std::fmt::Display for Impact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Breaking => write!(f, "BREAKING"),
            Self::Safe => write!(f, "SAFE"),
            Self::Deprecated => write!(f, "DEPRECATED"),
            Self::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

pub fn classify_change(change: &SchemaChange) -> Impact {
    match change.rule_id.as_str() {
        "REQ001" | "TYPE001" | "ENUM002" | "CONST001" | "ADDPROP001" | "ANNOT001" | "ANNOT002"
        | "ANNOT004" => Impact::Breaking,
        "ENUM001" | "PROP001" | "ANNOT003" => Impact::Safe,
        "SCHEMA000" => Impact::Unknown,
        _ => {
            if change.severity == DiffSeverity::Critical {
                Impact::Breaking
            } else {
                Impact::Safe
            }
        }
    }
}

pub fn classify_diff(diff: &DiffResult) -> Impact {
    if diff
        .schema_changes
        .iter()
        .any(|c| classify_change(c) == Impact::Breaking)
        || !diff.removed_tools.is_empty()
        || !diff.removed_resources.is_empty()
    {
        return Impact::Breaking;
    }
    if !diff.added_tools.is_empty() || !diff.added_resources.is_empty() {
        return Impact::Safe;
    }
    if !diff.schema_changes.is_empty() {
        return Impact::Safe;
    }
    if diff.has_changes {
        Impact::Safe
    } else {
        Impact::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn type_changed_is_breaking() {
        let c = SchemaChange {
            rule_id: "TYPE001".to_string(),
            severity: DiffSeverity::Critical,
            path: "a".to_string(),
            message: "x".to_string(),
        };
        assert_eq!(classify_change(&c), Impact::Breaking);
    }
    #[test]
    fn enum_widened_is_safe() {
        let c = SchemaChange {
            rule_id: "ENUM001".to_string(),
            severity: DiffSeverity::Medium,
            path: "a".to_string(),
            message: "x".to_string(),
        };
        assert_eq!(classify_change(&c), Impact::Safe);
    }
}
