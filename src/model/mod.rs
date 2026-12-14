//! Data model for MCP snapshots (stub for Part 1).
//! Part 2 will define the snapshot format with versioning, hashing, and
//! canonicalization.

/// Placeholder for future snapshot model.
/// Kept minimal to avoid unused warnings while satisfying module requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotStub {
    pub note: String,
}

impl SnapshotStub {
    #[must_use]
    pub fn new(note: impl Into<String>) -> Self {
        Self { note: note.into() }
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        // Manual JSON without serde, to keep offline build simple.
        // Escape quotes minimally for test purposes.
        let escaped = self.note.replace('\\', "\\\\").replace('"', "\\\"");
        format!(r#"{{"note":"{escaped}"}}"#)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_creation() {
        let s = SnapshotStub::new("hello");
        assert_eq!(s.note, "hello");
    }

    #[test]
    fn stub_serializes() {
        let s = SnapshotStub::new("test");
        let json = s.to_json();
        assert!(json.contains("test"));
        assert!(json.contains("note"));
    }
}
