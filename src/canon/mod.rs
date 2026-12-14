//! Canonical JSON handling (stub for Part 1).
//! Part 2 will implement RFC 8785 style canonicalization and SHA-256.

/// Placeholder function to satisfy module existence.
/// Returns the input unchanged in Part 1.
#[must_use]
pub fn canonicalize_stub(input: &str) -> String {
    input.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_is_identity() {
        assert_eq!(canonicalize_stub("abc"), "abc");
    }
}
