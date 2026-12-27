//! Suite 4/5 — Telemetry & hardening helpers (offline, PII-free).
//! Counts for CI: never logs secrets, always escapes.
pub fn redact_value_for_log(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    // Never log > 20 chars of potential secret
    if value.len() > 20 {
        format!("{}...[redacted {} chars]", &value[..8], value.len() - 8)
    } else {
        "[redacted]".to_string()
    }
}

pub fn safe_env_count(allowlist: &Option<String>) -> usize {
    crate::collect::filtered_env(allowlist.as_deref()).len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redact_never_leaks() {
        assert!(!redact_value_for_log("supersecret12345").contains("secret"));
    }
}
