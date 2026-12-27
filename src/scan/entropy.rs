//! Shannon entropy helpers for SCAN013 — offline, no deps.
use std::collections::HashMap;

/// Shannon entropy bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let len = s.chars().count() as f64;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let mut ent = 0.0;
    for &c in counts.values() {
        let p = c as f64 / len;
        ent -= p * p.log2();
    }
    ent
}

/// Is this token high-entropy (obfuscated/compressed)?
/// Offline heuristic: entropy > 4.5 + base64 alphabet dominance
pub fn is_high_entropy_blob(token: &str) -> bool {
    if token.len() < 40 {
        return false;
    }
    // Require not just repeated char
    let unique: std::collections::HashSet<char> = token.chars().collect();
    if unique.len() < 12 {
        return false;
    }
    let ent = shannon_entropy(token);
    if ent < 4.5 {
        return false;
    }
    // base64-ish char distribution?
    let b64_chars = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .count();
    let ratio = b64_chars as f64 / token.len() as f64;
    ratio > 0.85 || ent > 5.0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entropy_low_for_repeat() {
        assert!(shannon_entropy("aaaaaaaaaaaaaaaa") < 1.0);
    }
    #[test]
    fn entropy_high_for_random() {
        let s = "aB3dEfGhIjKlMnOpQrStUvWxYz0123456789+/=";
        assert!(shannon_entropy(s) > 4.0);
    }
    #[test]
    fn high_entropy_detects_obfuscated() {
        let blob = "aB3dEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ+/==";
        assert!(is_high_entropy_blob(blob));
        assert!(!is_high_entropy_blob("hello world hello world hello"));
    }
}
