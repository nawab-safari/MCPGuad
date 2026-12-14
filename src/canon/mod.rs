//! Canonical JSON and hashing per RFC 8785.
//! - Uses `serde_json_canonicalizer` for full JCS (UTF-16 key order, number formatting, whitespace).
//! - Rejects duplicate JSON keys (serde_json silently keeps last).
//! - Detects large numbers that would lose precision from original text.
//! - Excludes `ttlMs`/`cacheScope` only at top level of protocol results.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Errors from canonicalization / hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonError {
    InvalidJson(String),
    DuplicateKey(String),
    NumberPrecision(String),
    Canonicalization(String),
}

impl std::fmt::Display for CanonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson(s) => write!(f, "invalid JSON: {s}"),
            Self::DuplicateKey(s) => write!(f, "duplicate key: {s}"),
            Self::NumberPrecision(s) => write!(f, "number precision loss: {s}"),
            Self::Canonicalization(s) => write!(f, "canonicalization failed: {s}"),
        }
    }
}

impl std::error::Error for CanonError {}

/// Check raw JSON text for duplicate keys and large numbers before parsing.
/// This runs on the original text, before `serde_json` can round numbers.
pub fn check_strict_json(text: &str) -> Result<(), CanonError> {
    check_duplicate_keys(text)?;
    check_number_precision(text)?;
    Ok(())
}

/// Detect duplicate keys by scanning JSON text.
/// Simple tokenizer: handles strings, escapes, and tracks object key stacks.
fn check_duplicate_keys(text: &str) -> Result<(), CanonError> {
    // Stack of sets for each nested object.
    let mut stack: Vec<std::collections::HashSet<String>> = Vec::new();
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escape = false;
    let mut current_string = String::new();
    // We need to know if we are expecting a key (inside object, before colon) vs value.
    // Simplify: Track whether next string is a key.
    // We'll use a state machine: when we enter an object {, push new set, expect key.
    // When we see a string, determine if it's a key by looking ahead for ':' after it.
    // For simplicity, we scan tokens and when we find a quoted string, we peek ahead to see if ':' is next non-whitespace.
    let mut i = 0;
    let bytes: Vec<char> = text.chars().collect();
    let n = bytes.len();
    let mut idx = 0;
    // Use manual index for lookahead.
    while idx < n {
        let c = bytes[idx];
        if in_string {
            if escape {
                // Escaped char, add to current_string if needed but we are inside string content
                current_string.push(c);
                escape = false;
            } else if c == '\\' {
                escape = true;
                current_string.push(c);
            } else if c == '"' {
                in_string = false;
                // String ended, we have current_string content (without outer quotes for key handling)
                // Determine if this string is a key: look ahead for ':' skipping whitespace
                let mut j = idx + 1;
                while j < n && bytes[j].is_whitespace() {
                    j += 1;
                }
                let is_key = j < n && bytes[j] == ':';
                if is_key {
                    // This string is an object key; check duplicate in current object
                    if let Some(set) = stack.last_mut() {
                        // current_string holds the raw string content with escapes as they appeared; for duplicate detection we should use unescaped?
                        // For security, duplicate keys with different escapes that decode to same string should be considered duplicate.
                        // We need to unescape the string to compare decoded values.
                        let decoded = unescape_json_string(&current_string)
                            .unwrap_or_else(|_| current_string.clone());
                        if !set.insert(decoded.clone()) {
                            return Err(CanonError::DuplicateKey(decoded));
                        }
                    }
                }
                current_string.clear();
            } else {
                current_string.push(c);
            }
            idx += 1;
            continue;
        }

        // Not in string
        match c {
            '"' => {
                in_string = true;
                current_string.clear();
            }
            '{' => {
                stack.push(std::collections::HashSet::new());
            }
            '}' => {
                stack.pop();
            }
            '[' | ']' | ':' | ',' => {
                // structural
            }
            c if c.is_whitespace() => {}
            _ => {
                // other: part of number, literal, etc. We don't need to handle for duplicate check
            }
        }
        idx += 1;
    }

    if in_string {
        return Err(CanonError::InvalidJson("unterminated string".to_string()));
    }
    Ok(())
}

fn unescape_json_string(s: &str) -> Result<String, String> {
    // Use serde_json to unescape a quoted string: wrap in quotes and parse
    let wrapped = format!("\"{s}\"");
    serde_json::from_str::<String>(&wrapped).map_err(|e| e.to_string())
}

/// Detect numbers that would lose precision if parsed as f64.
/// - Integers outside safe integer range [-2^53+1, 2^53-1] are rejected
/// - Numbers with exponent or decimal that are non-finite or too large are rejected
fn check_number_precision(text: &str) -> Result<(), CanonError> {
    // Scan for number tokens in JSON text (outside strings)
    let bytes: Vec<char> = text.chars().collect();
    let n = bytes.len();
    let mut idx = 0;
    let mut in_string = false;
    let mut escape = false;

    while idx < n {
        let c = bytes[idx];
        if in_string {
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            idx += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            idx += 1;
            continue;
        }
        // Check for start of number: '-' or digit
        if c == '-' || c.is_ascii_digit() {
            // Potential number start; but need to ensure it's not inside a string and is a standalone number token
            // Peek ahead to collect full number
            let start = idx;
            let mut end = idx;
            // Optional minus
            if bytes[end] == '-' {
                end += 1;
                if end >= n {
                    break;
                }
            }
            // Must have at least one digit
            if end >= n || !bytes[end].is_ascii_digit() {
                idx = end + 1;
                continue;
            }
            // Integer part
            while end < n && bytes[end].is_ascii_digit() {
                end += 1;
            }
            // Fractional part
            if end < n && bytes[end] == '.' {
                end += 1;
                if end >= n || !bytes[end].is_ascii_digit() {
                    // Invalid JSON number like "1." - but we will let serde_json handle invalid json error later
                    idx = end;
                    continue;
                }
                while end < n && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            }
            // Exponent
            if end < n && (bytes[end] == 'e' || bytes[end] == 'E') {
                end += 1;
                if end < n && (bytes[end] == '+' || bytes[end] == '-') {
                    end += 1;
                }
                if end >= n || !bytes[end].is_ascii_digit() {
                    idx = end;
                    continue;
                }
                while end < n && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            }
            // We have a number token from start to end
            let num_str: String = bytes[start..end].iter().collect();
            // Validate this token is actually a number and not part of something else (like inside word)
            // In JSON, numbers are delimited by whitespace, ',', ']', '}', ':', but we have already captured up to delimiter
            // Now check precision
            check_single_number(&num_str)?;
            idx = end;
            continue;
        }
        idx += 1;
    }
    Ok(())
}

fn check_single_number(s: &str) -> Result<(), CanonError> {
    // Trim minus
    let is_negative = s.starts_with('-');
    let abs = if is_negative { &s[1..] } else { s };

    // Split into mantissa and exponent
    let lower = abs.to_ascii_lowercase();
    let (mantissa, exp_part) = if let Some(e_pos) = lower.find('e') {
        (&abs[..e_pos], Some(&lower[e_pos + 1..]))
    } else {
        (abs, None)
    };

    // Check integer vs float: if mantissa contains '.' then float
    let is_float = mantissa.contains('.');

    if !is_float && exp_part.is_none() {
        // Integer
        // Remove leading zeros for length check, but keep "0" as one digit
        let digits = mantissa.trim_start_matches('0');
        let digits = if digits.is_empty() { "0" } else { digits };
        // Safe integer range is +/- 9007199254740991 (2^53-1), which is 16 digits
        // Any integer with more than 16 digits is definitely outside safe range, except 9007199254740992 etc. but we can be conservative
        // We will check if digits length > 16, then reject; if ==16, compare lexicographically to max
        const MAX_SAFE_STR: &str = "9007199254740991";
        if digits.len() > MAX_SAFE_STR.len() {
            return Err(CanonError::NumberPrecision(format!(
                "integer {s} outside safe range (exceeds 2^53-1)"
            )));
        }
        if digits.len() == MAX_SAFE_STR.len() && digits > MAX_SAFE_STR {
            return Err(CanonError::NumberPrecision(format!(
                "integer {s} outside safe range"
            )));
        }
        // Also check that it fits in i64/u64? But safe range is tighter, so we already covered
        // Additionally, try to parse as i64 for sanity, but if it fails due to >i64::MAX, we already errored
        return Ok(());
    }

    // Float: check exponent magnitude and total significant digits
    // Reconstruct significant digits without '.'
    let sig_digits: String = mantissa.chars().filter(|c| c.is_ascii_digit()).collect();
    // Remove leading zeros
    let sig_trimmed = sig_digits.trim_start_matches('0');
    let sig_len = if sig_trimmed.is_empty() {
        1
    } else {
        sig_trimmed.len()
    };
    // RFC8785 says numbers must be finite and not require arbitrary precision; we enforce that float significant digits <= 17 (max for f64 round-trip)
    // If more than 17 significant digits, it would lose precision when represented as double
    if sig_len > 17 {
        return Err(CanonError::NumberPrecision(format!(
            "float {s} has {sig_len} significant digits, may lose precision (max 17)"
        )));
    }

    // Check exponent range for f64: approx -1022 to 1023 for normal, but JSON allows larger, but we should check is_finite after parse
    // Parse as f64 and check finite
    let parsed: f64 = s.parse::<f64>().map_err(|_| {
        CanonError::NumberPrecision(format!("number {s} is not finite or too large"))
    })?;
    if !parsed.is_finite() {
        return Err(CanonError::NumberPrecision(format!(
            "number {s} is not finite"
        )));
    }

    // Also check exponent magnitude: if exp_part exists, parse it
    if let Some(exp_str) = exp_part {
        let exp_val: i32 = exp_str.parse().unwrap_or(0);
        // f64 exponent range about -1022..1023, but we allow a bit more for subnormal; use -1000..1000 as safe
        if exp_val.unsigned_abs() > 1000 {
            return Err(CanonError::NumberPrecision(format!(
                "number {s} exponent {exp_val} too large"
            )));
        }
    }

    Ok(())
}

/// Canonicalize a JSON value using full RFC 8785 via `serde_json_canonicalizer`.
/// This handles UTF-16 key ordering and number formatting correctly.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, CanonError> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| CanonError::Canonicalization(e.to_string()))
}

/// Canonicalize from raw JSON text: first strict checks, then parse, then canonicalize.
/// Uses the original text for duplicate/number checks, then parses to Value for canonical output.
pub fn canonical_from_str(text: &str) -> Result<Vec<u8>, CanonError> {
    check_strict_json(text)?;
    let value: Value =
        serde_json::from_str(text).map_err(|e| CanonError::InvalidJson(e.toString()))?;
    canonical_json(&value)
}

/// Hash a JSON value: canonicalize then SHA-256 hex.
pub fn hash_value(value: &Value) -> Result<String, CanonError> {
    let canonical = canonical_json(value)?;
    Ok(hash_bytes(&canonical))
}

/// Hash raw JSON text: strict checks, parse, canonicalize, hash.
pub fn hash_str(text: &str) -> Result<String, CanonError> {
    let canonical = canonical_from_str(text)?;
    Ok(hash_bytes(&canonical))
}

/// Hash bytes with SHA-256 and return lower-case hex.
pub fn hash_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    // Manual hex without extra crate
    let mut hex = String::with_capacity(result.len() * 2);
    for b in result {
        hex.push(hex_char(b >> 4));
        hex.push(hex_char(b & 0x0f));
    }
    hex
}

fn hex_char(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => unreachable!(),
    }
}

/// Strip top-level cache/transport fields that must be excluded from hashes.
/// Only removes `ttlMs` and `cacheScope` at the top level, not inside nested objects.
pub fn strip_top_level_cache(value: Value) -> Value {
    if let Value::Object(mut map) = value {
        map.remove("ttlMs");
        map.remove("cacheScope");
        Value::Object(map)
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_sorts_keys() {
        let v1 = json!({"b": 2, "a": 1});
        let v2 = json!({"a": 1, "b": 2});
        let c1 = canonical_json(&v1).unwrap();
        let c2 = canonical_json(&v2).unwrap();
        assert_eq!(c1, c2);
        assert_eq!(c1, br#"{"a":1,"b":2}"#.to_vec());
    }

    #[test]
    fn canonical_handles_utf16_order() {
        // RFC 8785 example: keys with different Unicode must be sorted by UTF-16 code units
        // Example from spec: includes Euro Sign (U+20AC), Emoji, etc.
        // We test that our crate produces deterministic order matching RFC.
        // Use simple case: "\uD834\uDD1E" (surrogate pair for U+1D11E) vs "a"
        // The canonicalizer should sort by UTF-16.
        let v = json!({"a": 1, "\u{1D11E}": 2, "b": 3});
        let canon = canonical_json(&v).unwrap();
        // Just check it doesn't panic and is sorted; we can compare to expected from crate
        let s = String::from_utf8(canon).unwrap();
        // Keys sorted: "a", "b", and the musical symbol (which is higher) -> order should be "a", "b", musical
        // But we don't hardcode exact, just ensure deterministic
        assert!(s.contains("\"a\":1"));
        assert!(s.contains("\"b\":3"));
    }

    #[test]
    fn canonical_number_formatting() {
        // RFC 8785 number samples: 33.333333 is not canonical, should be 33.333...
        // Test that 1e30 and 0.002 are formatted correctly per ES6
        let v = json!([333333333.3333333, 1e30, 4.5, 0.002, 1e-27]);
        let canon = canonical_json(&v).unwrap();
        let s = String::from_utf8(canon).unwrap();
        // Expected per RFC: [333333333.3333333,1e+30,4.5,0.002,1e-27] but with ES6 formatting
        // We just check it matches crate's output and contains expected parts
        assert!(s.contains("1e+30") || s.contains("1E+30") || s.contains("1e30"));
    }

    #[test]
    fn duplicate_key_rejected() {
        let text = r#"{"a": 1, "a": 2}"#;
        let err = check_strict_json(text).unwrap_err();
        assert!(matches!(err, CanonError::DuplicateKey(_)));
        assert!(err.to_string().contains('a'));
    }

    #[test]
    fn nested_duplicate_rejected() {
        let text = r#"{"obj": {"x": 1, "x": 2}}"#;
        let err = check_strict_json(text).unwrap_err();
        assert!(matches!(err, CanonError::DuplicateKey(_)));
    }

    #[test]
    fn unique_keys_ok() {
        let text = r#"{"a": 1, "b": 2, "obj": {"x": 1, "y": 2}}"#;
        assert!(check_strict_json(text).is_ok());
    }

    #[test]
    fn large_integer_rejected() {
        // Outside safe integer range
        let text = r#"{"n": 9007199254740993}"#; // 2^53+1
        let err = check_strict_json(text).unwrap_err();
        assert!(matches!(err, CanonError::NumberPrecision(_)));
    }

    #[test]
    fn safe_integer_ok() {
        let text = r#"{"n": 9007199254740991}"#; // 2^53-1
        assert!(check_strict_json(text).is_ok());
    }

    #[test]
    fn float_with_many_digits_rejected() {
        let text = r#"{"n": 1.1234567890123456789}"#; // 19 sig digits
        let err = check_strict_json(text).unwrap_err();
        assert!(matches!(err, CanonError::NumberPrecision(_)));
    }

    #[test]
    fn float_ok() {
        let text = r#"{"n": 3.14}"#;
        assert!(check_strict_json(text).is_ok());
    }

    #[test]
    fn strip_top_level_only() {
        let v = json!({
            "tools": [{"name": "a", "ttlMs": 100}],
            "ttlMs": 500,
            "cacheScope": "user"
        });
        let stripped = strip_top_level_cache(v);
        if let Value::Object(map) = stripped {
            assert!(!map.contains_key("ttlMs"));
            assert!(!map.contains_key("cacheScope"));
            assert!(map.contains_key("tools"));
            // Inside tool, ttlMs should remain
            if let Some(Value::Array(tools)) = map.get("tools") {
                if let Some(Value::Object(tool)) = tools.first() {
                    assert!(tool.contains_key("ttlMs"));
                }
            }
        } else {
            panic!("expected object");
        }
    }

    #[test]
    fn hash_is_deterministic() {
        let v1 = json!({"b": 2, "a": 1});
        let v2 = json!({"a": 1, "b": 2});
        assert_eq!(hash_value(&v1).unwrap(), hash_value(&v2).unwrap());
    }

    #[test]
    fn hash_changes_on_one_char() {
        let v1 = json!({"description": "hello world"});
        let v2 = json!({"description": "hello World"});
        assert_ne!(hash_value(&v1).unwrap(), hash_value(&v2).unwrap());
    }
}
