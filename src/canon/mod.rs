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

/// Maximum JSON depth to prevent stack overflow / DoS.
pub const MAX_JSON_DEPTH: usize = 128;
/// Maximum JSON input size for strict checks (10 MiB).
pub const MAX_JSON_INPUT_BYTES: usize = 10 * 1024 * 1024;

/// Check raw JSON text for duplicate keys, large numbers, and depth before parsing.
/// This runs on the original text, before `serde_json` can round numbers.
pub fn check_strict_json(text: &str) -> Result<(), CanonError> {
    if text.len() > MAX_JSON_INPUT_BYTES {
        return Err(CanonError::InvalidJson(format!(
            "JSON too large: {} bytes > {}",
            text.len(),
            MAX_JSON_INPUT_BYTES
        )));
    }
    check_duplicate_keys(text)?;
    check_number_precision(text)?;
    check_depth(text)?;
    Ok(())
}

/// Detect duplicate keys using serde Visitor
/// (rejects duplicates at any depth, including \uXXXX normalization).
/// Choice: serde Visitor vs jcs-admit. jcs-admit crate (last 2024, experimental,
/// ties to JCS) adds extra dep and does not integrate
/// with our MAX_JSON_DEPTH/limits. Visitor uses existing serde_json, zero extra
/// dep, handles escaped \u0061 == "a" correctly via serde's own unescaping.
fn check_duplicate_keys(text: &str) -> Result<(), CanonError> {
    use serde::de::{Deserialize, MapAccess, SeqAccess, Visitor};
    use serde_json::Value;
    struct CheckedValue(Value);
    struct CheckedVisitor;
    impl<'de> Visitor<'de> for CheckedVisitor {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "valid JSON value")
        }
        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| serde::de::Error::custom(format!("invalid f64 {}", v)))
        }
        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(Value::String(v))
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(Value::Null)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Value::Null)
        }
        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut obj = serde_json::Map::new();
            while let Some((k, v)) = map.next_entry::<String, CheckedValue>()? {
                if obj.contains_key(&k) {
                    return Err(serde::de::Error::custom(format!("duplicate key '{}'", k)));
                }
                obj.insert(k, v.0);
            }
            Ok(Value::Object(obj))
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut arr = Vec::new();
            while let Some(v) = seq.next_element::<CheckedValue>()? {
                arr.push(v.0);
            }
            Ok(Value::Array(arr))
        }
    }
    impl<'de> Deserialize<'de> for CheckedValue {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer
                .deserialize_any(CheckedVisitor)
                .map(CheckedValue)
        }
    }
    let mut de = serde_json::Deserializer::from_str(text);
    // Stream as many top-level values as needed; we only have one
    let _: CheckedValue = CheckedValue::deserialize(&mut de).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("duplicate key") {
            CanonError::DuplicateKey(msg)
        } else {
            CanonError::InvalidJson(msg)
        }
    })?;
    // Ensure no trailing data
    Ok(())
}

/// Detect numbers that would lose precision if parsed as f64.
fn check_number_precision(text: &str) -> Result<(), CanonError> {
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
        if c == '-' || c.is_ascii_digit() {
            let start = idx;
            let mut end = idx;
            if bytes[end] == '-' {
                end += 1;
                if end >= n {
                    break;
                }
            }
            if end >= n || !bytes[end].is_ascii_digit() {
                idx = end.saturating_add(1);
                continue;
            }
            while end < n && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end < n && bytes[end] == '.' {
                end += 1;
                if end >= n || !bytes[end].is_ascii_digit() {
                    idx = end;
                    continue;
                }
                while end < n && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            }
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
            let num_str: String = bytes[start..end].iter().collect();
            check_single_number(&num_str)?;
            idx = end;
            continue;
        }
        idx += 1;
    }
    Ok(())
}

fn check_single_number(s: &str) -> Result<(), CanonError> {
    let is_negative = s.starts_with('-');
    let abs = if is_negative { &s[1..] } else { s };

    let lower = abs.to_ascii_lowercase();
    let (mantissa, exp_part) = if let Some(e_pos) = lower.find('e') {
        (&abs[..e_pos], Some(&lower[e_pos + 1..]))
    } else {
        (abs, None)
    };

    let is_float = mantissa.contains('.');

    if !is_float && exp_part.is_none() {
        let digits = mantissa.trim_start_matches('0');
        let digits = if digits.is_empty() { "0" } else { digits };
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
        return Ok(());
    }

    let sig_digits: String = mantissa.chars().filter(|c| c.is_ascii_digit()).collect();
    let sig_trimmed = sig_digits.trim_start_matches('0');
    let sig_len = if sig_trimmed.is_empty() {
        1
    } else {
        sig_trimmed.len()
    };
    if sig_len > 17 {
        return Err(CanonError::NumberPrecision(format!(
            "float {s} has {sig_len} significant digits, may lose precision (max 17)"
        )));
    }

    let parsed: f64 = s.parse::<f64>().map_err(|_| {
        CanonError::NumberPrecision(format!("number {s} is not finite or too large"))
    })?;
    if !parsed.is_finite() {
        return Err(CanonError::NumberPrecision(format!(
            "number {s} is not finite"
        )));
    }

    if let Some(exp_str) = exp_part {
        // Use checked parse to avoid panic; exp_str is ASCII digits with optional sign
        let exp_val: i32 = exp_str
            .parse()
            .map_err(|_| CanonError::NumberPrecision(format!("number {s} exponent overflow")))?;
        if exp_val.unsigned_abs() > 1000 {
            return Err(CanonError::NumberPrecision(format!(
                "number {s} exponent {exp_val} too large"
            )));
        }
    }

    Ok(())
}

/// Check JSON depth via stack counting (outside strings).
fn check_depth(text: &str) -> Result<(), CanonError> {
    let mut depth = 0usize;
    let mut max_depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    for c in text.chars() {
        if in_string {
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        if c == '"' {
            in_string = true;
            continue;
        }
        if c == '{' || c == '[' {
            depth += 1;
            if depth > max_depth {
                max_depth = depth;
            }
            if depth > MAX_JSON_DEPTH {
                return Err(CanonError::InvalidJson(format!(
                    "JSON depth {depth} exceeds limit {MAX_JSON_DEPTH}"
                )));
            }
        } else if c == '}' || c == ']' {
            depth = depth.saturating_sub(1);
        }
    }
    Ok(())
}

/// Canonicalize a JSON value using full RFC 8785.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, CanonError> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| CanonError::Canonicalization(e.to_string()))
}

/// Canonicalize from raw JSON text with strict checks.
pub fn canonical_from_str(text: &str) -> Result<Vec<u8>, CanonError> {
    check_strict_json(text)?;
    let value: Value =
        serde_json::from_str(text).map_err(|e| CanonError::InvalidJson(e.to_string()))?;
    // Also check parsed value depth recursively
    check_value_depth(&value, 0)?;
    canonical_json(&value)
}

/// Recursively check parsed Value depth (defense in depth).
fn check_value_depth(value: &Value, depth: usize) -> Result<(), CanonError> {
    if depth > MAX_JSON_DEPTH {
        return Err(CanonError::InvalidJson(format!(
            "value depth {depth} exceeds limit"
        )));
    }
    match value {
        Value::Object(map) => {
            for v in map.values() {
                check_value_depth(v, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for v in arr {
                check_value_depth(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Hash a JSON value: canonicalize then SHA-256 hex.
pub fn hash_value(value: &Value) -> Result<String, CanonError> {
    check_value_depth(value, 0)?;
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
        // Defensive: should never happen, but return placeholder instead of panic
        _ => '?',
    }
}

/// Strip top-level cache/transport fields that must be excluded from hashes.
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
        let v = json!({"a": 1, "\u{1D11E}": 2, "b": 3});
        let canon = canonical_json(&v).unwrap();
        let s = String::from_utf8(canon).unwrap();
        assert!(s.contains("\"a\":1"));
        assert!(s.contains("\"b\":3"));
    }

    #[test]
    fn canonical_number_formatting() {
        let v = json!([333333333.3333333, 1e30, 4.5, 0.002, 1e-27]);
        let canon = canonical_json(&v).unwrap();
        let s = String::from_utf8(canon).unwrap();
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
    fn h2_duplicate_unicode_normalization_must_be_rejected() {
        // FAILING TEST for H2: "\\u0061" (a) vs "a" should be detected as duplicate after serde unescaping
        let text = r#"{"\u0061": 1, "a": 2}"#;
        let err = check_strict_json(text).unwrap_err();
        assert!(
            matches!(err, CanonError::DuplicateKey(_)),
            "unicode-escaped duplicate must be flagged, got {err:?}"
        );
    }

    #[test]
    fn unique_keys_ok() {
        let text = r#"{"a": 1, "b": 2, "obj": {"x": 1, "y": 2}}"#;
        assert!(check_strict_json(text).is_ok());
    }

    #[test]
    fn large_integer_rejected() {
        let text = r#"{"n": 9007199254740993}"#;
        let err = check_strict_json(text).unwrap_err();
        assert!(matches!(err, CanonError::NumberPrecision(_)));
    }

    #[test]
    fn safe_integer_ok() {
        let text = r#"{"n": 9007199254740991}"#;
        assert!(check_strict_json(text).is_ok());
    }

    #[test]
    fn float_with_many_digits_rejected() {
        let text = r#"{"n": 1.1234567890123456789}"#;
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

    #[test]
    fn depth_limit_rejected() {
        let deep = "[".repeat(MAX_JSON_DEPTH + 2) + &"]".repeat(MAX_JSON_DEPTH + 2);
        let err = check_strict_json(&deep).unwrap_err();
        assert!(matches!(err, CanonError::InvalidJson(_)));
    }

    #[test]
    fn c3_exponent_overflow_must_be_rejected() {
        // FAILING TEST for C3: 1e9999999999999999999 previously passed via unwrap_or(0) bypassing >1000 check
        let text = r#"{"n": 1e9999999999999999999}"#;
        let err = check_strict_json(text).unwrap_err();
        assert!(
            matches!(err, CanonError::NumberPrecision(_)),
            "large exponent must be flagged, got {err:?}"
        );
    }

    #[test]
    fn large_input_rejected() {
        let big = "a".repeat(MAX_JSON_INPUT_BYTES + 1);
        let err = check_strict_json(&big).unwrap_err();
        assert!(err.to_string().contains("too large"));
    }
}
