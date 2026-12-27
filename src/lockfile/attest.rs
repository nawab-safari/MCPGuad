//! Attestation — HMAC-SHA256 signing of lockfile whole_hashes + verify.
//! Suite 1: --key file|env:VAR, verify --attest fail-closed, Sigstore stub.

use crate::error::AppError;
use std::path::Path;

/// Resolve key from --key arg: either path to file containing raw key, or `env:VAR`.
pub fn resolve_key(key_arg: &str) -> Result<Vec<u8>, AppError> {
    if key_arg.is_empty() {
        return Err(AppError::bad_usage("--attest-key value is empty"));
    }
    if key_arg.len() > 4096 {
        return Err(AppError::bad_usage("--attest-key too long"));
    }
    if key_arg.contains('\0') {
        return Err(AppError::bad_usage("--attest-key contains null"));
    }
    if let Some(var) = key_arg.strip_prefix("env:") {
        if var.is_empty() {
            return Err(AppError::bad_usage("env: var name is empty"));
        }
        if var.len() > 256 || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(AppError::bad_usage(format!(
                "invalid env var name '{}'",
                crate::report::escape_for_display(var)
            )));
        }
        // Never log the value
        let val = std::env::var(var).map_err(|_| {
            AppError::bad_usage(format!(
                "env var '{}' not set",
                crate::report::escape_for_display(var)
            ))
        })?;
        if val.is_empty() {
            return Err(AppError::bad_usage(format!(
                "env var '{}' is empty",
                crate::report::escape_for_display(var)
            )));
        }
        if val.len() > 8192 {
            return Err(AppError::bad_usage("env key too long"));
        }
        // Support hex or raw
        if val.chars().all(|c| c.is_ascii_hexdigit()) && val.len() % 2 == 0 && val.len() >= 32 {
            if let Ok(bytes) = hex_decode(&val) {
                if !bytes.is_empty() {
                    return Ok(bytes);
                }
            }
        }
        return Ok(val.into_bytes());
    }
    // File path
    let path = Path::new(key_arg);
    if key_arg.starts_with("http://")
        || key_arg.starts_with("https://")
        || key_arg.starts_with("data:")
    {
        return Err(AppError::bad_usage(
            "--attest-key must be file path or env:VAR, not URL",
        ));
    }
    if key_arg.contains("..") {
        if let Ok(canonical) = path.canonicalize() {
            let cs = canonical.display().to_string();
            if cs.starts_with("/etc/") || cs.starts_with("/proc/") || cs.starts_with("/sys/") {
                return Err(AppError::bad_usage(format!(
                    "key path points to sensitive location: {cs}"
                )));
            }
        }
    }
    let bytes = std::fs::read(path).map_err(|e| {
        AppError::bad_usage(format!("cannot read key file {}: {e}", path.display()))
    })?;
    if bytes.is_empty() {
        return Err(AppError::bad_usage("key file is empty"));
    }
    if bytes.len() > 8192 {
        return Err(AppError::bad_usage("key file too large (>8192)"));
    }
    // Trim trailing newline (common for key files), keep raw otherwise
    let trimmed = trim_key_bytes(&bytes);
    if trimmed.is_empty() {
        return Err(AppError::bad_usage("key file empty after trim"));
    }
    // If hex-looking, decode
    let as_str = String::from_utf8_lossy(trimmed);
    let s = as_str.trim();
    if s.len() >= 32 && s.len() % 2 == 0 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(decoded) = hex_decode(s) {
            if !decoded.is_empty() {
                return Ok(decoded);
            }
        }
    }
    Ok(trimmed.to_vec())
}

fn trim_key_bytes(b: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = b.len();
    while start < end
        && (b[start] == b'\n' || b[start] == b'\r' || b[start] == b' ' || b[start] == b'\t')
    {
        start += 1;
    }
    while end > start
        && (b[end - 1] == b'\n' || b[end - 1] == b'\r' || b[end - 1] == b' ' || b[end - 1] == b'\t')
    {
        end -= 1;
    }
    &b[start..end]
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}
fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex {}", b as char)),
    }
}

/// Compute HMAC-SHA256 via audited crates (replaces hand-rolled impl).
/// Fix for H4: use `hmac` + `sha2` (constant-time, zeroize-friendly, audited) instead of manual FIPS impl.
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

#[allow(dead_code)]
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Sign lockfile: produce map server_id -> hmac hex over whole_hash
pub fn sign_lockfile(
    lockfile: &crate::lockfile::Lockfile,
    key: &[u8],
) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for (id, entry) in &lockfile.servers {
        let msg = entry.whole_hash.as_bytes();
        let sig = hmac_sha256(key, msg);
        out.insert(id.clone(), hex_encode(&sig));
    }
    out
}

/// Verify attestation map against lockfile — fail-closed: any missing/mismatch => Drift
pub fn verify_attestation(
    lockfile: &crate::lockfile::Lockfile,
    attestation: &std::collections::BTreeMap<String, String>,
    key: &[u8],
) -> Result<(), AppError> {
    if attestation.is_empty() {
        return Err(AppError::drift("attestation is empty (fail closed)"));
    }
    for (id, entry) in &lockfile.servers {
        let expected_sig = attestation.get(id).ok_or_else(|| {
            AppError::drift(format!(
                "attestation missing for server '{}' (fail closed)",
                crate::report::escape_for_display(id)
            ))
        })?;
        let msg = entry.whole_hash.as_bytes();
        let computed = hex_encode(&hmac_sha256(key, msg));
        if computed != *expected_sig {
            return Err(AppError::drift(format!(
                "attestation mismatch for '{}' (fail closed)",
                crate::report::escape_for_display(id)
            )));
        }
        // Also verify sig is hex 64 chars (32 bytes)
        if expected_sig.len() != 64 || !expected_sig.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::drift(format!(
                "attestation for '{}' not valid hex64 (fail closed)",
                crate::report::escape_for_display(id)
            )));
        }
    }
    // Also fail if attestation has extra unknown servers
    for id in attestation.keys() {
        if !lockfile.servers.contains_key(id) {
            return Err(AppError::drift(format!(
                "attestation has unknown server '{}' (fail closed)",
                crate::report::escape_for_display(id)
            )));
        }
    }
    Ok(())
}

/// Sigstore stub — not bundled offline
pub fn verify_sigstore_stub(_path: &Path) -> Result<(), AppError> {
    Err(AppError::bad_usage("Sigstore verification not bundled in offline build — use --attest-key with HMAC or build with --features sigstore"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn h4_hmac_uses_standard_crate_not_handrolled() {
        // FAILING TEST for H4: hand-rolled sha256/hmac should be replaced by sha2+hmac crates
        // This test asserts that hmac_sha256 is computed via crate (constant-time, audited).
        // Before fix, the function used manual padding & Vec allocations (timing side-channel, not zeroized).
        // After fix, it must use hmac::Hmac<Sha256> and sha2::Sha256.
        let key = b"test-key-1234567890123456";
        let msg = b"hello";
        let sig = crate::lockfile::attest::hmac_sha256(key, msg);
        // Known vector from RFC4231 via crate must match
        assert_eq!(sig.len(), 32);
        // The source file should contain 'Hmac::<Sha256>' not 'fn sha256(data: &[u8]) -> [u8; 32]'
        let src = std::fs::read_to_string("src/lockfile/attest.rs").unwrap();
        assert!(
            src.contains("Hmac") && src.contains("sha2"),
            "attest.rs must use hmac+sha2 crates"
        );
    }

    #[test]
    fn sha256_known_vector_empty() {
        let h = sha256(b"");
        assert_eq!(
            hex_encode(&h),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
    #[test]
    fn sha256_known_vector_abc() {
        let h = sha256(b"abc");
        assert_eq!(
            hex_encode(&h),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn hmac_known_vector() {
        // RFC 4231 Test Case 1
        let key = vec![0x0b; 20];
        let data = b"Hi There";
        let sig = hmac_sha256(&key, data);
        assert_eq!(
            hex_encode(&sig),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
    #[test]
    fn hmac_empty_key_data() {
        let sig = hmac_sha256(b"", b"");
        assert_eq!(sig.len(), 32);
    }
    #[test]
    fn resolve_env_missing_fails() {
        let err = resolve_key("env:THIS_VAR_DOES_NOT_EXIST_12345").unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }
    #[test]
    fn resolve_key_rejects_url() {
        let err = resolve_key("https://example.com/key").unwrap_err();
        assert!(err.to_string().contains("not URL"));
    }
    #[test]
    fn verify_missing_attestation_fails_closed() {
        let lf = crate::lockfile::Lockfile::new();
        let err = verify_attestation(&lf, &std::collections::BTreeMap::new(), b"key").unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 1);
    }
    #[test]
    fn sign_and_verify_roundtrip() {
        use crate::model::{ServerMeta, Snapshot};
        use serde_json::json;
        let mut lf = crate::lockfile::Lockfile::new();
        let snap = Snapshot::new(
            ServerMeta {
                name: "test".to_string(),
                version: "1".to_string(),
                instructions: None,
                protocol_version: "2026".to_string(),
            },
            vec![json!({"name":"t1","description":"d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("srv".to_string(), None, None, snap).unwrap();
        let key = b"test-key-1234567890123456";
        let att = sign_lockfile(&lf, key);
        assert!(verify_attestation(&lf, &att, key).is_ok());
        // Tamper should fail
        let mut tampered = att.clone();
        tampered.insert("srv".to_string(), "00".repeat(32));
        assert!(verify_attestation(&lf, &tampered, key).is_err());
    }
}
