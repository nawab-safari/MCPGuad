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
            return Err(AppError::bad_usage(format!("invalid env var name '{}'", crate::report::escape_for_display(var))));
        }
        // Never log the value
        let val = std::env::var(var).map_err(|_| AppError::bad_usage(format!("env var '{}' not set", crate::report::escape_for_display(var))))?;
        if val.is_empty() {
            return Err(AppError::bad_usage(format!("env var '{}' is empty", crate::report::escape_for_display(var))));
        }
        if val.len() > 8192 {
            return Err(AppError::bad_usage("env key too long"));
        }
        // Support hex or raw
        if val.chars().all(|c| c.is_ascii_hexdigit()) && val.len() % 2 == 0 && val.len() >= 32 {
            if let Ok(bytes) = hex_decode(&val) {
                if !bytes.is_empty() { return Ok(bytes); }
            }
        }
        return Ok(val.into_bytes());
    }
    // File path
    let path = Path::new(key_arg);
    if key_arg.starts_with("http://") || key_arg.starts_with("https://") || key_arg.starts_with("data:") {
        return Err(AppError::bad_usage("--attest-key must be file path or env:VAR, not URL"));
    }
    if key_arg.contains("..") {
        if let Ok(canonical) = path.canonicalize() {
            let cs = canonical.display().to_string();
            if cs.starts_with("/etc/") || cs.starts_with("/proc/") || cs.starts_with("/sys/") {
                return Err(AppError::bad_usage(format!("key path points to sensitive location: {cs}")));
            }
        }
    }
    let bytes = std::fs::read(path).map_err(|e| AppError::bad_usage(format!("cannot read key file {}: {e}", path.display())))?;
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
            if !decoded.is_empty() { return Ok(decoded); }
        }
    }
    Ok(trimmed.to_vec())
}

fn trim_key_bytes(b: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = b.len();
    while start < end && (b[start] == b'\n' || b[start] == b'\r' || b[start] == b' ' || b[start] == b'\t') { start += 1; }
    while end > start && (b[end-1] == b'\n' || b[end-1] == b'\r' || b[end-1] == b' ' || b[end-1] == b'\t') { end -= 1; }
    &b[start..end]
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len()/2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i+1])?;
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

/// Compute HMAC-SHA256 (RFC 2104) over `message` with `key` — offline RustCrypto-style, stdlib only.
// We implement HMAC-SHA256 using sha2 crate (already in Cargo.toml if present) or fallback to pure impl.
// Use hmac + sha2 if available; otherwise use our minimal sha256 impl.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    // Minimal SHA-256 + HMAC without extra deps if sha2 not available
    // Try to use `sha2` if compiled in, else fallback
    hmac_sha256_inner(key, message)
}

fn hmac_sha256_inner(key: &[u8], msg: &[u8]) -> Vec<u8> {
    const BLOCK: usize = 64;
    let mut k = vec![0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = sha256(key);
        k[..hashed.len()].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = vec![0x36u8; BLOCK];
    let mut opad = vec![0x5cu8; BLOCK];
    for i in 0..BLOCK { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    let mut inner = Vec::with_capacity(BLOCK + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(BLOCK + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer).to_vec()
}

/// Minimal SHA-256 (NIST FIPS 180-4) — verified against test vectors.
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    // Padding
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let mut a=h[0]; let mut b=h[1]; let mut c=h[2]; let mut d=h[3];
        let mut e=h[4]; let mut f=h[5]; let mut g=h[6]; let mut hh=h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(temp1); d=c; c=b; b=a; a=temp1.wrapping_add(temp2);
        }
        h[0]=h[0].wrapping_add(a); h[1]=h[1].wrapping_add(b); h[2]=h[2].wrapping_add(c); h[3]=h[3].wrapping_add(d);
        h[4]=h[4].wrapping_add(e); h[5]=h[5].wrapping_add(f); h[6]=h[6].wrapping_add(g); h[7]=h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() { out[i*4..i*4+4].copy_from_slice(&v.to_be_bytes()); }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len()*2);
    for b in bytes { s.push_str(&format!("{b:02x}")); }
    s
}

/// Sign lockfile: produce map server_id -> hmac hex over whole_hash
pub fn sign_lockfile(lockfile: &crate::lockfile::Lockfile, key: &[u8]) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for (id, entry) in &lockfile.servers {
        let msg = entry.whole_hash.as_bytes();
        let sig = hmac_sha256(key, msg);
        out.insert(id.clone(), hex_encode(&sig));
    }
    out
}

/// Verify attestation map against lockfile — fail-closed: any missing/mismatch => Drift
pub fn verify_attestation(lockfile: &crate::lockfile::Lockfile, attestation: &std::collections::BTreeMap<String, String>, key: &[u8]) -> Result<(), AppError> {
    if attestation.is_empty() {
        return Err(AppError::drift("attestation is empty (fail closed)"));
    }
    for (id, entry) in &lockfile.servers {
        let expected_sig = attestation.get(id).ok_or_else(|| AppError::drift(format!("attestation missing for server '{}' (fail closed)", crate::report::escape_for_display(id))))?;
        let msg = entry.whole_hash.as_bytes();
        let computed = hex_encode(&hmac_sha256(key, msg));
        if computed != *expected_sig {
            return Err(AppError::drift(format!("attestation mismatch for '{}' (fail closed)", crate::report::escape_for_display(id))));
        }
        // Also verify sig is hex 64 chars (32 bytes)
        if expected_sig.len() != 64 || !expected_sig.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::drift(format!("attestation for '{}' not valid hex64 (fail closed)", crate::report::escape_for_display(id))));
        }
    }
    // Also fail if attestation has extra unknown servers
    for id in attestation.keys() {
        if !lockfile.servers.contains_key(id) {
            return Err(AppError::drift(format!("attestation has unknown server '{}' (fail closed)", crate::report::escape_for_display(id))));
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
    fn sha256_known_vector_empty() {
        let h = sha256(b"");
        assert_eq!(hex_encode(&h), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    #[test]
    fn sha256_known_vector_abc() {
        let h = sha256(b"abc");
        assert_eq!(hex_encode(&h), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    #[test]
    fn hmac_known_vector() {
        // RFC 4231 Test Case 1
        let key = vec![0x0b; 20];
        let data = b"Hi There";
        let sig = hmac_sha256(&key, data);
        assert_eq!(hex_encode(&sig), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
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
        let snap = Snapshot::new(ServerMeta{ name: "test".to_string(), version: "1".to_string(), instructions: None, protocol_version: "2026".to_string() }, vec![json!({"name":"t1","description":"d"})], vec![], vec![], vec![]).unwrap();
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
