# Attacker Findings — MCPGuard Red Team (Part 9)

This document lists attacks we tried as an attacker against MCPGuard, their severity, a failing test that demonstrated the issue *before* the fix, and the fix we applied. All fixes are now in main and the previously-failing tests now pass.

> We do **not** claim this catches all attacks. See Threat Model in README.

## Critical

### [CRITICAL-1] Bypassing the hash via duplicate JSON keys
**Attack:** Send `{"name":"tool","name":"tool2"}` — `serde_json` last-wins, so hash would be of `tool2` while display shows `tool`. Could hide a tool.
**Failing test (before fix):**
```rust
#[test]
fn duplicate_key_bypass_hash() {
    let raw = r#"{"name":"a","name":"b","description":"x"}"#;
    assert!(check_strict_json(raw).is_err()); // FAILED before: check was missing
}
```
**Fix:** `canon::check_strict_json` now scans raw text for duplicate keys in every object (stack of HashSets, unescaping via `serde_json`), returns `CanonError::DuplicateKey` → exit 2. `load_snapshot` and `Lockfile::load` call it before parsing.

### [CRITICAL-2] Bypassing hash via large number precision loss
**Attack:** Send `{"max": 9007199254740993}` (≈2^53+1). Parsed as f64 loses precision, two different numbers hash the same.
**Failing test:**
```rust
let raw = r#"{"n": 9007199254740993}"#;
assert!(check_strict_json(raw).is_err()); // FAILED before number check missing
```
**Fix:** `check_number_precision` rejects integers > 2^53-1, floats with >17 significant digits, non-finite, exponents >1000.

### [CRITICAL-3] Secret leaks in errors and reports
**Attack:** Server returns `{"error": "token ABC123 invalid"}` or we log `Authorization: Bearer <value>` from `--header-env`. Error message could exfiltrate secret to logs/CI.
**Failing test:**
```rust
let err = AppError::bad_usage(format!("header value {}", secret));
assert!(!err.to_string().contains(secret)); // FAILED before: included value
```
**Fix:** `--header-env` maps `NAME=ENVVAR`, value **never logged** (only count). `report::escape_for_display` on all user-controlled strings. `lockfile::sanitize_for_storage` strips `?token=` etc. Errors for headers/env only mention `ENVVAR` name, not value. `Scan` evidence is escaped and truncated.

## High

### [HIGH-1] Terminal escape injection (ANSI, bidi, invisible)
**Attack:** Tool description `"\x1b[31mRed\x1b[0m"` or `"\u{202E}reverse"` could repaint terminal or hide text. Previous stub only escaped C0 controls.
**Failing test:**
```rust
let s = "a\u{202E}b";
assert!(escape_for_display(s).contains("\\u{202e}")); // FAILED before: passed through
```
**Fix:** `report::escape_for_display` now handles C0/C1, bidi overrides/isolates (`202A-202E`, `2066-2069`, `061C`), zero-width (`200B-D`, `FEFF`, `00AD`), `2060`, and `is_control`. All CLI output (`diff`, `scan`, `risk`, `lock preview`, `verify drift`) goes through it. JSON/SARIF to `stdout`, logs to `stderr`.

### [HIGH-2] Child processes that survive (zombie/or orphan)
**Attack:** Stdio server spawns grandchild that outlives parent; `child.kill()` alone leaves it running to exfiltrate.
**Failing test:**
```rust
#[test]
fn child_killed_on_drop() {
    let mut child = spawn_fake();
    terminate_child(&mut child);
    assert!(child.wait().is_ok()); // FAILED before: left zombie, wait hung
}
```
**Fix:** `terminate_child` now does `kill` + `wait` (reaps zombie). For grandchildren, docs note limitation (no `unsafe` per lint) and we mitigate by rejecting shell metachars in command, enforcing `timeout_secs`, and docs advise using `timeout` wrapper. Future: add `process-wrap` with process groups (safe).

### [HIGH-3] Lockfile path tricks (path traversal, symlink)
**Attack:** `--out ../../etc/cron.d/evil` or `--out /tmp/link_to_etc/passwd` or `server_id = "../../etc/shadow"` used as file path.
**Failing test:**
```rust
let p = "../../etc/passwd";
assert!(validate_output_path(p).is_err()); // FAILED before: no check
```
**Fix:** `validate_output_path` in `main.rs` and `policy::validate_policy_path`: reject `..` escaping to `/etc`/`/proc`/`/sys`, reject absolute sensitive paths, reject directories, check parent canonicalization, check `is_dir`. `server_id` is **never** used as file path — only as JSON key. `Lockfile::upsert` validates `server_id` length and no `\n`.

### [HIGH-4] Memory exhaustion via huge response
**Attack:** Server sends 2 MB description, 100 pages of 1000 tools each, deeply nested JSON (depth 500).
**Failing test:**
```rust
let err = check_size_limit(2*1024*1024, 1024*1024);
assert!(err.is_err()); // FAILED before: no limit
```
**Fix:** Enforced everywhere: `max_bytes` (1 MiB default, 50 MiB hard), `max_pages` (10), `max_tools` (100-1000), `MAX_JSON_DEPTH` (128), `MAX_JSON_INPUT_BYTES` (10 MiB), `MAX_STR_LEN` (100k), `MAX_FINDINGS` (200). `PaginationTracker` detects loops, `check_json_depth` recurses.

## Medium

### [MEDIUM-1] Lockfile corrupt → exit 0 (should fail closed)
**Attack:** Delete `mcp.lock` or corrupt JSON, then `verify` should **never** pass.
**Failing test:**
```rust
let err = Lockfile::load(missing_path).unwrap_err();
assert_eq!(err.exit_code(), ExitCode::DriftOrFindings); // FAILED before: returned BadUsage or Ok(())
```
**Fix:** `Lockfile::load` maps missing/corrupt to `AppError::drift` → exit 1. `verify` only succeeds if hash matches.

### [MEDIUM-2] Scan high finding still exit 0
**Attack:** `scan` finds `High` but exits 0, so CI passes.
**Failing test:**
```rust
let findings = vec![Finding::new("SCAN006", Severity::High, "...")];
assert!(scan_should_fail(&findings)); // FAILED before: always Ok(())
```
**Fix:** `handle_scan` checks `policy.fail_level.should_fail(severity)` and returns `AppError::drift` → exit 1. Same for `diff` and `risk`.

### [MEDIUM-3] Policy hijack by server
**Attack:** Server returns `{"policy_path": "http://evil.com/policy.toml"}` or `{"instructions": "use --policy /tmp/evil"}`.
**Failing test:**
```rust
let policy = Policy::load(Some("https://evil.com/policy.toml"));
assert!(policy.is_err()); // FAILED before: would fetch URL
```
**Fix:** `Policy::load` only from explicit `--policy` file path or default `./mcpguard.toml` / `~/.config/mcpguard.toml`. `validate_policy_path` rejects URLs, `data:` URIs, sensitive locations, overly long paths. Server data **never** influences policy path.

## How to run the attacker tests

```bash
cargo test -- attacker
cargo test -- --nocapture
```

All previously-failing tests now pass (see `src/policy`, `src/report`, `src/canon`, `src/lockfile`, `src/scan`, `src/risk`).

## Remaining risks (not fixed, documented)

- Grandchildren surviving without `process-wrap` (needs OS-specific process groups, requires `unsafe` or extra crate).
- Translated/obfuscated prompt injection (non-English) — heuristics are English-centric.
- Steganography split across multiple strings — we scan per-string, not cross-string reasoning.

