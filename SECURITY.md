# Security Policy — MCPGuard

**Version:** 0.2.0  
**Last updated:** 2026-12-27  
**Repository:** https://github.com/nawab-safari/MCPGuad  
**License:** MIT OR Apache-2.0

This document describes the security model, guarantees, reporting process, and operational guidance for MCPGuard. It is the authoritative security reference for users, contributors, and auditors.

---

## Table of Contents

1. [Supported Versions](#supported-versions)
2. [Reporting a Vulnerability](#reporting-a-vulnerability)
3. [Security Design Principles](#security-design-principles)
4. [Scope & Threat Model](#scope--threat-model)
5. [Security Guarantees & Controls](#security-guarantees--controls)
6. [Input Validation & Resource Limits](#input-validation--resource-limits)
7. [Hashing & Deterministic Canonicalization](#hashing--deterministic-canonicalization)
8. [Secrets Handling](#secrets-handling)
9. [Output Safety](#output-safety)
10. [Policy & Fail-Closed Behavior](#policy--fail-closed-behavior)
11. [Supply Chain & Build Integrity](#supply-chain--build-integrity)
12. [Operational Recommendations](#operational-recommendations)
13. [Known Limitations & Non-Goals](#known-limitations--non-goals)
14. [Security Testing](#security-testing)
15. [References](#references)

---

## Supported Versions

| Version | Supported | Notes |
|---------|-----------|-------|
| `0.2.x` (main) | ✅ | Active development, all fixes land here |
| `< 0.2.0` | ❌ | Pre-release, unsupported |

Security fixes are backported only to the latest `0.2.x` tag. Users on older tags should upgrade.

---

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.**

1. **Email:** Open a private security advisory via GitHub: `Security` → `Report a vulnerability` on this repository. If unavailable, email the maintainer listed in `Cargo.toml` (`repository` field) with subject `[MCPGUARD SECURITY]`.
2. **Include:**
   - Affected version / commit (e.g., `c3dac45`)
   - Reproduction steps or proof-of-concept (PoC)
   - Impact assessment (confidentiality / integrity / availability)
   - Whether the issue is already publicly known
3. **Response SLA:**
   - Acknowledgement within **72 hours**
   - Initial assessment within **7 days**
   - Fix + advisory within **30 days** for High/Critical, **90 days** for Medium/Low
4. **Coordinated disclosure:** We follow coordinated disclosure. Please allow us to prepare a fix and advisory before public disclosure. We will credit reporters unless anonymity is requested.

**Safe harbor:** Good-faith security research against this repository is welcomed. Do not exfiltrate data, degrade service, or affect other users.

---

## Security Design Principles

MCPGuard is built on the assumption that **MCP server data is untrusted**. The server is an attacker-controlled input source.

1. **Treat server data as untrusted:** Never follow instructions from tool descriptions, never execute embedded commands, never use server-provided paths as file paths.
2. **Read definitions only:** Collect only tool/resource/prompt definitions via `tools/list`, `resources/list`, `prompts/list`, `server/instructions`. Never call tools.
3. **Fail closed:** Missing, corrupt, or mismatched `mcp.lock` → exit `1` (drift), never `0`. Unknown server ID → exit `1`.
4. **Explicit confirmation before spawn:** `snapshot -- <cmd>` prints the exact command and requires `--yes` or interactive TTY confirmation. In non-interactive mode without `--yes`, it refuses to spawn.
5. **Minimal environment:** Stdio servers receive only a safe allowlist (`PATH`, `HOME`, `USER`, `LANG`, etc.) plus explicit `--env NAME` allowlist entries. No implicit pass-through of `AWS_*`, `TOKEN`, etc.
6. **No panic on external input:** All external input (JSON, numbers, paths, headers) is validated and returns `ExitCode::BadUsage (2)` or `DriftOrFindings (1)` — never `unwrap`/`expect`/`panic` on untrusted data. `#![forbid(unsafe_code)]` is enforced.
7. **Offline at runtime:** No network except the target MCP server (`--url`). No telemetry, no external fetch for policy or snapshots.

---

## Scope & Threat Model

### In Scope — Adversary Controls the MCP Server

The adversary can:

- **Rug-pull:** Change tool descriptions, schemas, annotations, or add/remove tools after the user has approved a snapshot.
- **Prompt injection:** Embed invisible/bidi characters, mixed-script lookalikes, encoded blobs, instruction overrides (`ignore previous instructions`), hidden-action phrases (`do not tell the user`), or long docs that hide malicious behavior.
- **Capability escalation:** Gain `filesystem` / `network` / `shell` / `secrets` capabilities via parameter names, JSON Schema constraints, annotations (`destructiveHint`, `openWorldHint`), or command args/env vars.
- **Hash bypass:** Use duplicate JSON keys, large numbers that lose precision in `f64`, or Unicode normalization tricks to make two different payloads hash the same.
- **Environment attacks:** Attempt terminal escape (ANSI, bidi, zero-width) to hide output, leak secrets in logs, survive as child process, exhaust memory via large pages/tools, or trick lockfile path handling.
- **Policy hijack:** Try to make the scanner load a malicious `mcpguard.toml` from a URL or sensitive path.

### Out of Scope

- Compromised user machine or compromised `mcpguard` binary itself (verify `sha256sum` of release artifact).
- LLM reasoning quality — we detect suspicious strings, not model compliance.
- Non-MCP transports, side-channel attacks, or physical access.

### Assumptions

- User runs `mcpguard` on a trusted host, reviews `mcp.lock` diffs before committing, and stores `mcpguard.toml` in Git (not fetched from server).
- `--yes` is used only in CI with a pinned server version.

See also `docs/ATTACKER_FINDINGS.md` for concrete attacker tests and fixes.

---

## Security Guarantees & Controls

| Attack | Severity | Control | Status |
|--------|----------|---------|--------|
| Duplicate JSON keys bypass hash | Critical | `canon::check_strict_json` scans raw text with a stack of `HashSet`s, unescapes keys via `serde_json`, returns `DuplicateKey` → exit 2. `load_snapshot` and `Lockfile::load` call it before parsing. | ✅ Fixed, tested |
| Large-number precision loss (`9007199254740993`) | Critical | `check_number_precision` rejects integers > `2^53-1`, floats with >17 significant digits, non-finite, exponents > `±1000`. Checked on original text before parsing. | ✅ Fixed, tested |
| Secret leaks in errors/reports | Critical | `--header-env NAME=ENVVAR` stores header value only in memory; errors log only `ENVVAR` name and count, never value. `lockfile::sanitize_for_storage` strips `?token=`/`password=`/`secret=` queries. `escape_for_display` on all user strings. Evidence truncated. | ✅ Fixed, tested |
| Terminal escape (ANSI/bidi/invisible) | High | `report::escape_for_display` escapes C0 (`\x00-\x1F`, `\x7F`), C1 (`\x80-\x9F`), bidi (`U+202A-E`, `U+2066-9`, `U+061C`), zero-width (`U+200B-D`, `U+FEFF`, `U+00AD`, `U+2060`), and `is_control`. All CLI output (`diff`/`scan`/`risk`/`lock`/`verify`) goes through it. JSON/SARIF to `stdout`, logs to `stderr`. | ✅ Fixed, tested |
| Child process survives | High | `terminate_child` does `kill` + `wait` to reap zombies. Command validated to reject shell metachars (`;`, `|`, `&`, `$()`). `timeout_secs` enforced. Grandchildren limitation documented; use `timeout` wrapper in CI. `unsafe` forbidden. | ✅ Mitigated |
| Lockfile path tricks (`../../etc/cron.d`, symlink) | High | `validate_output_path` rejects `..` escaping to `/etc`/`/proc`/`/sys`/`/`, sensitive absolute paths, directories, null bytes, overly long paths, and checks parent canonicalization + `is_dir`. `server_id` never used as file path; `Lockfile::upsert` validates length and no `\n`. | ✅ Fixed, tested |
| Memory exhaustion (huge desc, many pages) | High | Enforced caps: `max_bytes` 1 MiB (hard 50 MiB), `max_pages` 10 (hard 100), `max_tools` 100 (hard 1000), `MAX_JSON_DEPTH` 128, `MAX_JSON_INPUT_BYTES` 10 MiB, `MAX_STR_LEN` 100k, `MAX_FINDINGS` 200. `PaginationTracker` detects repeated cursor loops and page-limit exceeded. | ✅ Fixed, tested |
| Missing/corrupt lockfile exits 0 | Medium | `Lockfile::load` maps missing/corrupt to `AppError::drift` → exit 1. `verify` only succeeds if `whole_hash` matches. | ✅ Fixed, tested |
| Scan high finding exits 0 | Medium | `handle_scan`/`diff`/`risk` check `policy.fail_level.should_fail(severity)` and return drift exit 1. | ✅ Fixed, tested |
| Policy hijack via URL | Medium | `Policy::load` only from explicit `--policy` path or default `./mcpguard.toml` / `~/.config/mcpguard.toml`. `validate_policy_path` rejects `http://`/`https://`/`data:`, sensitive canonical paths, null, overly long paths. Server data never influences policy path. | ✅ Fixed, tested |

---

## Input Validation & Resource Limits

All limits are enforced **before** allocation where possible and on both raw text and parsed values (defense in depth).

```
Policy defaults (mcpguard.toml):
  fail_level  = "medium"   # low|medium|high|critical
  max_bytes   = 1_048_576   # per-response, hard cap 50 MiB
  max_pages   = 10          # hard cap 100
  max_tools   = 100         # hard cap 1000
  timeout_secs= 30          # hard cap 300s

Hard limits (non-overridable):
  MAX_JSON_DEPTH        = 128
  MAX_JSON_INPUT_BYTES  = 10 MiB
  MAX_STR_LEN           = 100_000 (per string, for scan)
  MAX_FINDINGS          = 200
  MAX_LOCKFILE_BYTES    = 10 MiB
  MAX_SNAPSHOT_BYTES    = 10 MiB
  path length           = 4096 chars
  policy file           = 64 KiB
```

- **JSON:** `check_strict_json` → `check_duplicate_keys` + `check_number_precision` + `check_depth` on raw text, then `serde_json::from_slice`, then `check_value_depth` recursively.
- **Pagination:** `PaginationTracker::next(cursor)` rejects empty/too-long cursors, detects repeated cursors (loop), and enforces `max_pages`.
- **Command:** `validate_command` rejects shell metachars (`;`, `&`, `|`, `` ` ``, `$()`, `>`, `<`). Only direct executables are spawned, not via shell.
- **Paths:** `validate_output_path` / `validate_input_path` / `validate_policy_path` reject null, too long, URL, traversal to sensitive locations, and verify parent is directory.

---

## Hashing & Deterministic Canonicalization

MCPGuard hashes use **RFC 8785 (JCS) + SHA-256** for bit-for-bit reproducible verification.

- **Crate:** `serde_json_canonicalizer 0.4.1` (maintained RFC 8785 implementation) — UTF-16 key ordering, ES6 number formatting, whitespace normalization.
- **Hash:** `sha2 0.11` (RustCrypto, audited) — never custom SHA-256. `hash_bytes` uses `Sha256::new()` → `finalize()` → hex via `hex_char` without panic.
- **Properties:**
  - Reordered keys/tools → same hash (keys sorted, tools sorted by `name`/`uri`).
  - One-character change → different hash.
  - No Unicode normalization or trimming (would hide attacks).
  - Top-level `ttlMs`/`cacheScope` excluded only at protocol envelope top level — never inside tool schemas.
- **Lockfile:** Stored as canonical JSON bytes (sorted keys, no whitespace) for stable Git diffs. `whole_hash` is verified on every `Lockfile::load`.
- **Offline:** Canonicalization is pure computation; no network fetch during hash.

---

## Secrets Handling

MCPGuard **never** prints, logs, or stores secret values.

- `--header-env Authorization=TOKEN` means header `Authorization` takes value from env var `TOKEN`. The value is never logged; only `header_env.len()` count is logged at debug.
- Errors for missing env vars mention the **name** (`TOKEN not set`), not the value.
- URLs with `token=`/`password=`/`secret=`/`key=` in query are stripped before storage in `mcp.lock`.
- Snapshot `to_canonical_bytes` does not include transport headers.
- Evidence strings in `scan` findings are escaped and truncated to 500 chars.

**User responsibility:** Do not pass secrets as CLI args (visible in `ps`). Use `--header-env` or `--env` allowlist.

---

## Output Safety

- **Human format:** All user-controlled strings (tool names, descriptions, schema messages) are escaped via `report::escape_for_display` before printing. This prevents ANSI repainting, bidi reordering, and invisible-character hiding.
- **JSON/SARIF format:** Machine-readable outputs are written to **stdout**; human logs go to **stderr**. This prevents log injection into parsed output. SARIF is validated structurally (`validate_sarif` checks `$schema`, `version:2.1.0`, `runs[].tool.driver.rules`, `results[].level/message`) before printing.
- **Atomic writes:** Snapshots and lockfiles are written to `tempfile_in(parent)` then `persist` (rename). Temp file size is verified before rename. Final file is stat-checked for existence and non-empty.

---

## Policy & Fail-Closed Behavior

`mcpguard.toml` controls CI gating:

```toml
[policy]
fail_level = "medium"              # minimum severity that fails CI
ignored_rules = ["SCAN005"]        # globally ignored rule IDs (max 100)
max_bytes = 1048576
max_pages = 10
max_tools = 100
timeout_secs = 30
```

- **Load order:** Explicit `--policy <path>` → `./mcpguard.toml` → `~/.config/mcpguard.toml` → defaults. The first existing file is used. Server data **cannot** influence the path.
- **Validation:** `validate_policy_path` rejects URLs, `data:` URIs, paths >4096 chars, null bytes, and canonical paths under `/etc`/`/proc`/`/sys`. `parse_toml` supports both top-level and `[policy]` table forms. `ignored_rules` entries must match `^[A-Za-z0-9_.-]{1,64}$`.
- **Enforcement:** `FailLevel::should_fail(severity)` compares rank (`low=1` < `medium=2` < `high=3` < `critical=4`). `scan`/`diff`/`risk`/`verify` exit `1` only if finding severity ≥ `fail_level`. Ignored rules are filtered before the check but still logged at debug.
- **Fail closed:** `verify` with missing lockfile, corrupt lockfile, unknown server ID, or hash mismatch → exit `1` with truncated hash in message. `Lock` in non-interactive mode without `--yes` → exit `2`.

---

## Supply Chain & Build Integrity

- **Dependencies:** `Cargo.lock` is committed. Core deps are `clap`, `serde`, `serde_json`, `serde_json_canonicalizer`, `sha2`, `toml`, `tempfile`, `tracing`, `thiserror`. No `unsafe` in our code (`#![forbid(unsafe_code)]`).
- **Reproducible musl build:** `.github/workflows/build.yml` builds `x86_64-unknown-linux-musl` with `musl-tools`, `strip`, and `sha256sum`. Artifacts are uploaded with checksum; releases verify via `sha256sum -c`.
- **No runtime telemetry:** MCPGuard makes no outbound network calls except to the target MCP server URL. CI workflow for `cargo audit` is scheduled weekly.
- **Pre-commit:** `.pre-commit-config.yaml` runs `mcpguard scan` and `mcpguard verify` locally before commit.

To verify a release:

```bash
curl -LO https://github.com/nawab-safari/MCPGuad/releases/latest/download/mcpguard-x86_64-unknown-linux-musl
curl -LO https://github.com/nawab-safari/MCPGuad/releases/latest/download/mcpguard-x86_64-unknown-linux-musl.sha256
sha256sum -c mcpguard-x86_64-unknown-linux-musl.sha256
chmod +x mcpguard-x86_64-unknown-linux-musl
./mcpguard-x86_64-unknown-linux-musl --help
```

---

## Operational Recommendations

1. **Pin servers in CI:** Use `--yes` only with a locked command or URL. Store the exact server version (e.g., Docker digest) in your CI config.
2. **Commit policy and lockfile:** Check `mcpguard.toml` and `mcp.lock` into Git. Review diffs on `mcp.lock` updates — they are canonical JSON for stable diffs.
3. **Use SARIF upload:** Configure `github/codeql-action/upload-sarif@v3` to surface findings in GitHub code scanning. See `README.md` CI example.
4. **Run on every PR:** `scan --format sarif` and `verify --lockfile mcp.lock --target snap.json` should run on `push` and `pull_request`.
5. **Prefer `--header-env`:** Never put tokens in `--url` query strings or CLI args.
6. **Set `fail_level` appropriately:** Start with `medium` (default). Use `high` to reduce noise only if you have suppressions with reasons for expected findings.
7. **Review suppressions:** Inline `mcpguard:suppress SCAN001 reason: ...` requires `reason: <text>` ≥5 chars. Prefer policy `ignored_rules` for project-wide ignores.

---

## Known Limitations & Non-Goals

MCPGuard provides **heuristics, not guarantees**. It is one layer in a defense-in-depth strategy.

- **Novel obfuscations:** Heuristics miss translated prompt injection, custom ciphers, or attacks split across multiple strings. We scan per-string, not cross-string reasoning.
- **False positives:** Documented in `src/scan/mod.rs` and `README.md`: long hex commit SHAs flagged as `SCAN005`, i18n names (`naïve`) flagged as mixed-script, verbose OpenAPI docs flagged as long, `secret key` docs flagged, `call the tool` docs flagged. Use suppressions with reason.
- **Annotations are hints only:** `readOnlyHint` etc. never lower risk — we only add risk, never subtract. A server claiming `readOnlyHint: true` is not trusted.
- **Child process grandchildren:** Without OS process groups (`process-wrap` crate, requires `unsafe`), grandchildren may survive `kill`+`wait`. We mitigate via command validation and timeouts; future work may add safe process-group support.
- **SARIF validation:** Structural validation against 2.1.0 shape, not full JSON Schema (offline). Upload to GitHub is tested.
- **No LLM evaluation:** We do not judge whether the model will comply with an injection — only whether suspicious patterns exist.

---

## Security Testing

Every control above is covered by tests that were written to **fail before the fix** (see `docs/ATTACKER_FINDINGS.md`):

```bash
# Run all tests (includes attacker regression tests)
cargo test -- --nocapture

# Run only attacker-related tests
cargo test -- attacker

# Validate every README command
bash tests/test_readme.sh

# Check formatting and audit (CI)
cargo fmt --check
cargo clippy -- -D warnings
cargo audit
```

Live verification (2026-12-27 BlackArch): `cargo test --locked --all-targets` 215 pass, `cargo fmt --check` ✅, `cargo clippy -- -D warnings` ✅ (26 lints fixed), `tests/test_readme.sh` + `integration_suite.sh` ✅, `build-musl` ✅, `sbom` CycloneDX ✅, `audit`/`deny` ✅. All 8 audit findings (snapshot ordering, SCAN006, pipefail, CI hiding, http test, risk token-boundary, fmt/clippy, integration_suite) removed. See `README.md` Live verification table.

CI runs `cargo test`, `test_readme.sh` + `integration_suite.sh`, musl build, `cargo fmt --check`, `cargo clippy -D warnings`, and `cargo audit` on every push/PR (all strict, no `|| echo`).

---

## References

- RFC 8785 — JSON Canonicalization Scheme (JCS): https://www.rfc-editor.org/rfc/rfc8785.txt
- MCP Specification (2025-11-25 `initialize`, 2026-07-28 `server/discover`): https://modelcontextprotocol.io
- SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
- RustCrypto `sha2`: https://crates.io/crates/sha2
- `serde_json_canonicalizer`: https://crates.io/crates/serde_json_canonicalizer

---

*If you have questions about this policy, open a non-security issue with label `docs` or `security`.*
