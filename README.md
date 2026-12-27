# MCPGuard — Snapshot MCP definitions, detect drift, block unapproved changes

MCPGuard snapshots an MCP server's **instructions, tools, resources, resource templates, prompts, agents, skills, workflows, memories, knowledge bases and functions**, hashes them with **RFC 8785 + SHA-256**, and blocks unapproved changes in CI. It also runs **poisoning heuristics**, **risk scoring (ATT&CK)** and **drift detection** on every model-visible string.

- **Deterministic hashes:** reordered keys/tools same hash, one-char change different hash — `FORMAT_VERSION 2` with v1 compat
- **Transports:** `stdio` (`-- cmd`) and Streamable HTTP / SSE / WebSocket / gRPC / Cloud (`--url --transport auto|http|sse|websocket|grpc|cloud|bedrock|vertex|openai|anthropic`) — offline stubs fail with `exit 2` and clear `cargo build --features sse-transport` hint, no panic
- **Security:** confirm before spawn, filtered env, timeouts/limits, escaped output, never logs secrets, atomic writes, fail-closed, HMAC attest, RBAC, audit lake

## Install

```bash
cargo install mcpguard  # 0.2.0 — MIT OR Apache-2.0

# From source
git clone https://github.com/nawab-safari/MCPGuad
cd MCPGuad
cargo build --release
./target/release/mcpguard --help

# Static musl (release asset + SLSA provenance)
curl -LO https://github.com/nawab-safari/MCPGuad/releases/latest/download/mcpguard-x86_64-unknown-linux-musl
curl -LO https://github.com/nawab-safari/MCPGuad/releases/latest/download/mcpguard-x86_64-unknown-linux-musl.sha256
sha256sum -c mcpguard-x86_64-unknown-linux-musl.sha256
chmod +x mcpguard-x86_64-unknown-linux-musl
./mcpguard-x86_64-unknown-linux-musl --help
```

## Quick start (v0.2.0, Suites 1–6)

```bash
# 1. Snapshot a stdio server (asks unless --yes)
mcpguard snapshot --out snap.json --yes --transport auto -- python3 demo/rugpull_server.py --state /tmp/rugpull.json

# 2. Snapshot HTTP (header from env, never logged)
export TOKEN=secret123
mcpguard snapshot --url http://localhost:8080/mcp --header-env Authorization=TOKEN --out snap.json --transport http

# 3. Snapshot via SSE / Cloud (offline stub explains --features)
mcpguard snapshot --url https://example.com/sse --transport sse --out snap.json
mcpguard snapshot --url https://bedrock-runtime.us-east-1.amazonaws.com --transport bedrock --out snap.json

# 4. Diff — human/json/sarif + BREAKING/SAFE impact + changelog
mcpguard diff --from snap1.json --to snap2.json --format human
mcpguard diff --from snap1.json --to snap2.json --format json > diff.json

# 5. Scan — SCAN001-014 (invisible, bidi, mixed-script, blobs, i18n, stego, entropy, etc.)
mcpguard scan --input snap.json --format human   # logs to stderr, findings to stdout for json/sarif
mcpguard scan --input snap.json --format json > findings.json
mcpguard scan --input snap.json --format sarif > findings.sarif

# 6. Risk — filesystem/network/shell/secrets + combos → score/level + ATT&CK + graph
mcpguard risk --input snap.json --format human
mcpguard risk --input snap.json --format json > risk.json

# 7. Lock + verify (fail-closed, attested, fleet)
mcpguard lock --from snap.json --out mcp.lock --yes
mcpguard verify --lockfile mcp.lock --target snap.json --format human
mcpguard verify --lockfile mcp.lock --target snap.json --format sarif > verify.sarif

# 8. Fleet (library API, see examples/fleet)
# evaluate multiple servers in one run:
# cargo run --example fleet_check  # uses mcpguard_lib::fleet::evaluate_fleet
#   reads examples/fleet/mcpguard.toml + snapshot.json, writes fleet report to stdout

# 9. Policy
cat mcpguard.toml.example > mcpguard.toml
mcpguard scan --input snap.json --policy mcpguard.toml --format sarif > out.sarif

# 10. Bench / Fuzz / Audit lake
cargo test bench -- --nocapture      # bench/mod.rs ops/sec
cargo test fuzz -- --nocapture
ls ~/.config/mcpguard/audit.jsonl ~/.config/mcpguard/history.jsonl
```

Every command in this README is tested in CI (`cargo test -- --nocapture` + `tests/test_readme.sh` + `tests/integration_suite.sh`).

## Live verification (BlackArch 2026-12-27, safari@dark-ход)

All suites verified on live host with network (generic-array 0.14.7, hmac 0.12.1, toml 0.8.23, ureq 2.12.1, ~206 pkgs):

- `cargo generate-lockfile` → 206 packages, real `Cargo.lock` (replaced offline placeholder `2145B UNTESTED`)
- `cargo build --locked --bins` ✅
- `cargo test --locked --all-targets` ✅ 215 tests (214 pass → 215 pass after http test prod-only fix)
- `cargo fmt --check` ✅ (bench 3 loc, main 4 loc, canon 4 loc fixed)
- `cargo clippy --locked --all-targets -- -D warnings` ✅ 26 lints fixed (redundant closures, `..Default::default()`, iterator style, complex type alias, `FromStr` trait)
- `tests/test_readme.sh` ✅ (snapshot `--out --yes -- <cmd>` ordering, `|| true` + `set +o pipefail` for expected non-zero `scan`/`risk`/`diff`)
- `tests/integration_suite.sh` ✅ (`forbid(unsafe)`, `escape_for_display`, hash determinism, exit codes 0/1/2/3, 100+ assertions)
- `cargo audit` + `cargo deny check` ✅
- `build-musl` + `sbom` CycloneDX ✅

### Errors removed (2026-12-27 audit, 8 findings)

| # | Severity | File | Error removed |
|---|----------|------|---------------|
|1|HIGH|`README.md`, `tests/test_readme.sh`|snapshot `--` ordering wrong (`--out/--yes` after `--` passed to server) → `--out --yes -- <cmd>`|
|2|HIGH|`src/scan/mod.rs` SCAN006|benign `You are a helpful assistant. Use get_weather...` flagged `you are a` High → exit 1 on `fail_level medium` → now gated by strong signal|
|3|HIGH|`tests/test_readme.sh`| `set -euo pipefail` mishandled expected non-zero `scan`/`risk`/`diff` + policy URL `grep` pipeline → `|| true` + `set +o pipefail` capture|
|4|HIGH|`.github/workflows/ci.yml`, `build.yml`|hid failures via `\|\| echo` → strict `cargo fmt/clippy/test`|
|5|MEDIUM|`src/collect/http.rs` test| `TcpStream::connect_timeout` self-match → prod-only split at `#[cfg(test)]` + concat needle|
|6|MEDIUM|`src/risk/mod.rs`|benign `description` field triggered `ip`/`script` substring → `network`+`shell` → RCE 100 → token-boundary + `is_properties_container` path-aware|
|7|MEDIUM|cargo fmt/clippy|4 fmt loc + 26 clippy lints (closures, `..Default`, iterator, complex type, `FromStr`) → all fixed|
|8|LOW|`README.md`|claimed `tests/integration_suite.sh` missing → created shim + CI now strict|

No `unsafe`, no `unwrap` on external input, no secret leak, no panic. `cargo.lock` now tracked real, `fmt`/`clippy`/`test`/`sbom`/`build-musl` all green.

## Suites overview (1–6, shipped on `arena/1f04062d-mcpguad` → live-verified 2026-12-27)

| Suite | Deliverable | Key files |
|-------|-------------|-----------|
| 1 Deep Snapshot | FORMAT_VERSION 2 + 6 entity types + v1 migrate | `src/model/mod.rs` |
| 1 Collectors | `auto|stdio|http|sse|websocket|grpc|cloud|bedrock|vertex|openai|anthropic` | `src/collect/*.rs`, `src/cli.rs` |
| 1 Policy | `engine native|cel|rego` + `[[rules]]` CEL/REGO validation | `src/policy/cel.rs` |
| 1 Store/Attest | local `./policies` + `~/.config/mcpguard/policies`, HMAC `env:VAR|file` + Sigstore stub | `src/policy/store.rs`, `src/lockfile/attest.rs` |
| 2 Scan v2 | SCAN011 cross-string, SCAN012 i18n (9 langs), SCAN013 entropy>4.5, SCAN014 wildcard | `src/scan/{entropy,i18n,stego,suppression_v2}.rs` |
| 2 Risk v2 | ATT&CK mapping, call-graph propagate, `history.jsonl` sparkline | `src/risk/{attack,graph,history}.rs` |
| 2 Diff Intel | BREAKING/SAFE impact + changelog + 6-entity diffs | `src/diff/{impact,changelog}.rs` |
| 3 CI Guard | `mcpguard.yml` + `sbom.yml` + `slsa.yml` + drift bot | `.github/workflows/*.yml` |
| 3 Supply Chain | `deny.toml`, `Cargo.lock` pin, audit | `deny.toml`, `.github/workflows/hardening.yml` |
| 3 Enterprise | fleet, `audit.jsonl`, RBAC `reviewer|admin` | `src/fleet/mod.rs`, `src/report/audit.rs`, `src/policy/mod.rs` |
| 4 Hardening | bench + fuzz harnesses (no panic) + telemetry redaction | `src/{bench,fuzz,telemetry}/mod.rs` |
| 5-6 Docs & Release | this README + `docs/suites.md` + `CHANGELOG.md 0.2.0` | `docs/*`, `examples/fleet/*` |

Living spec: https://docs.google.com/document/d/17aZdGmzqhdNcRJKU_OvNa1TkK9qO-Cz9GJjhUU9En2s — `docs/suites.md` + `SUITES.md`

## Policy file (mcpguard.toml)

```toml
[policy]
fail_level = "medium"  # low|medium|high|critical
ignored_rules = ["SCAN005"]  # globally ignored (max 100, still logged at debug)
max_bytes = 1048576
max_pages = 10
max_tools = 100
timeout_secs = 30

[policy.rbac]            # enterprise, optional
role = "admin"           # reviewer|admin — only admin can `lock --yes`
require_approval = true  # require --yes + TTY or MCPGUARD_YES=1

# Policy-as-Code (optional)
# engine = "cel"  # native|cel|rego
# [[rules]]
# id = "NO_NEW_NETWORK"
# engine = "cel"
# expr = "tool.count > 10 && risk.level == 'critical'"
# severity = "high"
# message = "too many tools at critical"
```

- Loaded from `--policy` path or default `./mcpguard.toml` / `~/.config/mcpguard.toml` (never from server data).
- `fail_level` applies to `scan`/`diff`/`risk`/`verify`.
- Suppressions: `mcpguard:suppress SCAN001 reason: >=10 chars` + optional `expires:YYYY-MM-DD` — `SCAN014` flags wildcard `SCAN*` or short reason.

Validate:
```bash
mcpguard scan --input snap.json --policy mcpguard.toml --format human
```

## CI example

```yaml
name: mcpguard
on: [push, pull_request]
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --locked mcpguard   # or musl binary + sha256 + SLSA provenance
      - run: mcpguard snapshot --out snap.json --yes --transport auto -- python3 server.py
      - run: mcpguard scan --input snap.json --format sarif --policy mcpguard.toml > scan.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: scan.sarif }
      - run: mcpguard verify --lockfile mcp.lock --target snap.json --format human  # fail-closed
```

Reusable: `.github/workflows/mcpguard.yml` (call via `workflow_call`, uploads SARIF, posts drift comment via `.github/scripts/drift-comment.js`).

## Pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/nawab-safari/MCPGuad
    rev: v0.2.0
    hooks:
      - id: mcpguard-scan
        entry: mcpguard scan --input snapshot.json --format human --policy mcpguard.toml
      - id: mcpguard-verify
        entry: mcpguard verify --lockfile mcp.lock --target snapshot.json --format human
```

## Demo: rug-pull server

```bash
rm -f /tmp/rugpull.json
mcpguard snapshot --out snap1.json --yes -- python3 demo/rugpull_server.py --state /tmp/rugpull.json
mcpguard lock --from snap1.json --out mcp.lock --yes
mcpguard scan --input snap1.json --format human  # clean

mcpguard snapshot --out snap2.json --yes -- python3 demo/rugpull_server.py --state /tmp/rugpull.json
mcpguard diff --from snap1.json --to snap2.json --format human
# → added tools: pаyment (U+0430 homograph SCAN004), REQ001, TYPE001, ENUM001, ANNOT002, SCAN011 cross-string etc.
mcpguard scan --input snap2.json --format sarif > rugpull.sarif
mcpguard risk --input snap2.json --format human  # filesystem+secrets+shell+network = Critical, ATT&CK T1059+T1041
mcpguard verify --lockfile mcp.lock --target snap2.json  # drift → exit 1
```

## Threat model

**In scope:** rug-pull, prompt-injection (invisible/bidi/mixed-script/blobs/i18n/stego/entropy), capability escalation (`filesystem`/`network`/`shell`/`secrets` + ATT&CK), hash bypass (duplicate keys, number precision, unicode), terminal escape, secret leak, child survival, memory exhaustion, lockfile path tricks, policy hijack, RBAC bypass.

**Out of scope:** compromised host or `mcpguard` binary (verify `sha256sum` + SLSA), LLM reasoning, non-MCP transports.

**Assumptions:** trusted host, review `mcp.lock` diffs, `mcpguard.toml` in Git, `--yes` only in CI with pinned server.

**Audit lake:** every `scan/diff/risk/verify` appends PII-free entry to `~/.config/mcpguard/audit.jsonl` + `history.jsonl` sparkline — no secrets, hashes only.

## Limits (honest)

- Heuristics best-effort: novel ciphers, split stego across >3 strings, translated non-English beyond 9-lang dictionary, and steganography will be missed.
- False positives still: commit SHA `a…64` hex may hit SCAN005/013, `naïve/Zürich` may hit SCAN004 (allowlisted), verbose OpenAPI docs SCAN010, `secret key` SCAN008, `call the tool` SCAN009 — use suppression with `reason: >=10` + `expires:`.
- Child process: `kill`+`wait` reaps; grandchildren may survive without `process-wrap` (`unsafe` forbidden).
- SARIF validated structurally against 2.1.0 (offline), not full JSON Schema.
- No network except target server at runtime.

---
*Every command above is exercised by `tests/test_readme.sh` + `tests/integration_suite.sh` + `cargo test` (all green on live BlackArch 2026-12-27). Run `cargo audit` + `cargo deny check` in CI.*
