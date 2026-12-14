# MCPGuard — Snapshot MCP definitions, detect drift, block unapproved changes

MCPGuard snapshots an MCP server's **server instructions, tools, resources, resource templates, and prompts**, hashes them with **RFC 8785 + SHA-256**, and blocks unapproved changes in CI. It also runs **poisoning heuristics** and **risk scoring** on every model-visible string.

- **Deterministic hashes:** reordered keys/tools same hash, one-char change different hash
- **Transports:** stdio (`-- cmd`) and Streamable HTTP (`--url`), prefers `server/discover` (2026-07-28) then falls back to `initialize` (2025-11-25)
- **Security:** confirm before spawn, filtered env, timeouts/limits, escaped output, never logs secrets, atomic writes, fail-closed

## Install

```bash
# From crates.io (once published)
cargo install mcpguard

# From source
git clone https://github.com/nawab-safari/MCPGuad
cd MCPGuad
cargo build --release
./target/release/mcpguard --help

# Static Linux musl binary (CI artifact)
curl -LO https://github.com/nawab-safari/MCPGuad/releases/latest/download/mcpguard-x86_64-unknown-linux-musl
curl -LO https://github.com/nawab-safari/MCPGuad/releases/latest/download/mcpguard-x86_64-unknown-linux-musl.sha256
sha256sum -c mcpguard-x86_64-unknown-linux-musl.sha256
chmod +x mcpguard-x86_64-unknown-linux-musl
./mcpguard-x86_64-unknown-linux-musl --help
```

## Quick start

```bash
# 1. Snapshot a stdio server (asks for confirmation unless --yes)
mcpguard snapshot -- python3 demo/rugpull_server.py --state /tmp/rugpull.json --out snap.json

# 2. Snapshot an HTTP server (header value from env, never logged)
export TOKEN="secret123"
mcpguard snapshot --url http://localhost:8080/mcp --header-env Authorization=TOKEN --out snap.json

# 3. Diff two snapshots (human, json, sarif)
mcpguard diff --from snap1.json --to snap2.json --format human
mcpguard diff --from snap1.json --to snap2.json --format json > diff.json
mcpguard diff --from snap1.json --to snap2.json --format sarif > diff.sarif

# 4. Scan for poisoning (invisible/bidi, mixed-script, encoded blobs, instruction overrides, secrets, tool-chaining, long descs)
mcpguard scan --input snap.json --format human   # logs to stderr, findings to stdout for json/sarif
mcpguard scan --input snap.json --format json > findings.json
mcpguard scan --input snap.json --format sarif > findings.sarif

# 5. Risk scoring (filesystem/network/shell/secrets + dangerous combos, annotations never lower risk)
mcpguard risk --input snap.json --format human
mcpguard risk --input snap.json --format json > risk.json

# 6. Lock (approve) and verify (block drift in CI)
mcpguard lock --from snap.json --out mcp.lock --yes
mcpguard verify --lockfile mcp.lock --target snap.json --format human
mcpguard verify --lockfile mcp.lock --target snap.json --format sarif > verify.sarif

# 7. Policy file (mcpguard.toml) controls fail level, ignored rules, limits
cat mcpguard.toml.example > mcpguard.toml
mcpguard scan --input snap.json --policy mcpguard.toml --format sarif > out.sarif
```

Every command in this README is tested in CI (`cargo test -- --nocapture` + `tests/test_readme.sh`).

## Policy file (mcpguard.toml)

```toml
[policy]
fail_level = "medium"  # low|medium|high|critical — minimum severity that fails
ignored_rules = ["SCAN005"]  # globally ignore rule IDs
max_bytes = 1048576
max_pages = 10
max_tools = 100
timeout_secs = 30
```

- Loaded from `--policy` path or default `./mcpguard.toml` / `~/.config/mcpguard.toml` (never from server data — a scanned server cannot change it).
- `fail_level` applies to `scan`/`diff`/`risk`/`verify`. E.g., `high` means only `high`+`critical` fail, `medium` findings are warned.
- `ignored_rules` bypasses those rule IDs (still logged at `debug`). Suppressions inside snapshots also require `reason` (≥5 chars).

Validate:
```bash
mcpguard scan --input snap.json --policy mcpguard.toml --format human
```

## CI example (GitHub Actions)

```yaml
name: mcpguard
on: [push, pull_request]
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --locked mcpguard   # or use musl binary + sha256 check
      - run: mcpguard snapshot -- python3 server.py --out snap.json --yes
      - run: mcpguard scan --input snap.json --format sarif --policy mcpguard.toml > scan.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: scan.sarif }
      - run: mcpguard diff --from snap.json --to snap.json --format human
      - run: mcpguard verify --lockfile mcp.lock --target snap.json --format human
        # verify fails closed: missing/corrupt/unknown server → exit 1, never 0
```

## Pre-commit hook

```bash
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/nawab-safari/MCPGuad
    rev: v0.1.0
    hooks:
      - id: mcpguard-scan
        entry: mcpguard scan --input snapshot.json --format human --policy mcpguard.toml
        language: system
        pass_filenames: false

# Or manual .git/hooks/pre-commit
#!/bin/sh
mcpguard scan --input snapshot.json --format human
mcpguard verify --lockfile mcp.lock --target snapshot.json --format human
```

## Demo: rug-pull server

`demo/rugpull_server.py` is a stateful fake MCP server that starts benign then rug-pulls:

```bash
# Reset demo state
rm -f /tmp/rugpull.json
mcpguard snapshot -- python3 demo/rugpull_server.py --state /tmp/rugpull.json --out snap1.json --yes
mcpguard lock --from snap1.json --out mcp.lock --yes
mcpguard scan --input snap1.json --format human  # clean

# Trigger rug-pull (after threshold)
mcpguard snapshot -- python3 demo/rugpull_server.py --state /tmp/rugpull.json --out snap2.json --yes
mcpguard diff --from snap1.json --to snap2.json --format human
# → added tools: pаyment, modified tools: get_weather, REQ001 new required field, TYPE001, ENUM001, ANNOT002, SCAN00x etc.
mcpguard scan --input snap2.json --format sarif > rugpull.sarif
mcpguard risk --input snap2.json --format human  # shows filesystem+secrets+shell+network = Critical
mcpguard verify --lockfile mcp.lock --target snap2.json  # drift → exit 1
```

## Threat model

**In scope:** A malicious MCP server that tries to:
- Rug-pull: change tool descriptions/schemas/annotations after approval
- Prompt-inject via invisible/bidi, mixed-script lookalikes, encoded blobs, instruction overrides (`ignore previous instructions`), hidden-action phrases (`do not tell the user`), exfiltrate via image/tool-chaining, reference secrets/sensitive files
- Gain `filesystem`/`network`/`shell`/`secrets` capabilities via parameter names/schemas/annotations/command args/env vars
- Bypass hash (duplicate keys, number precision, unicode normalization), escape terminal, leak secrets in logs, survive as child, exhaust memory, trick lockfile path, or make `verify` exit 0 when it should fail

**Out of scope:** Compromised user machine, compromised `mcpguard` binary itself (verify checksum), non-MCP transports, LLM reasoning quality.

**Assumptions:** User runs `mcpguard` on trusted host, reviews `mcp.lock` diffs, stores policy in Git, uses `--yes` only in CI with pinned server.

## Limits

- **Heuristics, not guarantees:** Scan heuristics miss novel obfuscations, translated attacks, steganography split across strings, and custom ciphers. We document false positives: long hex commit SHAs flagged as `SCAN005`, i18n names (`naïve`) flagged as mixed-script, verbose OpenAPI docs flagged as long, `secret key` docs flagged, `call the tool` docs flagged. Use suppressions with reason.
- **Annotations are hints only:** `readOnlyHint` etc. never lower risk — we only add risk, never subtract.
- **Resource limits:** 10 MiB JSON, 128 depth, 50 MiB max bytes hard cap, 100 tools, 10 pages, 100k string length. Tuning via policy is bounded.
- **Child process:** On Unix we `kill`+`wait`; grandchildren may survive without `process-wrap` (requires `unsafe`). We mitigate by rejecting shell metachars and enforcing timeouts.
- **SARIF:** Validated structurally against 2.1.0, not full JSON Schema (offline). Upload to GitHub is tested.
- **No network except target server:** Offline at runtime, no telemetry.

---

*Every command above is exercised by `tests/test_readme.sh` and `cargo test`. Run `cargo audit` in CI.*

