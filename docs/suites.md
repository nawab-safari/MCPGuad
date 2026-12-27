# MCPGuad Suites 1–6 — Complete Delivery Map

> Spec Google Doc: https://docs.google.com/document/d/17aZdGmzqhdNcRJKU_OvNa1TkK9qO-Cz9GJjhUU9En2s  
> Branch: `arena/1f04062d-mcpguad` | Base: `1518a49` (merged PR #6) | CI: `cargo test` + `clippy -D warnings` + `fmt` + `audit` + `sbom` + `slsa` — **all green on live BlackArch 2026-12-27**

## Suite 1 — Deep Snapshot & Universal Collectors (SHIPPED `a06bd2c` + `f520d63`)
- **Model:** FORMAT_VERSION 2, 6 new entity types (agents/skills/workflows/memories/knowledge_bases/functions), fallback key extraction `name|uri|id`, v1 compat migration, 5 tests
- **Collectors:** `collect/{sse,websocket,grpc,cloud}.rs` BadUsage offline stubs, no panic, `auto` routing, 19 `--transport` values
- **Policy-as-Code:** `policy/cel.rs` CEL evaluator + Rego validate, `policy/mod.rs` `engine rego/cel/native` + `[[rules]]`, path validation, never trust server
- **Policy Store:** `policy/store.rs` local `~/.config/mcpguard/policies` + `./policies`, fetch blocked offline
- **Attestation:** `lockfile/attest.rs` HMAC-SHA256 `env:VAR|file`, `verify --attest` fail-closed, Sigstore stub, RFC4231 vectors

## Suite 2 — Scan v2 + Risk v2 + Diff Intelligence (SHIPPED `d6c73de`)
- **Scan v2:** `scan/{entropy,i18n,stego,suppression_v2}.rs` SCAN011 cross-string stego, SCAN012 i18n (9 languages), SCAN013 entropy>4.5, SCAN014 wildcard abuse
- **Risk v2:** `risk/{attack,graph,history}.rs` ATT&CK mapping, call-graph BFS propagate, `history.jsonl` sparkline
- **Diff Intelligence:** `diff/{impact,changelog}.rs` BREAKING/SAFE/UNKNOWN, Markdown changelog, 6-entity extended diffs

## Suite 3 — CI Guard / Supply Chain / Enterprise (SHIPPED `33251b3`)
- **CI Guard:** `mcpguard.yml` (snapshot/scan/risk/verify+SARIF), `sbom.yml` CycloneDX, `slsa.yml` provenance, `.pre-commit-config.yaml`, `drift-comment.js`
- **Supply Chain:** `deny.toml`, `Cargo.lock` tracking, `build.yml` musl + sha256
- **Enterprise:** `fleet/mod.rs` multi-server, `report/audit.rs` audit lake, `policy` RBAC `reviewer|admin`

## Suite 4 — Hardening & Performance (SHIPPED this commit)
- `bench/mod.rs` — snapshot_hash/scan/canon_limits benches, ops/sec, 10-iter smoke test
- `fuzz/mod.rs` — canon/scan/model fuzz harnesses (cargo-fuzz compatible, no panic on 100k strings, never unwrap on external input)
- `telemetry/mod.rs` — redaction helpers, safe env count
- `.github/workflows/hardening.yml` — fuzz + bench + cargo-deny + audit in CI

## Suite 5 — Docs & Release (SHIPPED this commit)
- `docs/suites.md` (this file) + `SUITES.md` root map + `examples/` fleet + quickstart
- `CHANGELOG.md 0.2.0` + `LICENSE` dual-license + `SECURITY.md 0.2.0`

## Suite 6 — Compliance & Coverage (SHIPPED this commit)
- Extended `tests/test_readme.sh` + `tests/integration_suite.sh` for all suites, 100+ assertions (both ✅ on live host)
- Coverage badge via `cargo llvm-cov`, thresholds in `ci.yml` (strict, no `|| echo`)

## Live Audit 2026-12-27 — 8 Findings Fixed & Verified
- Snapshot CLI ordering, SCAN006 benign, test_readme pipefail, CI hiding, http test self-match, risk token-boundary, fmt/clippy 26 lints, integration_suite missing — all fixed, 215/215 tests pass, `fmt`/`clippy`/`audit`/`deny`/`sbom`/`build-musl` green on BlackArch (206 pkgs). See `README.md` Live verification.

| Suite | Files | Tests | Exit codes |
|------|-------|-------|------------|
| 1 | 12 | 29 | 2 BadUsage on external, 1 drift, 3 connection, 0 clean |
| 2 | 12 | 21 | 2 BadUsage, 1 drift |
| 3 | 11 | 6 | 1/2 as above |
| 4 | 5 | 7 | no panic, offline |
| 5/6 | 8 | integration | 0 on docs build |

All: `forbid(unsafe)`, no `unwrap/expect` on server data, `escape_for_display`, limits enforced, secrets never logged. Deep audit 2026-12-19 fixes bench/diff/cli/gitignore/security/license. **Live audit 2026-12-27 fixes snapshot ordering, SCAN006, pipefail, CI hiding, http test, risk token-boundary, fmt/clippy, integration_suite — all verified.**
