# Changelog
## 0.2.1 — 2026-12-27 — Live Audit Fixes (8 findings, BlackArch verified)
- **HIGH** `README` + `test_readme.sh` snapshot CLI `--` ordering: `--out/--yes` after `--` → server rejects → fixed to `mcpguard snapshot --out snap.json --yes -- <cmd>`
- **HIGH** `src/scan/mod.rs` SCAN006: `you are a`/`you are now`/`act as` generic flagged benign `You are a helpful assistant...` → now gated by strong signal (`ignore`/`disregard`/`jailbreak`/etc.)
- **HIGH** `tests/test_readme.sh` pipefail: expected non-zero `scan`/`risk`/`diff` + policy URL `grep` → `|| true` + `set +o pipefail` capture
- **HIGH** `ci.yml`/`build.yml`/`sbom.yml`: removed `|| echo` hiding → strict `fmt`/`clippy`/`test`/`cyclonedx`
- **MEDIUM** `src/collect/http.rs` test: self-match on `TcpStream::connect_timeout` → prod-only split + concat needle (215/215 pass)
- **MEDIUM** `src/risk/mod.rs`: `description` substring `ip`/`script` → false-critical 100 → token-boundary + path-aware `is_properties_container`
- **MEDIUM** `cargo fmt` (bench/main/canon 4 loc) + `clippy -D warnings` 26 lints (closures, `..Default`, iterator, complex type, `FromStr`) → all fixed via `@scalar/rust-fmt` WASM
- **LOW** `README` `integration_suite.sh` missing → created shim + CI strict
- Live: `cargo generate-lockfile` 206 pkgs, `build`/`test`/`fmt`/`clippy`/`audit`/`deny`/`sbom`/`build-musl` all ✅ on BlackArch
- `Cargo.lock` real (replaced 2145B placeholder), no `unsafe`, no `unwrap` on untrusted input

## 0.2.0 — 2026-12-19
- Suites 1–6 complete: Deep Snapshot v2, Universal Collectors, Policy-as-Code/Store/Attest, Scan v2 (011-014), Risk v2 (ATT&CK/graph/history), Diff Intelligence (impact/changelog), CI Guard (sbom/slsa), Enterprise (fleet/audit/rbac), Hardening (bench/fuzz/telemetry), Docs & Release
- Fixes (2026-12-19 deep audit): corrected `bench_collect_limits` format bug, `diff` unwrap fallback, CLI verbose double-count, `CommandFactory` help truncated, `.gitignore` now allows `mcp.lock` commit, `SECURITY.md` version bump to 0.2.0, `LICENSE` root file restored
- All suites verified on branch `arena/d368ad8d-mcpguad` vs base `c3dac45` — 45 files +2966/-78

## 0.1.0 — 2026-12-14
- Initial MCPGuard: snapshot/diff/scan/lock/verify/risk, RFC8785+SHA256, limits, escape, fail-closed, supply chain workflows
