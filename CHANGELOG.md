# Changelog
## 0.2.0 — 2026-12-19
- Suites 1–6 complete: Deep Snapshot v2, Universal Collectors, Policy-as-Code/Store/Attest, Scan v2 (011-014), Risk v2 (ATT&CK/graph/history), Diff Intelligence (impact/changelog), CI Guard (sbom/slsa), Enterprise (fleet/audit/rbac), Hardening (bench/fuzz/telemetry), Docs & Release
- Fixes (2026-12-19 deep audit): corrected `bench_collect_limits` format bug, `diff` unwrap fallback, CLI verbose double-count, `CommandFactory` help truncated, `.gitignore` now allows `mcp.lock` commit, `SECURITY.md` version bump to 0.2.0, `LICENSE` root file restored
- All suites verified on branch `arena/d368ad8d-mcpguad` vs base `c3dac45` — 45 files +2966/-78

## 0.1.0 — 2026-12-14
- Initial MCPGuard: snapshot/diff/scan/lock/verify/risk, RFC8785+SHA256, limits, escape, fail-closed, supply chain workflows
