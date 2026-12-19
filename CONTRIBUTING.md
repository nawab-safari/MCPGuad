# Contributing to MCPGuard

Thanks for helping harden MCPGuard. Security PRs are especially welcome — see `SECURITY.md` and `docs/ATTACKER_FINDINGS.md` for threat model.

## Quick start

```bash
git clone https://github.com/nawab-safari/MCPGuad
cd MCPGuad
cargo test -- --nocapture          # all suites 1-6
cargo fmt --check && cargo clippy -- -D warnings
bash tests/test_readme.sh          # every README command is tested
```

No `unsafe` is allowed (`#![forbid(unsafe_code)]` in `Cargo.toml`). All external input (JSON, paths, numbers, headers) must return `AppError::BadUsage(2)` or `Drift(1)`, never `panic!/unwrap/expect`.

## Branch & PR flow

- Branch from `main` (`c3dac45` base for `arena/d368ad8d-mcpguad` suites).
- Delivery is Google Docs spec + GitHub PRs (not GitHub-only). Update the Living Spec https://docs.google.com/document/d/17aZdGmzqhdNcRJKU_OvNa1TkK9qO-Cz9GJjhUU9En2s and `docs/suites.md` + `SUITES.md` when adding a suite.
- Use `gh pr create` + `gh pr merge --merge` (never `--auto`). Push only to your branch.

## Code style

- Offline-first: no network except target `--url` at runtime. Collectors for `sse|websocket|grpc|cloud` are offline stubs with `cargo build --features …` hint outside tests.
- Secrets never logged: use `--header-env NAME=ENVVAR`, count only in logs, `sanitize_for_storage` strips `?token=` etc., `escape_for_display` on every user string.
- Limits enforced everywhere: `max_bytes 1M (hard 50M)`, `max_pages 10 (hard 100)`, `MAX_JSON_DEPTH 128`, `10 MiB`, `path 4096`, `policy 64 KiB`.
- Output separation: `human` → `stderr`, `json/sarif` → `stdout`, SARIF validated via `validate_sarif`.

## Testing

- Add a failing test first (`docs/ATTACKER_FINDINGS.md` pattern), then fix.
- `tests/integration_suite.sh` checks `forbid(unsafe)`, `escape_for_display`, hash determinism, exit codes `0/1/2/3`.
- Fuzz harnesses: `src/fuzz/mod.rs` (`cargo fuzz`), bench: `src/bench/mod.rs`.

## Release

`CHANGELOG.md` + `Cargo.toml version` + `SECURITY.md Version/Last updated` + `LICENSE` must stay in sync. Musl binary `+ .sha256` built in `.github/workflows/build.yml` with SLSA provenance.

Questions? Open an issue with `docs`/`security` label (never post secrets or PoCs for unpatched vulns publicly — use `Security → Report a vulnerability`).
