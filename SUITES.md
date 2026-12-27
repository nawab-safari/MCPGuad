# Suites delivered — see docs/suites.md + Google Doc
https://docs.google.com/document/d/17aZdGmzqhdNcRJKU_OvNa1TkK9qO-Cz9GJjhUU9En2s

Suites 1–3 shipped in `a06bd2c`, `f520d63`, `d6c73de`, `33251b3` on `arena/d368ad8d-mcpguad`.
Suites 4–6 shipped `7345cd3` + deep-audit fixes 2026-12-19 on same branch. **Live audit 2026-12-27 (PR #6, `5cd4834` → `1518a49`) fixed 8 findings (snapshot ordering, SCAN006, pipefail, CI hiding, http test, risk token-boundary, fmt/clippy, integration_suite) — all green on BlackArch (206 pkgs, 215 tests).** See `docs/suites.md` for full map.
Run: `cargo test --locked --all-targets` `cargo clippy --locked -- -D warnings` `cargo fmt --check` `bash tests/test_readme.sh` `bash tests/integration_suite.sh` — all ✅ on live BlackArch 2026-12-27
