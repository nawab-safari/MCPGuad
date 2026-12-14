# MCPGuard

Snapshot MCP server definitions, detect changes after approval, flag suspicious text, and block unapproved drift in CI.

> Part 1 — Project skeleton. All commands are stubs; networking will be added in later parts.

## Goal

- Freeze the definitions a model sees: server instructions, tools, resources, resource templates, prompts (descriptions, input/output schemas, annotations).
- Detect drift after approval and fail CI if the server differs from `mcp.lock`.
- Run locally and in CI, offline except for the target MCP server. No telemetry, no LLM calls.

## Spec Support

- **2026-07-28** (stateless, `server/discover`, no `initialize` handshake) — current spec.
- **2025-11-25** (legacy `initialize`) — backwards compatible.
- Transports: `stdio` and Streamable HTTP. Legacy HTTP+SSE is out of scope for v1.

## Install (from source)

Requires Rust 1.82+ (`rustc --version`).

```bash
cargo install --path .
mcpguard --help
```

## Commands

All five commands are available as stubs in Part 1:

```bash
mcpguard snapshot --help   # save current definitions to a file
mcpguard diff --help       # compare two snapshots, or server vs lockfile
mcpguard scan --help       # run poisoning and risk checks
mcpguard lock --help       # approve definitions and write mcp.lock
mcpguard verify --help     # fail if server differs from mcp.lock
```

Exit codes:

- `0` clean
- `1` drift or findings
- `2` bad usage or config
- `3` connection or protocol error

> A failed check must never exit 0.

## Security Model

- Treat all server data as untrusted. Never follow instructions inside tool descriptions.
- Never call `tools/call`. Only read definitions.
- Starting a `stdio` server runs code on your machine. The tool prints the exact command and asks for confirmation unless `--yes` is given.
- Pass no environment variables to a server except a small safe set and those you allow with `--env`.
- Never print or save secret values, tokens or auth headers.
- Escape control, ANSI, bidi and invisible characters before printing server text.
- Enforce limits on time, message size, tool count, pagination pages and JSON depth.
- Offline except for the target server. No telemetry, no LLM calls.

## Platform

Linux first. Single binary (`mcpguard`).

## Development

```bash
cargo fmt
cargo clippy -- -D warnings
cargo test
```

CI runs the same checks on every push.

## Roadmap

- **Part 1** — Project skeleton (this release)
- **Part 2** — Data model and deterministic hashing (RFC 8785 style, SHA-256)
- Later — Collection via `rmcp` 3.x, diff, scan, lock/verify

## License

MIT OR Apache-2.0
