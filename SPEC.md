# SPEC — sessvault

## Purpose

`sessvault` captures browser login sessions (cookies + localStorage) into an encrypted local vault, then exposes domain-locked MCP tools over stdio so AI agents can fetch authenticated pages as clean Markdown without handling raw credentials.

## Scope

- Capture headed browser sessions into an encrypted vault.
- Store only allowlisted domains.
- Serve read-safe MCP tools (Markdown/links/metadata) by default.
- Optional write-gated interaction tool.

## Architecture

```text
src/
├── main.rs          # CLI entry
├── lib.rs           # library exports
├── error.rs         # error types
├── policy.rs        # domain allowlist policy
├── vault/           # encryption, model, storage
├── browser/         # launch, CDP, actions
├── extract/         # HTML -> Markdown
└── mcp/             # MCP server implementation
```

## Data flow

1. `auth` launches headed browser; on close/Ctrl+C captures cookies/localStorage.
2. Vault encrypts payload with AES-256-GCM using master key from OS keyring or `SESSVAULT_MASTER_KEY_HEX`.
3. `serve` starts stdio MCP server; tools load profile, enforce allowlist, launch ephemeral headless browser, fetch page, extract Markdown.
4. Responses never include raw cookies/localStorage.

## Security invariants

- Master key never written to disk by default.
- Domain allowlist enforced before navigation and on requests/redirects.
- Read-safe default; `run_session_steps` only with `--write`.
- Auth challenges canceled in read-safe fetch mode.
- Errors sanitized.

## CLI

- `auth <profile> [--url <login-url>] [--allow <domain,...>]`
- `list`
- `serve [--read-only] [--write]`
- `rm <profile>`
- `doctor`

## MCP tools

- `list_sessions`: profiles/domains/expiry, no secrets.
- `fetch_session_page`: authenticated page as Markdown/links.
- `run_session_steps`: click/fill/press/wait + snapshot (write-gated).

## Environment

- `SESSVAULT_BROWSER_PATH`
- `SESSVAULT_DATA_DIR`
- `SESSVAULT_MASTER_KEY_HEX` (64 hex chars)

## Testing

- `cargo test -q`
- ignored e2e with real Chrome: `cargo test -- --ignored --nocapture`
