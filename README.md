# sessvault

Authenticated, read-safe web session access for AI agents.

`sessvault` captures browser login sessions (cookies + localStorage) into an encrypted local vault, then exposes domain-locked MCP tools over stdio so agents can fetch authenticated pages as clean Markdown without handling raw credentials.

## Features

- **Encrypted local vault** - AES-256-GCM at rest; master key in OS keyring (or `SESSVAULT_MASTER_KEY_HEX` override).
- **Domain-locked fetches** - allowlist enforced before navigation and on requests/redirects.
- **Read-safe by default** - MCP returns Markdown/links/metadata, never raw cookies/localStorage. `run_session_steps` is only exposed with `--write`.
- **Ephemeral browser contexts** - headless fetches use isolated user-data dirs and hard timeouts.

## Install

### From source

```bash
cargo install --path .
```

### From GitHub releases

Download the archive for your platform from [Releases](https://github.com/bigwalkdoe/sessvault/releases), extract it, and put `sessvault` on your `PATH`.

### Build locally

```bash
cargo build --release
cargo test -q
```

## Quickstart

```bash
# 1. Capture a session (opens a visible browser)
sessvault auth github --url https://github.com/login --allow github.com,*.github.com

# 2. Verify environment
sessvault doctor

# 3. List profiles (no secrets)
sessvault list

# 4. Start MCP server (read-only by default)
sessvault serve
```

## CLI

```bash
sessvault auth <profile> [--url <login-url>] [--allow <domain,...>]
sessvault list
sessvault serve [--read-only] [--write]
sessvault rm <profile>
sessvault doctor
```

- `auth` - opens headed browser, waits for login, captures cookies/localStorage on window close or Ctrl+C. For existing profiles, `--url` and `--allow` default to stored values.
- `list` - shows profiles, allowed domains, expiry/status, last used. No secrets.
- `serve` - stdio MCP server. Read-only by default; pass `--write` to expose `run_session_steps`.
- `rm` - deletes profile metadata and encrypted vault file.
- `doctor` - checks browser, data dir, keyring/master key, profiles, and CDP headless launch smoke.

## MCP tools

| Tool | Description | Write-gated |
|------|-------------|-------------|
| `list_sessions` | List profiles/domains/expiry. No secrets. | No |
| `fetch_session_page` | Fetch authenticated page as Markdown/links. | No |
| `run_session_steps` | Click/fill/press/wait, then snapshot. | Yes (`--write`) |

## OpenCode integration

Add to `opencode.json` (project) or global OpenCode config:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "sessvault": {
      "type": "local",
      "command": ["sessvault", "serve"],
      "enabled": true
    }
  }
}
```

For development from this repo:

```json
{
  "mcp": {
    "sessvault": {
      "type": "local",
      "command": ["cargo", "run", "--quiet", "--", "serve"],
      "enabled": true
    }
  }
}
```

This repo also includes an OpenCode command at `.opencode/commands/sessvault.md`.

## Environment

| Variable | Purpose |
|----------|---------|
| `SESSVAULT_BROWSER_PATH` | Override browser binary |
| `SESSVAULT_DATA_DIR` | Override vault data directory |
| `SESSVAULT_MASTER_KEY_HEX` | 64 hex chars (32-byte) master key override for CI/testing |

## Security notes

- Vault files are encrypted at rest with AES-256-GCM; master key stored in OS keyring by default.
- Domain allowlist is enforced before navigation and on request/redirect checks.
- MCP tools never return raw cookies/localStorage values; errors are sanitized.
- `run_session_steps` is disabled unless `--write` is passed.
- Auth challenges are canceled in read-safe fetch mode.

## Troubleshooting

- **Keyring unavailable**: set `SESSVAULT_MASTER_KEY_HEX` (64 hex chars).
- **No browser found**: set `SESSVAULT_BROWSER_PATH` or install Chrome/Chromium.
- **Headed auth on Wayland**: ensure `DISPLAY`/`WAYLAND_DISPLAY` is available; close the browser window to save.
- **Capture hangs**: press Ctrl+C in `sessvault auth`; capture has snapshot timeouts/failure detection.
- **Expired profile**: re-run `sessvault auth <profile>` (uses stored URL/allowlist) or provide `--url`/`--allow` explicitly.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test -q
# Real Chrome e2e (ignored by default)
cargo test -- --ignored --nocapture
```

See [`docs/SMOKE.md`](docs/SMOKE.md) for local and manual third-party OpenCode smoke procedures.

## License

MIT
