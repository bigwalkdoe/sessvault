# sessvault

Authenticated, read-safe web session access for AI agents.

`sessvault` captures browser login sessions (cookies + localStorage) into an encrypted local vault, then exposes domain-locked MCP tools over stdio for agents to fetch authenticated pages as clean Markdown.

## Build

```bash
cargo build
cargo test -q
```

## CLI

```bash
# Capture a session (opens a visible browser)
cargo run -- auth github --url https://github.com/login --allow github.com,*.github.com

# List profiles (no secrets)
cargo run -- list

# Start MCP server (read-only by default)
cargo run -- serve

# Enable write tool (run_session_steps)
cargo run -- serve --write

# Remove profile
cargo run -- rm github
```

## MCP tools

- `list_sessions` - list profiles/domains/expiry (no secrets)
- `fetch_session_page` - fetch authenticated page as markdown/links
- `run_session_steps` - click/fill/press/wait then snapshot (only with `--write`)

## OpenCode config

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "sessvault": {
      "type": "local",
      "command": ["cargo", "run", "--quiet", "--", "serve"],
      "enabled": true
    }
  }
}
```

## Environment

- `SESSVAULT_BROWSER_PATH` - override browser binary
- `SESSVAULT_DATA_DIR` - override vault data directory
- `SESSVAULT_MASTER_KEY_HEX` - 32-byte hex master key (testing/CI override)

## Security notes

- Vault files are encrypted at rest with AES-256-GCM; master key stored in OS keyring by default.
- Domain allowlist is enforced before navigation and on request/redirect checks.
- MCP tools never return raw cookies/localStorage values.
- `run_session_steps` is disabled unless `--write` is passed.

## Doctor

```bash
cargo run -- doctor
```

Checks browser discovery, data dir, keyring/master key, and CDP headless launch smoke.

## Troubleshooting

- **Keyring unavailable**: set `SESSVAULT_MASTER_KEY_HEX` (64 hex chars, 32 bytes).
- **No browser found**: set `SESSVAULT_BROWSER_PATH`.
- **Headed auth on Wayland**: ensure `DISPLAY`/`WAYLAND_DISPLAY` is available; close the browser window to save.
- **Capture hangs**: send Ctrl+C to `sessvault auth`; capture uses snapshot timeouts/failure detection.
