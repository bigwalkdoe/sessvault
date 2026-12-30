---
name: sessvault
description: Read authenticated web pages (dashboards, issues, PRs, settings) as clean Markdown through encrypted local browser session profiles - via the sessvault CLI or its MCP tools (list_sessions, fetch_session_page, run_session_steps). Use when a task needs content behind a login the user already has, without ever handling raw cookies or tokens.
---

# sessvault

Authenticated, read-safe web session access for AI agents. Two ways in:

- **CLI** (any shell): `sessvault <auth|list|serve|rm|doctor>`
- **MCP** (`stdio` server): `sessvault serve` exposes three tools

## When to use it

- The user asks you to read a page that requires their login (GitHub issues/PRs, dashboards, admin settings).
- You need authenticated content but must not see or handle cookies, tokens or localStorage.
- The user has a sessvault profile for the site, or asks you to set one up.

Don't use it for public pages - a plain fetch is cheaper and needs no profile.

## Quick start

```bash
sessvault auth github --url https://github.com/login --allow github.com,*.github.com   # opens a headed browser; log in, then close it
sessvault doctor      # browser, data dir, keyring/master key, profiles, headless smoke test
sessvault list        # profiles + allowed domains, no secrets
sessvault serve       # MCP server, read-only by default
```

- `SESSVAULT_MASTER_KEY_HEX` - 64 hex chars, only when the OS keyring is unavailable.
- `SESSVAULT_BROWSER_PATH` - override the Chrome/Chromium binary.
- `SESSVAULT_DATA_DIR` - override the vault data directory.

## The optimal loop

1. **Discover profiles** - `list_sessions` (MCP) or `sessvault list`.
2. **Fetch read-only** - `fetch_session_page` with `profile`, `url`, and `format: "markdown"` by default.
3. **Only write when the user needs interaction** - `run_session_steps` exists only when the server runs with `--write`; treat it as privileged.
4. **On expiry or missing session** - ask the user to re-auth: `sessvault auth <profile> --url <login-url> --allow <domains>`.

## Rules of thumb

- Never ask for or expose raw cookies, localStorage, Authorization headers or token values - the tool never returns them either.
- Stay within the profile's allowed domains; domain-locked enforcement is by design and applies to redirects, subresources, iframes and auth challenges.
- Prefer read-only fetches. Write steps are gated for a reason.
- If the keyring is unavailable, set `SESSVAULT_MASTER_KEY_HEX` rather than disabling encryption.

## Command map

| Goal | CLI | MCP tool |
|---|---|---|
| Capture a login session | `sessvault auth <profile> [--url ...] [--allow ...]` | - |
| List profiles | `sessvault list` | `list_sessions` |
| Fetch a page | - | `fetch_session_page` |
| Click/fill/wait then snapshot | `sessvault serve --write` | `run_session_steps` (write-gated) |
| Delete a profile | `sessvault rm <profile>` | - |
| Environment check | `sessvault doctor` | - |

## Troubleshooting

- **Keyring unavailable** - set `SESSVAULT_MASTER_KEY_HEX` (64 hex chars).
- **No browser found** - install Chrome/Chromium or set `SESSVAULT_BROWSER_PATH`.
- **Headed auth fails on Wayland** - ensure `DISPLAY`/`WAYLAND_DISPLAY` is available; close the browser window to save the capture.
- **Capture hangs** - press Ctrl+C in `sessvault auth`; snapshots have timeouts and failure detection.
- **Expired profile** - re-run `sessvault auth <profile>` (stored URL/allowlist are reused) or pass `--url`/`--allow` explicitly.

## For other agents

- **OpenCode**: add a local MCP server with command `["sessvault", "serve"]`; this repo also ships `.opencode/commands/sessvault.md`.
- **Claude Desktop / generic**: `{"mcpServers": {"sessvault": {"command": "sessvault", "args": ["serve"]}}}`.
- **Cursor**: same snippet in `.cursor/mcp.json`.
