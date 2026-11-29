---
name: sessvault
description: Use sessvault for authenticated, read-safe web dashboard access via encrypted local browser session profiles and MCP tools.
---

# sessvault

Use this skill when a task requires authenticated web access through sessvault profiles or when configuring/debugging sessvault.

## Workflow

1. **Discover profiles** - call `list_sessions` (MCP) or run `sessvault list`.
2. **Read-only fetch** - use `fetch_session_page` with `profile`, `url`, and `format: "markdown"` by default.
3. **Write actions** - only use `run_session_steps` when the MCP server was started with `--write` and the user explicitly needs interaction.
4. **Expired/missing session** - ask the user to re-auth: `sessvault auth <profile> --url <login-url> --allow <domains>`.

## Safety

- Never expose raw cookies, localStorage, Authorization headers, or token values.
- Stay within profile allowed domains; domain-locked enforcement is by design.
- Prefer read-only fetches. Treat write steps as privileged.

## Troubleshooting

- Run `sessvault doctor`.
- Keyring issues: set `SESSVAULT_MASTER_KEY_HEX` (64 hex chars).
- Browser discovery: set `SESSVAULT_BROWSER_PATH`.
