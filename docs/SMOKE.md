# Smoke Tests

## Local (automated, requires Chrome)

```bash
# Unit/integration (default)
cargo test -q

# Real Chrome e2e smokes (ignored by default)
SESSVAULT_MASTER_KEY_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  cargo test -- --ignored --nocapture
```

Covers: auth capture, fetch, MCP stdio fetch, policy/redirect/iframe/auth-challenge guards.

## OpenCode local MCP wiring smoke

1. Build/install sessvault and ensure Chrome is available (`sessvault doctor`).
2. Use repo `opencode.json` or configure MCP:
   ```json
   {"mcp":{"sessvault":{"type":"local","command":["sessvault","serve"],"enabled":true}}}
   ```
3. Create a local test profile against a local or trusted site you control.
4. In OpenCode, call `list_sessions`, then `fetch_session_page` for an allowed URL.
5. Confirm response contains markdown/metadata and no raw cookie/localStorage/token values.

## Manual third-party authenticated smoke

Requires a real account you control and permission to automate.

1. `sessvault auth <profile> --url <login-url> --allow <domain,...>`
2. Complete login in headed browser; close window to save.
3. `sessvault doctor`
4. `sessvault serve` (read-only default)
5. From OpenCode/MCP client: `list_sessions` then `fetch_session_page` on an allowed authenticated page.
6. Verify: domain restrictions enforced, expired/missing profile errors are sanitized, no secrets in tool output.
7. Optional write smoke (explicit): restart with `sessvault serve --write`, run `run_session_steps` on a harmless page.

Do not record or commit credentials, cookies, localStorage dumps, or raw session artifacts.
