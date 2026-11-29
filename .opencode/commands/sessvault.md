---
description: Use sessvault MCP tools for authenticated read-safe web access
---

Use the sessvault MCP tools to access authenticated web dashboards safely.

$ARGUMENTS

Rules:
- Prefer `list_sessions` first to discover available profiles and allowed domains.
- Use `fetch_session_page` for read-only page retrieval; request markdown output unless links are needed.
- Do not attempt to extract or expose raw cookies, localStorage, tokens, or secrets.
- Only use `run_session_steps` if the server was started with `--write` and the action is explicitly required.
- If a profile is expired or missing, instruct the user to run `sessvault auth <profile> --url <login-url> --allow <domains>`.
