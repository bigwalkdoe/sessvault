use crate::browser;
use crate::extract;
use crate::policy;
use crate::vault;
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt, model::*, service::RequestContext,
};
use serde_json::{Map, Value, json};
use std::sync::Arc;

#[derive(Clone)]
pub struct SessvaultServer {
    write_enabled: bool,
}

impl SessvaultServer {
    pub fn new(write_enabled: bool) -> Self {
        Self { write_enabled }
    }

    fn tool_list_sessions(&self) -> Tool {
        Tool::new(
            "list_sessions",
            "List available authenticated browser session profiles, their allowed domains, and expiration status. Never returns raw cookies or tokens.",
            Arc::new(Map::from_iter([
                ("type".to_string(), Value::String("object".to_string())),
                ("properties".to_string(), json!({})),
            ])),
        )
        .with_annotations(ToolAnnotations::new().read_only(true))
    }

    fn tool_fetch_session_page(&self) -> Tool {
        Tool::new(
            "fetch_session_page",
            "Fetch an authenticated web page using a stored session profile and return clean, token-compressed Markdown or extracted links.",
            Arc::new(schema_fetch_session_page()),
        )
        .with_annotations(ToolAnnotations::new().read_only(true))
    }

    fn tool_run_session_steps(&self) -> Tool {
        Tool::new(
            "run_session_steps",
            "Execute a bounded sequence of UI actions (click, fill, press, wait) inside an authenticated session and return the resulting Markdown snapshot.",
            Arc::new(schema_run_session_steps()),
        )
        .with_annotations(ToolAnnotations::new().read_only(false).destructive(true))
    }

    fn all_tools(&self) -> Vec<Tool> {
        let mut tools = vec![self.tool_list_sessions(), self.tool_fetch_session_page()];
        if self.write_enabled {
            tools.push(self.tool_run_session_steps());
        }
        tools
    }
}

fn schema_fetch_session_page() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("required".into(), json!(["profile", "url"]));
    m.insert("properties".into(), json!({
        "profile": { "type": "string", "description": "Name of the stored session profile" },
        "url": { "type": "string", "description": "Target URL (must match profile's allowed_domains)" },
        "wait_for_selector": { "type": "string", "description": "Optional CSS selector to wait for before extracting content" },
        "wait_ms": { "type": "integer", "default": 1500, "maximum": 15000, "description": "Extra settle delay after load in milliseconds" },
        "format": { "type": "string", "enum": ["markdown", "links"], "default": "markdown" },
        "max_chars": { "type": "integer", "default": 32000, "description": "Truncate output cleanly at character budget" }
    }));
    m
}

fn schema_run_session_steps() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("required".into(), json!(["profile", "url", "steps"]));
    m.insert(
        "properties".into(),
        json!({
            "profile": { "type": "string" },
            "url": { "type": "string" },
            "steps": {
                "type": "array",
                "maxItems": 20,
                "items": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": { "type": "string", "enum": ["click", "fill", "press", "wait"] },
                        "selector": { "type": "string" },
                        "value": { "type": "string" },
                        "ms": { "type": "integer", "maximum": 10000 }
                    }
                }
            }
        }),
    );
    m
}

impl ServerHandler for SessvaultServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(Implementation::new("sessvault", env!("CARGO_PKG_VERSION")))
        .with_instructions("sessvault provides authenticated, read-safe web access via stored browser session profiles. Use list_sessions to discover profiles, then fetch_session_page to retrieve content.")
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult {
            tools: self.all_tools(),
            next_cursor: None,
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.as_ref();
        let args = request.arguments.unwrap_or_default();
        let res: anyhow::Result<String> = match name {
            "list_sessions" => self.handle_list_sessions().await,
            "fetch_session_page" => self.handle_fetch_session_page(args).await,
            "run_session_steps" if self.write_enabled => self.handle_run_session_steps(args).await,
            _ => return Err(McpError::method_not_found::<CallToolRequestMethod>()),
        };
        match res {
            Ok(text) => Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into()),
            Err(e) => Ok(
                CallToolResult::error(vec![ContentBlock::text(sanitize_error(&e.to_string()))])
                    .into(),
            ),
        }
    }
}

impl SessvaultServer {
    async fn handle_list_sessions(&self) -> anyhow::Result<String> {
        let index = vault::store::read_index()?;
        let now = vault::store::now_epoch();
        let mut out = Vec::new();
        for (_, p) in index.profiles {
            let is_expired = p.earliest_expiry.map(|e| e < now).unwrap_or(false);
            out.push(json!({
                "name": p.name,
                "login_url": p.login_url,
                "allowed_domains": p.allowed_domains,
                "created_at": p.created_at,
                "updated_at": p.updated_at,
                "last_used_at": p.last_used_at,
                "earliest_expiry": p.earliest_expiry,
                "is_expired": is_expired,
            }));
        }
        Ok(serde_json::to_string_pretty(&out)?)
    }

    async fn handle_fetch_session_page(&self, args: Map<String, Value>) -> anyhow::Result<String> {
        let profile = arg_str(&args, "profile")?;
        let url = arg_str(&args, "url")?;
        let wait_for_selector = args.get("wait_for_selector").and_then(|v| v.as_str());
        let wait_ms = args
            .get("wait_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(1500)
            .min(15000);
        let format = args
            .get("format")
            .and_then(|v| v.as_str())
            .unwrap_or("markdown");
        let max_chars = (args
            .get("max_chars")
            .and_then(|v| v.as_u64())
            .unwrap_or(32000) as usize)
            .min(200_000);

        vault::store::validate_profile_name(&profile)?;
        let index = vault::store::read_index()?;
        let meta = index
            .profiles
            .get(&profile)
            .ok_or_else(|| anyhow::anyhow!("profile not found: {}", profile))?;
        let parsed = policy::parse_url(&url)?;
        if !policy::is_allowed(&parsed, &meta.allowed_domains) {
            return Err(anyhow::anyhow!(
                "policy denied: url '{}' not in allowed domains",
                url
            ));
        }

        let state = vault::store::read_profile(&profile)?;
        let fetch = tokio::time::timeout(
            std::time::Duration::from_secs(45),
            browser::cdp::fetch_with_session(
                &url,
                &meta.allowed_domains,
                &state,
                wait_for_selector,
                wait_ms,
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timeout after 45s"))??;

        // Write back refreshed state
        vault::store::write_profile_atomic(&profile, &fetch.state)?;
        let mut index = vault::store::read_index()?;
        if let Some(p) = index.profiles.get_mut(&profile) {
            p.last_used_at = Some(vault::store::now_epoch());
            p.updated_at = vault::store::now_epoch();
            p.earliest_expiry = fetch
                .state
                .cookies
                .iter()
                .filter_map(|c| c.expires)
                .filter(|e| *e > 0.0)
                .map(|e| e as i64)
                .min();
        }
        vault::store::write_index_atomic(&index)?;

        let out = match format {
            "links" => extract::markdown::html_to_links(&fetch.html, &fetch.final_url, max_chars),
            _ => extract::markdown::html_to_markdown(&fetch.html, max_chars),
        };
        Ok(format!("URL: {}\n\n{}", fetch.final_url, out))
    }

    async fn handle_run_session_steps(&self, args: Map<String, Value>) -> anyhow::Result<String> {
        let profile = arg_str(&args, "profile")?;
        let url = arg_str(&args, "url")?;
        let steps_val = args
            .get("steps")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing steps"))?;
        let steps: Vec<crate::browser::actions::Step> =
            serde_json::from_value(steps_val).map_err(|e| anyhow::anyhow!("invalid steps: {e}"))?;
        if steps.len() > 20 {
            return Err(anyhow::anyhow!("too many steps (max 20)"));
        }

        vault::store::validate_profile_name(&profile)?;
        let index = vault::store::read_index()?;
        let meta = index
            .profiles
            .get(&profile)
            .ok_or_else(|| anyhow::anyhow!("profile not found: {}", profile))?;
        let parsed = policy::parse_url(&url)?;
        if !policy::is_allowed(&parsed, &meta.allowed_domains) {
            return Err(anyhow::anyhow!(
                "policy denied: url '{}' not in allowed domains",
                url
            ));
        }

        let state = vault::store::read_profile(&profile)?;
        let fetch = tokio::time::timeout(
            std::time::Duration::from_secs(45),
            crate::browser::cdp::run_session_steps_with_session(
                &url,
                &meta.allowed_domains,
                &state,
                &steps,
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timeout after 45s"))??;

        vault::store::write_profile_atomic(&profile, &fetch.state)?;
        let mut index = vault::store::read_index()?;
        if let Some(p) = index.profiles.get_mut(&profile) {
            p.last_used_at = Some(vault::store::now_epoch());
            p.updated_at = vault::store::now_epoch();
            p.earliest_expiry = fetch
                .state
                .cookies
                .iter()
                .filter_map(|c| c.expires)
                .filter(|e| *e > 0.0)
                .map(|e| e as i64)
                .min();
        }
        vault::store::write_index_atomic(&index)?;

        let out = extract::markdown::html_to_markdown(&fetch.html, 32000);
        Ok(format!("URL: {}\n\n{}", fetch.final_url, out))
    }
}

fn arg_str(args: &Map<String, Value>, key: &str) -> anyhow::Result<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("missing or invalid argument: {}", key))
}

pub fn sanitize_error(msg: &str) -> String {
    let mut out = msg.to_string();

    // Redact header-like sensitive values: "Authorization: ...", "Cookie: ...", "Set-Cookie: ..."
    out = redact_header_values(&out);
    // Redact Bearer tokens anywhere
    out = redact_bearer_tokens(&out);
    // Redact sensitive key=value/key: value/json "key":"value" patterns
    out = redact_sensitive_pairs(&out);
    // Redact obvious storage markers that may be followed by values
    for pat in ["localStorage", "sessionStorage"] {
        out = out.replace(pat, "[redacted]");
    }
    // Redact long hex/base64url token-like strings
    out = redact_long_secrets(&out);

    if out.len() > 500 {
        let mut end = 500;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str("...");
    }
    out
}

fn redact_header_values(s: &str) -> String {
    let lower = s.to_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < s.len() {
        let rest = &lower[i..];
        let header = ["set-cookie:", "authorization:", "cookie:", "x-api-key:"]
            .iter()
            .find(|h| rest.starts_with(*h));
        if let Some(h) = header {
            out.push_str("[redacted-header]: [redacted]");
            i += h.len();
            // skip value until line break
            while i < s.len() {
                let ch = s[i..].chars().next().unwrap();
                i += ch.len_utf8();
                if ch == '\n' || ch == '\r' {
                    out.push(ch);
                    break;
                }
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_bearer_tokens(s: &str) -> String {
    let lower = s.to_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < s.len() {
        let rest = &lower[i..];
        if rest.starts_with("bearer ") {
            out.push_str("[redacted-bearer]");
            i += "bearer ".len();
            while i < s.len() {
                let ch = s[i..].chars().next().unwrap();
                if ch.is_whitespace()
                    || ch == '"'
                    || ch == '\''
                    || ch == ','
                    || ch == ';'
                    || ch == ')'
                {
                    break;
                }
                i += ch.len_utf8();
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_sensitive_key(key: &str) -> bool {
    matches!(
        key,
        "session"
            | "token"
            | "auth"
            | "password"
            | "secret"
            | "key"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "jwt"
            | "api_key"
            | "apikey"
            | "cookie"
            | "set-cookie"
            | "authorization"
    )
}

fn redact_sensitive_pairs(s: &str) -> String {
    let bytes = s.as_bytes();
    let lower = s.to_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if ch.is_ascii_alphabetic() || ch == '_' || ch == '-' {
            // read identifier
            let start = i;
            while i < bytes.len() {
                let c = s[i..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            let ident = &lower[start..i];
            // normalize key token: take last segment after dot, keep as-is
            let key = ident.rsplit('.').next().unwrap_or(ident);
            // look ahead for = or : or ":"
            let mut j = i;
            while j < bytes.len() {
                let c = s[j..].chars().next().unwrap();
                if c == ' ' || c == '\t' {
                    j += c.len_utf8();
                } else {
                    break;
                }
            }
            let mut is_pair = false;
            let mut delim_len = 0;
            if j < bytes.len() {
                let cj = s[j..].chars().next().unwrap();
                if cj == '=' || cj == ':' {
                    is_pair = true;
                    delim_len = 1;
                }
            }
            if is_pair && is_sensitive_key(key) {
                out.push_str(&s[start..i]);
                // include whitespace between key and delim
                out.push_str(&s[i..j + delim_len]);
                i = j + delim_len;
                // skip whitespace after delim
                while i < bytes.len() {
                    let c = s[i..].chars().next().unwrap();
                    if c == ' ' || c == '\t' {
                        out.push(c);
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                // skip quoted or unquoted value
                if i < bytes.len() {
                    let q = s[i..].chars().next().unwrap();
                    if q == '"' || q == '\'' {
                        out.push(q);
                        i += q.len_utf8();
                        out.push_str("[redacted]");
                        while i < bytes.len() {
                            let c = s[i..].chars().next().unwrap();
                            i += c.len_utf8();
                            if c == q {
                                out.push(c);
                                break;
                            }
                            if c == '\\' && i < bytes.len() {
                                let n = s[i..].chars().next().unwrap();
                                i += n.len_utf8();
                            }
                        }
                    } else {
                        out.push_str("[redacted]");
                        while i < bytes.len() {
                            let c = s[i..].chars().next().unwrap();
                            if c.is_whitespace()
                                || c == ';'
                                || c == '&'
                                || c == ','
                                || c == ')'
                                || c == '}'
                                || c == ']'
                            {
                                break;
                            }
                            i += c.len_utf8();
                        }
                    }
                } else {
                    out.push_str("[redacted]");
                }
            } else {
                out.push_str(&s[start..i]);
            }
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_long_secrets(s: &str) -> String {
    let mut out = String::new();
    let mut buf = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            buf.push(ch);
        } else {
            if is_secret_token(&buf) {
                out.push_str("[redacted-token]");
            } else {
                out.push_str(&buf);
            }
            buf.clear();
            out.push(ch);
        }
    }
    if is_secret_token(&buf) {
        out.push_str("[redacted-token]");
    } else {
        out.push_str(&buf);
    }
    out
}

fn is_secret_token(s: &str) -> bool {
    if s.len() < 40 {
        return false;
    }
    let has_hex = s.chars().all(|c| c.is_ascii_hexdigit());
    let has_b64ish = s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    let digit_count = s.chars().filter(|c| c.is_ascii_digit()).count();
    let alpha_count = s.chars().filter(|c| c.is_ascii_alphabetic()).count();
    // Long pure hex is very likely a key/token/hash; mixed long base64url with both alpha+digit also likely token.
    has_hex || (has_b64ish && digit_count > 0 && alpha_count > 0)
}

pub async fn run(write_enabled: bool) -> anyhow::Result<()> {
    let server = SessvaultServer::new(write_enabled);
    let transport = rmcp::transport::io::stdio();
    let running = server
        .serve(transport)
        .await
        .map_err(|e| anyhow::anyhow!("MCP serve error: {e}"))?;
    running.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sanitize_error;

    #[test]
    fn redacts_cookie_and_auth_headers() {
        let msg = "failed: Set-Cookie: session=abc; Authorization: Bearer secret";
        let out = sanitize_error(msg);
        assert!(!out.contains("Set-Cookie"));
        assert!(!out.contains("Authorization"));
        assert!(!out.contains("Bearer "));
        assert!(out.contains("[redacted]"));
    }

    #[test]
    fn truncates_long_errors() {
        let msg = "x".repeat(1000);
        let out = sanitize_error(&msg);
        assert!(out.len() <= 503);
        assert!(out.ends_with("..."));
    }

    #[test]
    fn truncates_on_utf8_boundary() {
        // Use spaces so redact_long_secrets does not collapse the payload into a token.
        let msg = "a b ".repeat(200) + "é" + "bbbb";
        let out = sanitize_error(&msg);
        assert!(out.ends_with("..."));
        assert!(out.is_char_boundary(out.len()));
    }

    #[test]
    fn redacts_sensitive_kv_and_hex() {
        let msg = "err token=abc123def456 access_token=xyz&ok=1 secret=0123456789abcdef0123456789abcdef0123456789abcdef";
        let out = sanitize_error(msg);
        assert!(!out.contains("abc123def456"));
        assert!(!out.contains("xyz&") || !out.contains("xyz"));
        assert!(!out.contains("0123456789abcdef0123456789abcdef0123456789abcdef"));
        assert!(out.contains("[redacted"));
    }

    #[test]
    fn redacts_bearer_and_json_secret_values() {
        let msg = r#"upstream error: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig {"access_token":"supersecretvalue","password":"pw123"}"#;
        let out = sanitize_error(msg);
        assert!(!out.contains("supersecretvalue"));
        assert!(!out.contains("pw123"));
        assert!(!out.contains("eyJhbGciOiJIUzI1NiJ9.secret.sig"));
        assert!(!out.to_lowercase().contains("bearer eyj"));
    }

    #[test]
    fn redacts_long_token_like_strings() {
        let token = "A".repeat(24) + &"0123456789".repeat(4); // 64 chars mixed alpha+digit
        let msg = format!("cdp error: {token}");
        let out = sanitize_error(&msg);
        assert!(!out.contains(&token));
        assert!(out.contains("[redacted-token]"));
    }
}
