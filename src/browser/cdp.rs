use crate::error::{Result, SessvaultError};
use crate::policy;
use crate::vault::model::{OriginStorage, SerializableCookie, VaultStorageState};
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::fetch::{
    AuthChallengeResponse, AuthChallengeResponseResponse, ContinueRequestParams,
    ContinueWithAuthParams, EnableParams as FetchEnableParams, EventAuthRequired,
    EventRequestPaused, FailRequestParams, RequestPattern, RequestStage,
};
use chromiumoxide::cdp::browser_protocol::network::{
    CookieParam, ErrorReason, SetBypassServiceWorkerParams,
};
use chromiumoxide::cdp::browser_protocol::target::SetAutoAttachParams;
use chromiumoxide::page::Page;
use futures::StreamExt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use url::Url;

use super::launcher::{TempDir, discover_browser};

fn cookie_to_serializable(
    c: &chromiumoxide::cdp::browser_protocol::network::Cookie,
) -> SerializableCookie {
    SerializableCookie {
        name: c.name.clone(),
        value: c.value.clone(),
        domain: c.domain.clone(),
        path: c.path.clone(),
        expires: Some(c.expires),
        http_only: c.http_only,
        secure: c.secure,
        same_site: c.same_site.as_ref().map(|s| format!("{:?}", s)),
    }
}

pub async fn snapshot_state(
    browser: &Browser,
    allowed_domains: &[String],
) -> Result<VaultStorageState> {
    let cookies = browser
        .get_cookies()
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let cookies: Vec<SerializableCookie> = cookies
        .iter()
        .filter(|c| {
            let dom = c.domain.trim_start_matches('.').to_lowercase();
            allowed_domains
                .iter()
                .any(|p| policy::domain_matches(p, &dom))
        })
        .map(cookie_to_serializable)
        .collect();

    let mut origins: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    if let Ok(pages) = browser.pages().await {
        for page in pages {
            let url = match page.url().await {
                Ok(Some(u)) => u,
                _ => continue,
            };
            let Ok(parsed) = Url::parse(&url) else {
                continue;
            };
            if !policy::is_allowed(&parsed, allowed_domains) {
                continue;
            }
            let origin = parsed.origin().ascii_serialization();
            let js = r#"(() => { try { const o={}; for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i); o[k]=localStorage.getItem(k);} return JSON.stringify(o);} catch(e){return "{}";} })()"#;
            if let Ok(eval) = page.evaluate(js).await {
                if let Ok(s) = eval.into_value::<String>() {
                    if let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(&s) {
                        let entry = origins.entry(origin).or_default();
                        for (k, v) in map {
                            entry.insert(k, v);
                        }
                    }
                }
            }
        }
    }

    Ok(VaultStorageState {
        cookies,
        origins: origins
            .into_iter()
            .map(|(origin, local_storage)| OriginStorage {
                origin,
                local_storage,
            })
            .collect(),
    })
}

pub async fn capture_auth_session(
    login_url: &str,
    allowed_domains: &[String],
) -> Result<VaultStorageState> {
    let bin = discover_browser()?;
    let _tmp = TempDir::new("sessvault-auth")?;
    let config = BrowserConfig::builder()
        .chrome_executable(&bin)
        .user_data_dir(&_tmp.path)
        .with_head()
        .disable_default_args()
        .arg("no-first-run")
        .arg("no-default-browser-check")
        .arg("disable-dev-shm-usage")
        .arg("disable-blink-features=AutomationControlled")
        .window_size(1280, 900)
        .build()
        .map_err(SessvaultError::Browser)?;
    let (browser, mut handler) = Browser::launch(config)
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;

    let (handler_done_tx, mut handler_done_rx) = tokio::sync::oneshot::channel::<()>();
    let handler_task = tokio::spawn(async move {
        while handler.next().await.is_some() {}
        let _ = handler_done_tx.send(());
    });

    let page = browser
        .new_page(login_url)
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        page.wait_for_navigation(),
    )
    .await;

    let latest: Arc<Mutex<Option<VaultStorageState>>> = Arc::new(Mutex::new(None));
    let mut snap_interval = tokio::time::interval(std::time::Duration::from_secs(2));
    snap_interval.tick().await;

    let mut ctrl_c = Box::pin(tokio::signal::ctrl_c());
    let mut closed = false;
    let mut snap_failures = 0u32;

    loop {
        tokio::select! {
            _ = &mut handler_done_rx => { closed = true; break; }
            _ = snap_interval.tick() => {
                match tokio::time::timeout(std::time::Duration::from_secs(5), snapshot_state(&browser, allowed_domains)).await {
                    Ok(Ok(state)) => { snap_failures = 0; *latest.lock().await = Some(state); }
                    _ => {
                        snap_failures += 1;
                        eprintln!("[sessvault] snapshot failed ({}/3)", snap_failures);
                        if snap_failures >= 3 { closed = true; break; }
                    }
                }
            }
            _ = &mut ctrl_c => {
                eprintln!("Ctrl+C received, capturing session...");
                break;
            }
        }
    }

    if closed {
        eprintln!("Browser closed, using last captured snapshot...");
    }
    eprintln!("[sessvault] capture loop exited, finalizing...");

    let final_state = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        snapshot_state(&browser, allowed_domains),
    )
    .await
    .ok()
    .and_then(|r| r.ok());
    let state = final_state.or_else(|| latest.try_lock().ok().and_then(|g| g.clone()));
    handler_task.abort();
    let mut browser = browser;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), browser.close()).await;
    state.ok_or_else(|| SessvaultError::Browser("failed to capture session state".into()))
}

pub struct FetchResult {
    pub html: String,
    pub final_url: String,
    pub state: VaultStorageState,
}

async fn raw_send(
    ws: &mut async_tungstenite::WebSocketStream<async_tungstenite::tokio::ConnectStream>,
    id: &mut i64,
    method: &str,
    params: serde_json::Value,
    session_id: Option<&str>,
) -> anyhow::Result<()> {
    let mut msg = serde_json::json!({"id": *id, "method": method, "params": params});
    if let Some(sid) = session_id {
        msg["sessionId"] = serde_json::Value::String(sid.to_string());
    }
    *id += 1;
    ws.send(async_tungstenite::tungstenite::Message::Text(
        msg.to_string().into(),
    ))
    .await?;
    Ok(())
}

fn spawn_raw_cdp_fetch_guard(
    debug_ws_url: String,
    allowed_domains: Vec<String>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _ = run_raw_cdp_fetch_guard(debug_ws_url, allowed_domains).await;
    })
}

async fn run_raw_cdp_fetch_guard(
    debug_ws_url: String,
    allowed_domains: Vec<String>,
) -> anyhow::Result<()> {
    use async_tungstenite::tokio::connect_async;
    use async_tungstenite::tungstenite::Message;

    let (mut ws, _) = connect_async(&debug_ws_url).await?;
    let mut next_id: i64 = 1;

    raw_send(
        &mut ws,
        &mut next_id,
        "Target.setAutoAttach",
        serde_json::json!({
            "autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true
        }),
        None,
    )
    .await?;
    raw_send(
        &mut ws,
        &mut next_id,
        "Target.setDiscoverTargets",
        serde_json::json!({"discover": true}),
        None,
    )
    .await?;

    while let Some(msg) = ws.next().await {
        let msg = match msg {
            Ok(Message::Text(t)) => t.to_string(),
            Ok(Message::Close(_)) => break,
            Ok(_) => continue,
            Err(_) => break,
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&msg) else {
            continue;
        };
        let Some(method) = v.get("method").and_then(|m| m.as_str()) else {
            continue;
        };
        let session_id = v.get("sessionId").and_then(|s| s.as_str());
        let params = v.get("params").cloned().unwrap_or(serde_json::Value::Null);

        match method {
            "Target.attachedToTarget" => {
                let sid = params
                    .get("sessionId")
                    .and_then(|s| s.as_str())
                    .or_else(|| {
                        params
                            .pointer("/targetInfo/targetId")
                            .and_then(|s| s.as_str())
                    });
                if let Some(sid) = sid {
                    let _ = raw_send(
                        &mut ws,
                        &mut next_id,
                        "Fetch.enable",
                        serde_json::json!({
                            "patterns": [{"urlPattern":"*", "requestStage":"Request"}],
                            "handleAuthRequests": true
                        }),
                        Some(sid),
                    )
                    .await;
                    let _ = raw_send(
                        &mut ws,
                        &mut next_id,
                        "Network.setBypassServiceWorker",
                        serde_json::json!({"bypass": true}),
                        Some(sid),
                    )
                    .await;
                }
            }
            "Fetch.requestPaused" => {
                let req_url = params
                    .pointer("/request/url")
                    .and_then(|u| u.as_str())
                    .unwrap_or("");
                let req_id = params
                    .get("requestId")
                    .and_then(|r| r.as_str())
                    .unwrap_or("");
                let allowed = Url::parse(req_url)
                    .map(|u| policy::is_allowed(&u, &allowed_domains))
                    .unwrap_or(false);
                if allowed {
                    let _ = raw_send(
                        &mut ws,
                        &mut next_id,
                        "Fetch.continueRequest",
                        serde_json::json!({"requestId": req_id}),
                        session_id,
                    )
                    .await;
                } else {
                    let _ = raw_send(
                        &mut ws,
                        &mut next_id,
                        "Fetch.failRequest",
                        serde_json::json!({"requestId": req_id, "errorReason": "BlockedByClient"}),
                        session_id,
                    )
                    .await;
                }
            }
            "Fetch.authRequired" => {
                let req_id = params
                    .get("requestId")
                    .and_then(|r| r.as_str())
                    .unwrap_or("");
                let _ = raw_send(
                    &mut ws,
                    &mut next_id,
                    "Fetch.continueWithAuth",
                    serde_json::json!({
                        "requestId": req_id,
                        "authChallengeResponse": {"response": "CancelAuth"}
                    }),
                    session_id,
                )
                .await;
            }
            _ => {}
        }
    }
    Ok(())
}

async fn install_page_guard(page: &Page, allowed_domains: &[String]) {
    let allowed = allowed_domains.to_vec();
    let gp = page.clone();
    let _ = page.execute(SetBypassServiceWorkerParams::new(true)).await;
    if let Ok(mut pev) = page.event_listener::<EventRequestPaused>().await {
        tokio::spawn(async move {
            while let Some(ev) = pev.next().await {
                let req_url = ev.request.url.clone();
                let ok = Url::parse(&req_url)
                    .map(|u| policy::is_allowed(&u, &allowed))
                    .unwrap_or(false);
                if ok {
                    let _ = gp
                        .execute(ContinueRequestParams::new(ev.request_id.clone()))
                        .await;
                } else {
                    let _ = gp
                        .execute(FailRequestParams::new(
                            ev.request_id.clone(),
                            ErrorReason::BlockedByClient,
                        ))
                        .await;
                }
            }
        });
    }
    if let Ok(mut aev) = page.event_listener::<EventAuthRequired>().await {
        let ap = page.clone();
        tokio::spawn(async move {
            while let Some(ev) = aev.next().await {
                let _ = ap
                    .execute(ContinueWithAuthParams::new(
                        ev.request_id.clone(),
                        AuthChallengeResponse::new(AuthChallengeResponseResponse::CancelAuth),
                    ))
                    .await;
            }
        });
    }
    let patterns = vec![
        RequestPattern::builder()
            .url_pattern("*")
            .request_stage(RequestStage::Request)
            .build(),
    ];
    let _ = page
        .execute(
            FetchEnableParams::builder()
                .patterns(patterns)
                .handle_auth_requests(true)
                .build(),
        )
        .await;
}

pub async fn fetch_with_session(
    target_url: &str,
    allowed_domains: &[String],
    state: &VaultStorageState,
    wait_for_selector: Option<&str>,
    wait_ms: u64,
) -> Result<FetchResult> {
    let target = policy::parse_url(target_url)?;
    if !policy::is_allowed(&target, allowed_domains) {
        return Err(SessvaultError::PolicyDenied(format!(
            "url '{}' is not in allowed domains",
            target_url
        )));
    }

    let bin = discover_browser()?;
    let _tmp = TempDir::new("sessvault-fetch")?;
    let config = BrowserConfig::builder()
        .chrome_executable(&bin)
        .user_data_dir(&_tmp.path)
        .disable_default_args()
        .arg("headless=new")
        .arg("no-first-run")
        .arg("no-default-browser-check")
        .arg("disable-dev-shm-usage")
        .arg("disable-blink-features=AutomationControlled")
        .build()
        .map_err(SessvaultError::Browser)?;

    let (browser, mut handler) = Browser::launch(config)
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let handler_task = tokio::spawn(async move { while handler.next().await.is_some() {} });
    let raw_guard = spawn_raw_cdp_fetch_guard(
        browser.websocket_address().clone(),
        allowed_domains.to_vec(),
    );

    let page = browser
        .new_page("about:blank")
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;

    // Best-effort: auto-attach to OOPIF/worker targets so they appear in pages().
    let _ = browser
        .execute(
            SetAutoAttachParams::builder()
                .auto_attach(true)
                .wait_for_debugger_on_start(false)
                .flatten(true)
                .build()
                .map_err(SessvaultError::Browser)?,
        )
        .await;

    // Install request guard for domain allowlist
    let allowed = allowed_domains.to_vec();
    let guard_page = page.clone();
    let mut paused_events = page
        .event_listener::<EventRequestPaused>()
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let guard = tokio::spawn(async move {
        while let Some(ev) = paused_events.next().await {
            let req_url = ev.request.url.clone();
            let allowed_req = Url::parse(&req_url)
                .map(|u| policy::is_allowed(&u, &allowed))
                .unwrap_or(false);
            // request paused - guard allows or blocks
            if allowed_req {
                if let Err(e) = guard_page
                    .execute(ContinueRequestParams::new(ev.request_id.clone()))
                    .await
                {
                    eprintln!("[sessvault-debug] continue err: {}", e);
                }
            } else {
                if let Err(e) = guard_page
                    .execute(FailRequestParams::new(
                        ev.request_id.clone(),
                        ErrorReason::BlockedByClient,
                    ))
                    .await
                {
                    eprintln!("[sessvault-debug] fail err: {}", e);
                }
            }
        }
    });

    // Enable Fetch interception
    let _ = page.execute(SetBypassServiceWorkerParams::new(true)).await;
    let patterns = vec![
        RequestPattern::builder()
            .url_pattern("*")
            .request_stage(RequestStage::Request)
            .build(),
    ];
    page.execute(
        FetchEnableParams::builder()
            .patterns(patterns)
            .handle_auth_requests(true)
            .build(),
    )
    .await
    .map_err(|e| SessvaultError::Browser(e.to_string()))?;

    // Cancel auth challenges (read-safe default)
    let mut auth_events = page
        .event_listener::<EventAuthRequired>()
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let auth_page = page.clone();
    let auth_guard = tokio::spawn(async move {
        while let Some(ev) = auth_events.next().await {
            let _ = auth_page
                .execute(ContinueWithAuthParams::new(
                    ev.request_id.clone(),
                    AuthChallengeResponse::new(AuthChallengeResponseResponse::CancelAuth),
                ))
                .await;
        }
    });

    // Inject localStorage for allowed origins before navigation
    for origin_state in &state.origins {
        let origin = origin_state.origin.clone();
        if let Ok(origin_url) = Url::parse(&origin) {
            if !policy::is_allowed(&origin_url, allowed_domains) {
                continue;
            }
        }
        let map_json =
            serde_json::to_string(&origin_state.local_storage).unwrap_or_else(|_| "{}".into());
        let script = format!(
            r#"(function() {{ try {{ if (window.location.origin === {origin_json}) {{ const d = {data}; for (const k in d) {{ localStorage.setItem(k, d[k]); }} }} }} catch(e) {{}} }})();"#,
            origin_json = serde_json::to_string(&origin).unwrap_or_else(|_| "\"\"".into()),
            data = map_json
        );
        let params = chromiumoxide::cdp::browser_protocol::page::AddScriptToEvaluateOnNewDocumentParams::builder()
            .source(script)
            .build()
            .map_err(|e| SessvaultError::Browser(e.to_string()))?;
        let _ = page.execute(params).await;
    }

    // Set cookies
    if !state.cookies.is_empty() {
        use chromiumoxide::cdp::browser_protocol::network::CookieSameSite as SS;
        let cookie_params: Vec<CookieParam> = state
            .cookies
            .iter()
            .map(|c| {
                let mut b = CookieParam::builder();
                b = b
                    .name(c.name.clone())
                    .value(c.value.clone())
                    .domain(c.domain.clone())
                    .path(c.path.clone());
                if let Some(exp) = c.expires {
                    b = b.expires(
                        chromiumoxide::cdp::browser_protocol::network::TimeSinceEpoch::new(exp),
                    );
                }
                b = b.http_only(c.http_only).secure(c.secure);
                if let Some(ss) = &c.same_site {
                    let v = match ss.as_str() {
                        "Strict" => SS::Strict,
                        "None" => SS::None,
                        _ => SS::Lax,
                    };
                    b = b.same_site(v);
                }
                b.build().unwrap()
            })
            .collect();
        let _ = page.set_cookies(cookie_params).await;
    }

    // Navigate with best-effort guard installation for newly attached targets/OOPIF pages.
    let mut seen_targets = std::collections::HashSet::new();
    seen_targets.insert(page.target_id().as_ref().to_string());
    let nav_result = {
        let goto_fut = page.goto(target_url);
        tokio::pin!(goto_fut);
        let mut nav_done = None;
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                res = &mut goto_fut, if nav_done.is_none() => {
                    nav_done = Some(res);
                }
                _ = tick.tick() => {
                    if let Ok(pages) = browser.pages().await {
                        for p in pages {
                            let id = p.target_id().as_ref().to_string();
                            if seen_targets.insert(id) {
                                install_page_guard(&p, allowed_domains).await;
                            }
                        }
                    }
                    if nav_done.is_some() {
                        break;
                    }
                }
            }
            if nav_done.is_some() {
                // one more drain pass after nav completes
                if let Ok(pages) = browser.pages().await {
                    for p in pages {
                        let id = p.target_id().as_ref().to_string();
                        if seen_targets.insert(id) {
                            install_page_guard(&p, allowed_domains).await;
                        }
                    }
                }
                break;
            }
        }
        nav_done.unwrap_or(Err(chromiumoxide::error::CdpError::msg(
            "navigation missing result",
        )))
    };
    if let Err(e) = nav_result {
        guard.abort();
        auth_guard.abort();
        handler_task.abort();
        raw_guard.abort();
        let mut browser = browser;
        let _ = browser.close().await;
        return Err(SessvaultError::Browser(format!("navigation failed: {e}")));
    }

    // Wait for selector or settle, while installing guards on late-attached targets.
    if let Some(sel) = wait_for_selector {
        let _ = tokio::time::timeout(Duration::from_secs(10), page.find_element(sel)).await;
    }
    let wait_ms = wait_ms.min(15_000);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
    loop {
        if let Ok(pages) = browser.pages().await {
            for p in pages {
                let id = p.target_id().as_ref().to_string();
                if seen_targets.insert(id) {
                    install_page_guard(&p, allowed_domains).await;
                }
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remain = deadline.saturating_duration_since(now);
        tokio::time::sleep(std::cmp::min(remain, Duration::from_millis(250))).await;
    }

    // Validate final URL
    let final_url = page
        .url()
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?
        .unwrap_or_else(|| target_url.to_string());
    let final_parsed =
        Url::parse(&final_url).map_err(|e| SessvaultError::InvalidUrl(e.to_string()))?;
    if !policy::is_allowed(&final_parsed, allowed_domains) {
        guard.abort();
        auth_guard.abort();
        handler_task.abort();
        raw_guard.abort();
        let mut browser = browser;
        let _ = browser.close().await;
        return Err(SessvaultError::PolicyDenied(format!(
            "final url '{}' after redirect is not in allowed domains",
            final_url
        )));
    }

    // Extract HTML
    let html: String = page
        .evaluate("document.documentElement.outerHTML")
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?
        .into_value()
        .unwrap_or_default();

    // Best-effort: visit known origins to capture localStorage not present on current pages
    for origin_state in state.origins.iter().take(5) {
        if let Ok(origin_url) = Url::parse(&origin_state.origin) {
            if !policy::is_allowed(&origin_url, allowed_domains) {
                continue;
            }
            let origin = origin_url.origin().ascii_serialization();
            let final_origin = Url::parse(&final_url)
                .ok()
                .map(|u| u.origin().ascii_serialization());
            if final_origin.as_deref() == Some(&origin) {
                continue;
            }
            if let Ok(p) = browser.new_page("about:blank").await {
                install_page_guard(&p, allowed_domains).await;
                let _ = tokio::time::timeout(Duration::from_secs(5), p.goto(origin.as_str())).await;
                let _ = tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = p.close().await;
            }
        }
    }

    // Capture refreshed state
    let new_state = snapshot_state(&browser, allowed_domains)
        .await
        .unwrap_or_else(|_| state.clone());

    guard.abort();
    auth_guard.abort();
    handler_task.abort();
    raw_guard.abort();
    let mut browser = browser;
    let _ = browser.close().await;

    Ok(FetchResult {
        html,
        final_url,
        state: new_state,
    })
}

pub async fn run_session_steps_with_session(
    target_url: &str,
    allowed_domains: &[String],
    state: &VaultStorageState,
    steps: &[super::actions::Step],
) -> Result<FetchResult> {
    let target = policy::parse_url(target_url)?;
    if !policy::is_allowed(&target, allowed_domains) {
        return Err(SessvaultError::PolicyDenied(format!(
            "url '{}' is not in allowed domains",
            target_url
        )));
    }
    let bin = discover_browser()?;
    let _tmp = TempDir::new("sessvault-run")?;
    let config = BrowserConfig::builder()
        .chrome_executable(&bin)
        .user_data_dir(&_tmp.path)
        .disable_default_args()
        .arg("headless=new")
        .arg("no-first-run")
        .arg("no-default-browser-check")
        .arg("disable-dev-shm-usage")
        .arg("disable-blink-features=AutomationControlled")
        .build()
        .map_err(SessvaultError::Browser)?;

    let (browser, mut handler) = Browser::launch(config)
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let handler_task = tokio::spawn(async move { while handler.next().await.is_some() {} });
    let raw_guard = spawn_raw_cdp_fetch_guard(
        browser.websocket_address().clone(),
        allowed_domains.to_vec(),
    );
    let page = browser
        .new_page("about:blank")
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;

    // Best-effort: auto-attach to OOPIF/worker targets so they appear in pages().
    let _ = browser
        .execute(
            SetAutoAttachParams::builder()
                .auto_attach(true)
                .wait_for_debugger_on_start(false)
                .flatten(true)
                .build()
                .map_err(SessvaultError::Browser)?,
        )
        .await;

    // Request guard
    let allowed = allowed_domains.to_vec();
    let guard_page = page.clone();
    let mut paused_events = page
        .event_listener::<EventRequestPaused>()
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let guard = tokio::spawn(async move {
        while let Some(ev) = paused_events.next().await {
            let req_url = ev.request.url.clone();
            let allowed_req = Url::parse(&req_url)
                .map(|u| policy::is_allowed(&u, &allowed))
                .unwrap_or(false);
            if allowed_req {
                let _ = guard_page
                    .execute(ContinueRequestParams::new(ev.request_id.clone()))
                    .await;
            } else {
                let _ = guard_page
                    .execute(FailRequestParams::new(
                        ev.request_id.clone(),
                        ErrorReason::BlockedByClient,
                    ))
                    .await;
            }
        }
    });
    let _ = page.execute(SetBypassServiceWorkerParams::new(true)).await;
    let patterns = vec![
        RequestPattern::builder()
            .url_pattern("*")
            .request_stage(RequestStage::Request)
            .build(),
    ];
    page.execute(
        FetchEnableParams::builder()
            .patterns(patterns)
            .handle_auth_requests(true)
            .build(),
    )
    .await
    .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let mut auth_events = page
        .event_listener::<EventAuthRequired>()
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?;
    let auth_page = page.clone();
    let auth_guard = tokio::spawn(async move {
        while let Some(ev) = auth_events.next().await {
            let _ = auth_page
                .execute(ContinueWithAuthParams::new(
                    ev.request_id.clone(),
                    AuthChallengeResponse::new(AuthChallengeResponseResponse::CancelAuth),
                ))
                .await;
        }
    });

    // Inject localStorage
    for origin_state in &state.origins {
        let origin = origin_state.origin.clone();
        if let Ok(origin_url) = Url::parse(&origin) {
            if !policy::is_allowed(&origin_url, allowed_domains) {
                continue;
            }
        }
        let map_json =
            serde_json::to_string(&origin_state.local_storage).unwrap_or_else(|_| "{}".into());
        let script = format!(
            r#"(function() {{ try {{ if (window.location.origin === {origin_json}) {{ const d = {data}; for (const k in d) {{ localStorage.setItem(k, d[k]); }} }} }} catch(e) {{}} }})();"#,
            origin_json = serde_json::to_string(&origin).unwrap_or_else(|_| "\"\"".into()),
            data = map_json
        );
        let params = chromiumoxide::cdp::browser_protocol::page::AddScriptToEvaluateOnNewDocumentParams::builder()
            .source(script)
            .build()
            .map_err(|e| SessvaultError::Browser(e.to_string()))?;
        let _ = page.execute(params).await;
    }
    // Cookies
    if !state.cookies.is_empty() {
        use chromiumoxide::cdp::browser_protocol::network::CookieSameSite as SS;
        let cookie_params: Vec<CookieParam> = state
            .cookies
            .iter()
            .map(|c| {
                let mut b = CookieParam::builder();
                b = b
                    .name(c.name.clone())
                    .value(c.value.clone())
                    .domain(c.domain.clone())
                    .path(c.path.clone());
                if let Some(exp) = c.expires {
                    b = b.expires(
                        chromiumoxide::cdp::browser_protocol::network::TimeSinceEpoch::new(exp),
                    );
                }
                b = b.http_only(c.http_only).secure(c.secure);
                if let Some(ss) = &c.same_site {
                    let v = match ss.as_str() {
                        "Strict" => SS::Strict,
                        "None" => SS::None,
                        _ => SS::Lax,
                    };
                    b = b.same_site(v);
                }
                b.build().unwrap()
            })
            .collect();
        let _ = page.set_cookies(cookie_params).await;
    }

    let mut seen_targets = std::collections::HashSet::new();
    seen_targets.insert(page.target_id().as_ref().to_string());
    let nav_result = {
        let goto_fut = page.goto(target_url);
        tokio::pin!(goto_fut);
        let mut nav_done = None;
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                res = &mut goto_fut, if nav_done.is_none() => { nav_done = Some(res); }
                _ = tick.tick() => {
                    if let Ok(pages) = browser.pages().await {
                        for p in pages {
                            let id = p.target_id().as_ref().to_string();
                            if seen_targets.insert(id) { install_page_guard(&p, allowed_domains).await; }
                        }
                    }
                    if nav_done.is_some() { break; }
                }
            }
            if nav_done.is_some() {
                if let Ok(pages) = browser.pages().await {
                    for p in pages {
                        let id = p.target_id().as_ref().to_string();
                        if seen_targets.insert(id) {
                            install_page_guard(&p, allowed_domains).await;
                        }
                    }
                }
                break;
            }
        }
        nav_done.unwrap_or(Err(chromiumoxide::error::CdpError::msg(
            "navigation missing result",
        )))
    };
    if let Err(e) = nav_result {
        guard.abort();
        auth_guard.abort();
        handler_task.abort();
        raw_guard.abort();
        let mut browser = browser;
        let _ = browser.close().await;
        return Err(SessvaultError::Browser(format!("navigation failed: {e}")));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
    loop {
        if let Ok(pages) = browser.pages().await {
            for p in pages {
                let id = p.target_id().as_ref().to_string();
                if seen_targets.insert(id) {
                    install_page_guard(&p, allowed_domains).await;
                }
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep(std::cmp::min(
            deadline.saturating_duration_since(now),
            Duration::from_millis(250),
        ))
        .await;
    }

    // Run steps
    super::actions::run_steps(&page, steps).await?;

    tokio::time::sleep(Duration::from_millis(1000)).await;
    let final_url = page
        .url()
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?
        .unwrap_or_else(|| target_url.to_string());
    let final_parsed =
        Url::parse(&final_url).map_err(|e| SessvaultError::InvalidUrl(e.to_string()))?;
    if !policy::is_allowed(&final_parsed, allowed_domains) {
        guard.abort();
        auth_guard.abort();
        handler_task.abort();
        raw_guard.abort();
        let mut browser = browser;
        let _ = browser.close().await;
        return Err(SessvaultError::PolicyDenied(format!(
            "final url '{}' not in allowed domains",
            final_url
        )));
    }
    let html: String = page
        .evaluate("document.documentElement.outerHTML")
        .await
        .map_err(|e| SessvaultError::Browser(e.to_string()))?
        .into_value()
        .unwrap_or_default();
    // Best-effort: visit known origins to capture localStorage
    for origin_state in state.origins.iter().take(5) {
        if let Ok(origin_url) = Url::parse(&origin_state.origin) {
            if !policy::is_allowed(&origin_url, allowed_domains) {
                continue;
            }
            let origin = origin_url.origin().ascii_serialization();
            let final_origin = Url::parse(&final_url)
                .ok()
                .map(|u| u.origin().ascii_serialization());
            if final_origin.as_deref() == Some(&origin) {
                continue;
            }
            if let Ok(p) = browser.new_page("about:blank").await {
                install_page_guard(&p, allowed_domains).await;
                let _ = tokio::time::timeout(Duration::from_secs(5), p.goto(origin.as_str())).await;
                let _ = tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = p.close().await;
            }
        }
    }
    let new_state = snapshot_state(&browser, allowed_domains)
        .await
        .unwrap_or_else(|_| state.clone());
    guard.abort();
    auth_guard.abort();
    handler_task.abort();
    raw_guard.abort();
    let mut browser = browser;
    let _ = browser.close().await;
    Ok(FetchResult {
        html,
        final_url,
        state: new_state,
    })
}
