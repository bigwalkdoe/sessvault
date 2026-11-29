use sessvault::vault;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;

fn start_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten().take(10) {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let _req = String::from_utf8_lossy(&buf[..n]);
            let body = "<html><body><h1>Dashboard</h1><p>Secret data</p></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{}/", addr.port())
}

fn send_line(stdin: &mut impl Write, v: serde_json::Value) {
    let s = serde_json::to_string(&v).unwrap();
    writeln!(stdin, "{}", s).unwrap();
    stdin.flush().unwrap();
}
fn read_json_line(reader: &mut BufReader<impl std::io::Read>) -> serde_json::Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "unexpected EOF");
    serde_json::from_str(line.trim()).unwrap()
}

#[test]
#[ignore]
fn e2e_mcp_fetch_session_page() {
    let td = tempfile::tempdir().unwrap();
    let key = "22".repeat(32);
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", &key);
    }

    let url = start_server();
    let profile = "local";
    let state = vault::model::VaultStorageState {
        cookies: vec![],
        origins: vec![],
    };
    vault::store::write_profile_atomic(profile, &state).unwrap();
    let mut index = vault::store::read_index().unwrap();
    index.profiles.insert(
        profile.to_string(),
        vault::model::ProfileMetadata {
            name: profile.into(),
            login_url: url.clone(),
            allowed_domains: vec!["127.0.0.1".into(), "localhost".into()],
            created_at: 1,
            updated_at: 1,
            last_used_at: None,
            earliest_expiry: None,
        },
    );
    vault::store::write_index_atomic(&index).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_sessvault"))
        .arg("serve")
        .env("SESSVAULT_DATA_DIR", td.path())
        .env("SESSVAULT_MASTER_KEY_HEX", &key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}),
    );
    let _ = read_json_line(&mut reader);
    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    );
    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_session_page","arguments":{"profile":"local","url":url,"wait_ms":500}}}),
    );
    let call = read_json_line(&mut reader);
    let is_error = call["result"]["isError"].as_bool().unwrap_or(false);
    let text = call["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(!is_error, "tool error: {text}");
    assert!(text.contains("Dashboard"));

    let _ = child.kill();
    let _ = child.wait();
}
