use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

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
fn mcp_initialize_and_list_tools() {
    let td = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sessvault"))
        .arg("serve")
        .env("SESSVAULT_DATA_DIR", td.path())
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
        serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}
        }),
    );
    let init = read_json_line(&mut reader);
    assert_eq!(init["result"]["serverInfo"]["name"], "sessvault");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    // initialized notification
    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    );

    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    let list = read_json_line(&mut reader);
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"list_sessions"));
    assert!(names.contains(&"fetch_session_page"));
    assert!(!names.contains(&"run_session_steps"));

    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_sessions","arguments":{}}}),
    );
    let call = read_json_line(&mut reader);
    // CallToolResult may have isError false or absent depending on shape
    let is_error = call["result"]["isError"].as_bool().unwrap_or(false);
    assert!(!is_error);
    let text = call["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("["));

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn mcp_write_mode_exposes_run_session_steps() {
    let td = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sessvault"))
        .args(["serve", "--write"])
        .env("SESSVAULT_DATA_DIR", td.path())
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
        serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}
        }),
    );
    let _ = read_json_line(&mut reader);
    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    );
    send_line(
        &mut stdin,
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    let list = read_json_line(&mut reader);
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"run_session_steps"));

    let _ = child.kill();
    let _ = child.wait();
}
