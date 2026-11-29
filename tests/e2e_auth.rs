use sessvault::browser;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

fn start_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten().take(10) {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = "<html><body><h1>Login</h1><script>localStorage.setItem('k','v')</script></body></html>";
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

#[tokio::test]
#[ignore]
async fn e2e_auth_capture_smoke() {
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "55".repeat(32));
    }
    let url = start_server();
    let allowed = vec!["127.0.0.1".to_string()];

    // Run capture in background, then kill the browser
    let url2 = url.clone();
    let allowed2 = allowed.clone();
    let handle =
        tokio::spawn(async move { browser::cdp::capture_auth_session(&url2, &allowed2).await });

    // wait for browser to launch
    tokio::time::sleep(Duration::from_secs(5)).await;
    // kill sessvault-auth chrome processes
    let _ = std::process::Command::new("pkill")
        .args(["-f", "sessvault-auth"])
        .status();
    let res = tokio::time::timeout(Duration::from_secs(60), handle).await;
    let res = res
        .expect("capture timed out")
        .expect("join")
        .expect("capture failed");
    // should have captured something (page was visited)
    let _ = res;
}
