use crate::error::{Result, SessvaultError};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug)]
pub struct BrowserLaunch {
    pub binary: PathBuf,
    pub headless: bool,
    pub user_data_dir: TempDir,
    pub stealth: bool,
}

#[derive(Debug)]
pub struct TempDir {
    pub path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Result<Self> {
        let id = uuid::Uuid::new_v4();
        let path = std::env::temp_dir().join(format!("{}-{}", prefix, id));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub fn discover_browser() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("SESSVAULT_BROWSER_PATH") {
        let path = PathBuf::from(p);
        if path.exists() {
            return Ok(path);
        }
    }
    let candidates: &[&str] = &[
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "brave-browser",
        "msedge",
        "microsoft-edge",
    ];
    // common absolute paths
    let abs: &[&str] = &[
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/brave-browser",
        "/opt/google/chrome/chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    ];
    for a in abs {
        let p = PathBuf::from(a);
        if p.exists() {
            return Ok(p);
        }
    }
    for c in candidates {
        // which
        if let Ok(out) = Command::new("which").arg(c).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Ok(PathBuf::from(s));
                }
            }
        }
    }
    Err(SessvaultError::Browser(
        "no Chrome/Chromium binary found".into(),
    ))
}

pub fn build_launch_args(headless: bool, user_data_dir: &Path, stealth: bool) -> Vec<String> {
    let mut args = vec![
        format!("--user-data-dir={}", user_data_dir.display()),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-dev-shm-usage".to_string(),
    ];
    if headless {
        args.push("--headless=new".to_string());
    }
    if stealth {
        args.push("--disable-blink-features=AutomationControlled".to_string());
    }
    args
}
