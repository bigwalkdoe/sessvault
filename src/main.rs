use sessvault::{browser, mcp, policy, vault};

use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "sessvault",
    version,
    about = "Authenticated web sessions for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Authenticate and capture a browser session
    Auth {
        profile: String,
        #[arg(short, long)]
        url: Option<String>,
        #[arg(short, long, value_delimiter = ',')]
        allow: Option<Vec<String>>,
    },
    /// List stored session profiles
    List,
    /// Start MCP server over stdio
    Serve {
        #[arg(long, default_value_t = false)]
        read_only: bool,
        #[arg(long, default_value_t = false)]
        write: bool,
    },
    /// Remove a stored profile
    Rm { profile: String },
    /// Run environment and dependency checks
    Doctor,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(e) = sessvault::license::check().await {
        eprintln!("license error: {e}");
        return ExitCode::FAILURE;
    }
    let res = match cli.command {
        Commands::Auth {
            profile,
            url,
            allow,
        } => cmd_auth(&profile, url.as_deref(), allow).await,
        Commands::List => cmd_list().await,
        Commands::Serve {
            read_only: _,
            write,
        } => cmd_serve(write).await,
        Commands::Rm { profile } => cmd_rm(&profile).await,
        Commands::Doctor => cmd_doctor().await,
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "sessvault: {}",
                sessvault::mcp::server::sanitize_error(&e.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

async fn cmd_auth(
    profile: &str,
    url: Option<&str>,
    allow: Option<Vec<String>>,
) -> anyhow::Result<()> {
    vault::store::validate_profile_name(profile)?;
    let index = vault::store::read_index()?;
    let existing = index.profiles.get(profile).cloned();
    let resolved_url = match url {
        Some(u) => u.to_string(),
        None => existing
            .as_ref()
            .map(|p| p.login_url.clone())
            .ok_or_else(|| anyhow::anyhow!("--url is required for new profiles"))?,
    };
    let parsed = policy::parse_url(&resolved_url)?;
    let allowed = match allow {
        Some(v) if !v.is_empty() => v,
        _ => existing
            .as_ref()
            .filter(|p| !p.allowed_domains.is_empty())
            .map(|p| p.allowed_domains.clone())
            .unwrap_or_else(|| policy::default_allowed_domains(&parsed)),
    };
    eprintln!("Opening browser for profile '{profile}' at {resolved_url}");
    eprintln!("Allowed domains: {}", allowed.join(", "));
    eprintln!(
        "Complete login in the browser window. Close the browser window when finished to save session..."
    );

    let state = browser::cdp::capture_auth_session(parsed.as_str(), &allowed).await?;
    let now = vault::store::now_epoch();
    let earliest_expiry = state
        .cookies
        .iter()
        .filter_map(|c| c.expires)
        .filter(|e| *e > 0.0)
        .map(|e| e as i64)
        .min();

    vault::store::write_profile_atomic(profile, &state)?;
    let mut index = vault::store::read_index()?;
    index.profiles.insert(
        profile.to_string(),
        vault::model::ProfileMetadata {
            name: profile.to_string(),
            login_url: resolved_url.clone(),
            allowed_domains: allowed,
            created_at: index
                .profiles
                .get(profile)
                .map(|p| p.created_at)
                .unwrap_or(now),
            updated_at: now,
            last_used_at: index.profiles.get(profile).and_then(|p| p.last_used_at),
            earliest_expiry,
        },
    );
    vault::store::write_index_atomic(&index)?;
    eprintln!("Saved profile '{profile}'");
    Ok(())
}

async fn cmd_list() -> anyhow::Result<()> {
    let index = vault::store::read_index()?;
    if index.profiles.is_empty() {
        println!("No profiles stored.");
        return Ok(());
    }
    println!(
        "{:<18} {:<34} {:<10} {:<20} LAST USED",
        "PROFILE", "ALLOWED DOMAINS", "STATUS", "EXPIRES"
    );
    let now = vault::store::now_epoch();
    for (_, p) in index.profiles {
        let status = match p.earliest_expiry {
            Some(exp) if exp < now => "Expired",
            _ => "Active",
        };
        let expires = p
            .earliest_expiry
            .map(fmt_epoch)
            .unwrap_or_else(|| "-".to_string());
        let last = p
            .last_used_at
            .map(fmt_epoch)
            .unwrap_or_else(|| "-".to_string());
        let domains = p.allowed_domains.join(",");
        let domains = if domains.chars().count() > 32 {
            let truncated: String = domains.chars().take(31).collect();
            format!("{}…", truncated)
        } else {
            domains
        };
        println!(
            "{:<18} {:<34} {:<10} {:<20} {}",
            p.name, domains, status, expires, last
        );
    }
    Ok(())
}

async fn cmd_serve(write: bool) -> anyhow::Result<()> {
    mcp::server::run(write).await
}

async fn cmd_rm(profile: &str) -> anyhow::Result<()> {
    vault::store::validate_profile_name(profile)?;
    vault::store::delete_profile(profile)?;
    let mut index = vault::store::read_index()?;
    index.profiles.remove(profile);
    vault::store::write_index_atomic(&index)?;
    println!("Removed '{profile}'");
    Ok(())
}

async fn cmd_doctor() -> anyhow::Result<()> {
    let mut ok = true;
    println!("sessvault {}", env!("CARGO_PKG_VERSION"));
    // Browser
    match browser::launcher::discover_browser() {
        Ok(p) => println!("[ok] browser: {}", p.display()),
        Err(e) => {
            println!("[fail] browser: {e}");
            ok = false;
        }
    }
    // Data dir
    let dir = vault::store::base_dir();
    match std::fs::create_dir_all(&dir) {
        Ok(_) => {
            let probe = dir.join(".doctor-write-test");
            let write_ok = std::fs::write(&probe, b"ok").is_ok();
            let _ = std::fs::remove_file(&probe);
            if write_ok {
                println!("[ok] data dir: {}", dir.display());
            } else {
                println!("[fail] data dir not writable: {}", dir.display());
                ok = false;
            }
        }
        Err(e) => {
            println!("[fail] data dir: {e}");
            ok = false;
        }
    }
    // Profiles
    match vault::store::read_index() {
        Ok(idx) => {
            let now = vault::store::now_epoch();
            let expired = idx
                .profiles
                .values()
                .filter(|p| p.earliest_expiry.is_some_and(|e| e < now))
                .count();
            if expired > 0 {
                println!(
                    "[warn] profiles: {} ({} expired - re-run `sessvault auth <profile> ...`)",
                    idx.profiles.len(),
                    expired
                );
            } else {
                println!("[ok] profiles: {}", idx.profiles.len());
            }
        }
        Err(e) => println!("[warn] profiles index: {e}"),
    }
    // Keyring / master key
    if let Ok(hex) = std::env::var("SESSVAULT_MASTER_KEY_HEX") {
        if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            println!("[ok] SESSVAULT_MASTER_KEY_HEX set");
        } else {
            println!("[fail] SESSVAULT_MASTER_KEY_HEX must be 64 hex chars");
            ok = false;
        }
    }
    match vault::crypto::master_key() {
        Ok(_) => println!("[ok] keyring/master key"),
        Err(e) => {
            println!("[warn] keyring/master key: {e} (set SESSVAULT_MASTER_KEY_HEX to override)");
        }
    }
    // CDP smoke
    match tokio::time::timeout(std::time::Duration::from_secs(20), doctor_cdp()).await {
        Ok(Ok(_)) => println!("[ok] cdp launch smoke"),
        Ok(Err(e)) => {
            println!("[fail] cdp launch smoke: {e}");
            ok = false;
        }
        Err(_) => {
            println!("[fail] cdp launch smoke: timeout");
            ok = false;
        }
    }
    if ok {
        println!("doctor: ok");
        Ok(())
    } else {
        println!("doctor: issues found");
        anyhow::bail!("doctor checks failed")
    }
}

fn fmt_epoch(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

async fn doctor_cdp() -> anyhow::Result<()> {
    use futures::StreamExt;
    let bin = browser::launcher::discover_browser()?;
    let tmp = browser::launcher::TempDir::new("sessvault-doctor")?;
    let config = chromiumoxide::browser::BrowserConfig::builder()
        .chrome_executable(&bin)
        .user_data_dir(&tmp.path)
        .disable_default_args()
        .arg("headless=new")
        .arg("no-first-run")
        .arg("no-default-browser-check")
        .arg("disable-dev-shm-usage")
        .build()
        .map_err(|e| anyhow::anyhow!(e))?;
    let (mut browser, mut handler) = chromiumoxide::browser::Browser::launch(config).await?;
    let h = tokio::spawn(async move { while handler.next().await.is_some() {} });
    let _ = browser.new_page("about:blank").await?;
    let _ = browser.close().await;
    h.abort();
    Ok(())
}
