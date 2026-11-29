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
        url: String,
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
    let res = match cli.command {
        Commands::Auth {
            profile,
            url,
            allow,
        } => cmd_auth(&profile, &url, allow).await,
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

async fn cmd_auth(profile: &str, url: &str, allow: Option<Vec<String>>) -> anyhow::Result<()> {
    vault::store::validate_profile_name(profile)?;
    let parsed = policy::parse_url(url)?;
    let allowed = match allow {
        Some(v) if !v.is_empty() => v,
        _ => policy::default_allowed_domains(&parsed),
    };
    eprintln!("Opening browser for profile '{profile}' at {url}");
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
            login_url: url.to_string(),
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
        "{:<20} {:<40} {:<10} LAST USED",
        "PROFILE", "ALLOWED DOMAINS", "STATUS"
    );
    let now = vault::store::now_epoch();
    for (_, p) in index.profiles {
        let status = match p.earliest_expiry {
            Some(exp) if exp < now => "Expired",
            _ => "Active",
        };
        let last = p
            .last_used_at
            .map(|t| t.to_string())
            .unwrap_or_else(|| "-".to_string());
        let domains = p.allowed_domains.join(",");
        let domains = if domains.len() > 38 {
            format!("{}…", &domains[..37])
        } else {
            domains
        };
        println!("{:<20} {:<40} {:<10} {}", p.name, domains, status, last);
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
        Ok(_) => println!("[ok] data dir: {}", dir.display()),
        Err(e) => {
            println!("[fail] data dir: {e}");
            ok = false;
        }
    }
    // Keyring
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
    } else {
        println!("doctor: issues found");
    }
    Ok(())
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
