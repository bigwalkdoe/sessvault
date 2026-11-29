use crate::error::{Result, SessvaultError};
use crate::vault::crypto;
use crate::vault::model::{VaultIndex, VaultStorageState};
use dirs::data_local_dir;
use std::fs;
use std::path::{Path, PathBuf};

pub fn base_dir() -> PathBuf {
    if let Ok(p) = std::env::var("SESSVAULT_DATA_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("sessvault")
}

pub fn profiles_dir() -> PathBuf {
    base_dir().join("profiles")
}

pub fn index_path() -> PathBuf {
    base_dir().join("index.json")
}

pub fn profile_path(name: &str) -> PathBuf {
    profiles_dir().join(format!("{}.enc", name))
}

pub fn validate_profile_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        return Err(SessvaultError::InvalidProfile(name.to_string()));
    }
    Ok(())
}

pub fn ensure_dirs() -> Result<()> {
    fs::create_dir_all(profiles_dir())?;
    Ok(())
}

pub fn read_index() -> Result<VaultIndex> {
    let p = index_path();
    if !p.exists() {
        return Ok(VaultIndex::default());
    }
    let data = fs::read_to_string(&p)?;
    let idx: VaultIndex = serde_json::from_str(&data)?;
    Ok(idx)
}

pub fn write_index_atomic(idx: &VaultIndex) -> Result<()> {
    ensure_dirs()?;
    let p = index_path();
    let tmp = p.with_extension("json.tmp");
    let data = serde_json::to_string_pretty(idx)?;
    fs::write(&tmp, data)?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

pub fn read_profile(name: &str) -> Result<VaultStorageState> {
    validate_profile_name(name)?;
    let p = profile_path(name);
    if !p.exists() {
        return Err(SessvaultError::ProfileNotFound(name.to_string()));
    }
    let blob = fs::read(&p)?;
    let pt = crypto::decrypt(&blob)?;
    let state: VaultStorageState = serde_json::from_slice(&pt)?;
    Ok(state)
}

pub fn write_profile_atomic(name: &str, state: &VaultStorageState) -> Result<()> {
    validate_profile_name(name)?;
    ensure_dirs()?;
    let p = profile_path(name);
    let tmp = p.with_extension("enc.tmp");
    let data = serde_json::to_vec(state)?;
    let blob = crypto::encrypt(&data)?;
    fs::write(&tmp, &blob)?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

pub fn delete_profile(name: &str) -> Result<()> {
    validate_profile_name(name)?;
    let p = profile_path(name);
    if p.exists() {
        fs::remove_file(&p)?;
    }
    Ok(())
}

pub fn now_epoch() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// helper for atomic write of arbitrary path (used by tests maybe)
#[allow(dead_code)]
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn with_temp_env<F: FnOnce(PathBuf)>(f: F) {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let old = std::env::var("SESSVAULT_DATA_DIR").ok();
        unsafe {
            std::env::set_var("SESSVAULT_DATA_DIR", dir.path());
        }
        f(dir.path().to_path_buf());
        match old {
            Some(v) => unsafe { std::env::set_var("SESSVAULT_DATA_DIR", v) },
            None => unsafe { std::env::remove_var("SESSVAULT_DATA_DIR") },
        }
    }

    #[test]
    fn index_roundtrip_atomic() {
        with_temp_env(|_| {
            let mut idx = VaultIndex::default();
            idx.profiles.insert(
                "p1".into(),
                crate::vault::model::ProfileMetadata {
                    name: "p1".into(),
                    login_url: "https://example.com".into(),
                    allowed_domains: vec!["example.com".into()],
                    created_at: 1,
                    updated_at: 2,
                    last_used_at: None,
                    earliest_expiry: None,
                },
            );
            write_index_atomic(&idx).unwrap();
            let loaded = read_index().unwrap();
            assert_eq!(loaded.profiles.len(), 1);
            assert_eq!(loaded.profiles["p1"].name, "p1");
        });
    }

    #[test]
    fn profile_write_read_atomic() {
        with_temp_env(|_| {
            // This test needs keyring; skip if unavailable
            if crate::vault::crypto::master_key().is_err() {
                return;
            }
            let state = VaultStorageState {
                cookies: vec![crate::vault::model::SerializableCookie {
                    name: "a".into(),
                    value: "b".into(),
                    domain: "example.com".into(),
                    path: "/".into(),
                    expires: Some(1.0),
                    http_only: true,
                    secure: true,
                    same_site: Some("Lax".into()),
                }],
                origins: vec![],
            };
            write_profile_atomic("testprof", &state).unwrap();
            let loaded = read_profile("testprof").unwrap();
            assert_eq!(loaded.cookies.len(), 1);
            assert_eq!(loaded.cookies[0].name, "a");
        });
    }
}
