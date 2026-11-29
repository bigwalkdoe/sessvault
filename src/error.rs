use thiserror::Error;

#[derive(Debug, Error)]
#[allow(dead_code)]
pub enum SessvaultError {
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("vault locked or unavailable: {0}")]
    VaultLocked(String),
    #[error("vault not found: {0}")]
    VaultNotFound(String),
    #[error("profile not found: {0}")]
    ProfileNotFound(String),
    #[error("invalid profile name: {0}")]
    InvalidProfile(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("browser error: {0}")]
    Browser(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("keyring error: {0}")]
    Keyring(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, SessvaultError>;

impl From<anyhow::Error> for SessvaultError {
    fn from(e: anyhow::Error) -> Self {
        SessvaultError::Other(e.to_string())
    }
}
