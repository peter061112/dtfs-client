//! DTFS git-aware cache: `dtfs-gitcached` mirror service and `dtfs-git` client.
//!
//! The service keeps one canonical bare mirror per upstream repository on the
//! DTFS volume, refreshes configured hot branches on an interval, and serves
//! clones from the mirror over `file://` with `--reference` so object bytes are
//! never re-transferred. See `prd/git-cache-service.md`.

pub mod auth;
pub mod config;
pub mod control;
pub mod install;
pub mod metrics;
pub mod mirror;
pub mod prune;
pub mod state;
pub mod util;

pub const DEFAULT_CONFIG: &str = "/etc/dtfs-gitcached/config.json";
pub const CONFIG_ENV: &str = "DTFS_GITCACHED_CONFIG";
pub const ASKPASS_MODE_ENV: &str = "DTFS_GITCACHED_ASKPASS_MODE";
pub const ASKPASS_CRED_ENV: &str = "DTFS_GITCACHED_ASKPASS_CRED_FILE";
pub const ASKPASS_USER_ENV: &str = "DTFS_GITCACHED_ASKPASS_USERNAME";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
impl From<String> for Error {
    fn from(value: String) -> Self {
        Error(value)
    }
}
impl From<&str> for Error {
    fn from(value: &str) -> Self {
        Error(value.to_string())
    }
}
impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error(value.to_string())
    }
}
impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Error(value.to_string())
    }
}

#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::Error(format!($($arg)*)))
    };
}

/// Answer one git askpass prompt. Returns `None` when this process was not
/// invoked by git as an askpass helper.
///
/// Secrets are read from the credential file named by the environment on every
/// call; neither the token nor the file body ever reaches argv, the git remote
/// URL, or logs.
pub fn askpass_entry() -> Option<i32> {
    if std::env::var(ASKPASS_MODE_ENV).ok().as_deref() != Some("1") {
        return None;
    }
    let prompt = std::env::args().nth(1).unwrap_or_default();
    match mirror::askpass_answer(&prompt) {
        Ok(value) => {
            println!("{value}");
            Some(0)
        }
        Err(err) => {
            eprintln!("dtfs-gitcached askpass: {err}");
            Some(1)
        }
    }
}

pub fn config_path(flag: Option<&str>) -> std::path::PathBuf {
    if let Some(path) = flag {
        return std::path::PathBuf::from(path);
    }
    if let Ok(path) = std::env::var(CONFIG_ENV) {
        if !path.is_empty() {
            return std::path::PathBuf::from(path);
        }
    }
    std::path::PathBuf::from(DEFAULT_CONFIG)
}
