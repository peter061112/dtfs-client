//! Logto OIDC RFC 8628 Device Authorization Flow, atomic `0600` credential store,
//! and PAT lifecycle helpers (`whoami`, `token create|list|revoke`) shared by `dtfs-cli`.

use crate::{Error, Result};
use reqwest::blocking::Client as HttpClient;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// RFC 8628 OAuth 2.0 Device Authorization grant type.
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Default OIDC scope requested during interactive device authorization.
pub const DEFAULT_DEVICE_SCOPE: &str = "openid profile email";

/// Default polling interval when the authorization server omits `interval` (RFC 8628 §3.2).
pub const DEFAULT_DEVICE_POLL_INTERVAL_SECS: u64 = 5;

/// Default device code lifetime when the server omits `expires_in`.
pub const DEFAULT_DEVICE_EXPIRES_IN_SECS: u64 = 600;

/// Safety skew subtracted from credential `expires_at` when checking cached PAT validity.
pub const CREDENTIAL_EXPIRY_SKEW_SECS: u64 = 30;

/// Default TTL (`30d` in seconds) for newly minted device-exchanged PATs.
pub const DEFAULT_PAT_TTL_SECS: u64 = 30 * 24 * 3600;

/// Discovered OIDC Device Flow parameters from `GET {endpoint}/api/v1/auth/config`
/// (with optional fallback to `{oidc_issuer}/.well-known/openid-configuration`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthDiscoveryConfig {
    pub device_client_id: String,
    pub device_auth_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub default_scope: Option<String>,
}

/// Response from RFC 8628 `POST {device_auth_endpoint}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    #[serde(default = "default_expires_in")]
    pub expires_in: u64,
    #[serde(default = "default_poll_interval")]
    pub interval: u64,
}

fn default_expires_in() -> u64 {
    DEFAULT_DEVICE_EXPIRES_IN_SECS
}

fn default_poll_interval() -> u64 {
    DEFAULT_DEVICE_POLL_INTERVAL_SECS
}

/// Successful token payload from RFC 8628 `POST {token_endpoint}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTokenPayload {
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
}

/// Response from `POST {endpoint}/api/v1/auth/device/exchange`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceExchangeResponse {
    pub token: String,
    #[serde(default)]
    pub token_id: Option<String>,
    #[serde(default = "default_root_prefix")]
    pub prefix: String,
    #[serde(default)]
    pub readonly: bool,
    /// Unix timestamp in seconds when the PAT expires (`None` / `0` = no expiry).
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub subject: Option<String>,
}

fn default_root_prefix() -> String {
    "/".to_owned()
}

/// Pure, deterministic RFC 8628 §3.5 polling state machine.
///
/// Handles `authorization_pending`, `slow_down` (+5s interval backoff),
/// `expired_token`, `access_denied`, and terminal success without sleeping or
/// performing I/O so callers and unit tests can drive every transition cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicePollState {
    interval_secs: u64,
    expires_in_secs: u64,
    elapsed_secs: u64,
    polls: u64,
}

/// Outcome of one RFC 8628 token endpoint poll response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevicePollStep {
    /// Continue polling after sleeping `wait_secs`.
    Pending { wait_secs: u64 },
    /// Server asked to slow down; interval was increased by 5s per RFC 8628 §3.5.
    SlowDown { new_interval_secs: u64 },
    /// User completed authorization; exchange `payload` with DTFS server.
    Authorized(DeviceTokenPayload),
    /// Device code expired before user authorized.
    Expired,
    /// User denied authorization.
    AccessDenied,
    /// Unrecoverable OAuth / protocol error.
    Failed { error: String, description: Option<String> },
}

impl DevicePollState {
    pub fn new(interval_secs: u64, expires_in_secs: u64) -> Self {
        Self {
            interval_secs: interval_secs.max(1),
            expires_in_secs: expires_in_secs.max(1),
            elapsed_secs: 0,
            polls: 0,
        }
    }

    pub fn interval_secs(&self) -> u64 {
        self.interval_secs
    }

    pub fn polls(&self) -> u64 {
        self.polls
    }

    pub fn is_expired(&self) -> bool {
        self.elapsed_secs >= self.expires_in_secs
    }

    /// Advance elapsed time (e.g. after sleeping between polls).
    pub fn record_sleep(&mut self, slept_secs: u64) {
        self.elapsed_secs = self.elapsed_secs.saturating_add(slept_secs);
    }

    /// Process one HTTP `(status_code, response_body)` from `POST {token_endpoint}`.
    pub fn on_http_response(&mut self, status: u16, body: &str) -> DevicePollStep {
        self.polls = self.polls.saturating_add(1);
        if (200..300).contains(&status) {
            match serde_json::from_str::<DeviceTokenPayload>(body) {
                Ok(payload) if payload.id_token.is_some() || payload.access_token.is_some() => {
                    return DevicePollStep::Authorized(payload);
                }
                Ok(_) => {
                    return DevicePollStep::Failed {
                        error: "invalid_response".to_owned(),
                        description: Some(
                            "token endpoint returned 200 without id_token or access_token"
                                .to_owned(),
                        ),
                    };
                }
                Err(err) => {
                    return DevicePollStep::Failed {
                        error: "invalid_json".to_owned(),
                        description: Some(err.to_string()),
                    };
                }
            }
        }

        let parsed = serde_json::from_str::<Value>(body).ok();
        let err_code = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let err_desc = parsed
            .as_ref()
            .and_then(|v| v.get("error_description"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        match err_code {
            "authorization_pending" => {
                if self.elapsed_secs.saturating_add(self.interval_secs) >= self.expires_in_secs {
                    DevicePollStep::Expired
                } else {
                    DevicePollStep::Pending {
                        wait_secs: self.interval_secs,
                    }
                }
            }
            "slow_down" => {
                // RFC 8628 §3.5: increase polling interval by 5 seconds.
                self.interval_secs = self.interval_secs.saturating_add(5);
                if self.elapsed_secs.saturating_add(self.interval_secs) >= self.expires_in_secs {
                    DevicePollStep::Expired
                } else {
                    DevicePollStep::SlowDown {
                        new_interval_secs: self.interval_secs,
                    }
                }
            }
            "expired_token" => DevicePollStep::Expired,
            "access_denied" => DevicePollStep::AccessDenied,
            other => DevicePollStep::Failed {
                error: if other.is_empty() {
                    format!("http_{status}")
                } else {
                    other.to_owned()
                },
                description: err_desc.or_else(|| {
                    let trimmed = body.trim();
                    (!trimmed.is_empty()).then(|| trimmed.chars().take(256).collect())
                }),
            },
        }
    }
}

/// One stored PAT credential entry keyed by normalized endpoint URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    pub endpoint: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(default = "default_root_prefix")]
    pub prefix: String,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
}

impl StoredCredential {
    /// Returns `true` if this credential is not expired at `now_secs` (with skew margin).
    pub fn is_valid_at(&self, now_secs: u64) -> bool {
        if self.token.trim().is_empty() {
            return false;
        }
        match self.expires_at {
            None | Some(0) => true,
            Some(exp) => now_secs.saturating_add(CREDENTIAL_EXPIRY_SKEW_SECS) < exp,
        }
    }

    /// Returns `true` if this credential's `prefix` covers `mount_root` and satisfies
    /// write permission when `require_writable` is true.
    pub fn covers_mount(&self, mount_root: &str, require_writable: bool, now_secs: u64) -> bool {
        if !self.is_valid_at(now_secs) {
            return false;
        }
        if require_writable && self.readonly {
            return false;
        }
        prefix_covers_path(&self.prefix, mount_root)
    }
}

/// On-disk JSON layout for `${XDG_CONFIG_HOME:-~/.config}/dtfs/credentials.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsFile {
    pub version: u32,
    #[serde(default)]
    pub endpoints: BTreeMap<String, StoredCredential>,
}

/// Canonicalize an endpoint URL key (strip trailing slashes, trim whitespace).
pub fn normalize_endpoint_key(endpoint: &str) -> String {
    let primary = endpoint.split(',').next().unwrap_or(endpoint).trim();
    primary.trim_end_matches('/').to_owned()
}

/// Canonicalize a DTFS path prefix (`"/"`, `"/a/b"` with no trailing slash).
pub fn normalize_prefix(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err(Error::new(
            libc::EINVAL,
            "--prefix must be an absolute path starting with '/'",
        ));
    }
    if trimmed == "/" {
        return Ok("/".to_owned());
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        return Ok("/".to_owned());
    }
    for part in stripped[1..].split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::new(
                libc::EINVAL,
                "--prefix must not contain '.', '..', or empty path segments",
            ));
        }
    }
    Ok(stripped.to_owned())
}

/// Returns `true` if PAT scope `cred_prefix` authorizes access to `target_root`.
pub fn prefix_covers_path(cred_prefix: &str, target_root: &str) -> bool {
    let Ok(cp) = normalize_prefix(cred_prefix) else {
        return false;
    };
    let Ok(tr) = normalize_prefix(target_root) else {
        return false;
    };
    if cp == "/" {
        return true;
    }
    tr == cp || tr.starts_with(&format!("{cp}/"))
}

/// Parse a human-readable TTL string (`"30d"`, `"12h"`, `"45m"`, `"3600s"`, or plain seconds).
pub fn parse_ttl_secs(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(Error::new(libc::EINVAL, "--ttl cannot be empty"));
    }
    let split = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if split == 0 {
        return Err(Error::new(
            libc::EINVAL,
            format!("invalid --ttl {raw:?}; expected e.g. 30d, 12h, 30m, 3600s"),
        ));
    }
    let num: u64 = s[..split]
        .parse()
        .map_err(|_| Error::new(libc::EINVAL, format!("invalid --ttl {raw:?}")))?;
    let mult: u64 = match s[split..].trim() {
        "" | "s" | "sec" | "secs" => 1,
        "m" | "min" | "mins" => 60,
        "h" | "hr" | "hrs" => 3600,
        "d" | "day" | "days" => 86_400,
        "w" | "wk" | "wks" => 7 * 86_400,
        other => {
            return Err(Error::new(
                libc::EINVAL,
                format!("unsupported --ttl unit {other:?}; use s, m, h, d, or w"),
            ));
        }
    };
    let secs = num
        .checked_mul(mult)
        .ok_or_else(|| Error::new(libc::EOVERFLOW, "--ttl overflows u64 seconds"))?;
    if secs == 0 {
        return Err(Error::new(libc::EINVAL, "--ttl must be greater than zero"));
    }
    Ok(secs)
}

/// Default credentials path: `${XDG_CONFIG_HOME:-~/.config}/dtfs/credentials.json`.
pub fn default_credentials_path() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("dtfs").join("credentials.json"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed)
                .join(".config")
                .join("dtfs")
                .join("credentials.json"));
        }
    }
    Err(Error::new(
        libc::ENOENT,
        "neither XDG_CONFIG_HOME nor HOME is set; cannot locate credentials.json",
    ))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn io_err(err: std::io::Error) -> Error {
    Error::new(err.raw_os_error().unwrap_or(libc::EIO), err.to_string())
}

/// Write secret material atomically to `path` with strict `0600` permissions
/// (`parent` dir created with `0700`, sibling temp file written + `fsync` + `rename`).
pub fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(io_err)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("credentials.json");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{nanos}.tmp"));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(err));
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Load `credentials.json` (returns empty `CredentialsFile` when absent).
pub fn load_credentials_file(path: &Path) -> Result<CredentialsFile> {
    match fs::read(path) {
        Ok(bytes) => {
            if bytes.is_empty() {
                return Ok(CredentialsFile {
                    version: 1,
                    endpoints: BTreeMap::new(),
                });
            }
            let mut file: CredentialsFile = serde_json::from_slice(&bytes).map_err(|e| {
                Error::new(
                    libc::EPROTO,
                    format!("malformed credentials file {}: {e}", path.display()),
                )
            })?;
            if file.version == 0 {
                file.version = 1;
            }
            Ok(file)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(CredentialsFile {
            version: 1,
            endpoints: BTreeMap::new(),
        }),
        Err(err) => Err(io_err(err)),
    }
}

/// Save/upsert a credential for its normalized endpoint atomically (`0600`).
pub fn save_credential_atomic(path: &Path, mut cred: StoredCredential) -> Result<()> {
    let key = normalize_endpoint_key(&cred.endpoint);
    cred.endpoint = key.clone();
    if cred.updated_at == 0 {
        cred.updated_at = now_unix_secs();
    }
    let mut store = load_credentials_file(path)?;
    store.version = 1;
    store.endpoints.insert(key, cred);
    let body = serde_json::to_vec_pretty(&store)
        .map_err(|e| Error::new(libc::EIO, format!("serialize credentials: {e}")))?;
    write_secret_file_atomic(path, &body)
}

/// Remove a stored credential for `endpoint` atomically (`0600`). Returns `true` if removed.
pub fn remove_credential_atomic(path: &Path, endpoint: &str) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let key = normalize_endpoint_key(endpoint);
    let mut store = load_credentials_file(path)?;
    let removed = store.endpoints.remove(&key).is_some();
    if removed {
        store.version = 1;
        let body = serde_json::to_vec_pretty(&store)
            .map_err(|e| Error::new(libc::EIO, format!("serialize credentials: {e}")))?;
        write_secret_file_atomic(path, &body)?;
    }
    Ok(removed)
}

/// Look up a cached PAT for `endpoint` that is still valid and covers `mount_root`.
pub fn load_valid_credential_for_mount(
    path: &Path,
    endpoint: &str,
    mount_root: &str,
    require_writable: bool,
) -> Result<Option<StoredCredential>> {
    let store = load_credentials_file(path)?;
    let key = normalize_endpoint_key(endpoint);
    let now = now_unix_secs();
    Ok(store
        .endpoints
        .get(&key)
        .filter(|c| c.covers_mount(mount_root, require_writable, now))
        .cloned())
}

/// Look up any unexpired cached PAT for `endpoint` (e.g. for `dtfs whoami` / `dtfs token`).
pub fn load_valid_credential(path: &Path, endpoint: &str) -> Result<Option<StoredCredential>> {
    let store = load_credentials_file(path)?;
    let key = normalize_endpoint_key(endpoint);
    let now = now_unix_secs();
    Ok(store
        .endpoints
        .get(&key)
        .filter(|c| c.is_valid_at(now))
        .cloned())
}

fn build_http_client(timeout: Duration) -> Result<HttpClient> {
    HttpClient::builder()
        .timeout(timeout)
        .build()
        .map_err(|e| Error::new(libc::EIO, format!("build HTTP client: {e}")))
}

fn http_status_to_err(context: &str, status: StatusCode, body: &str) -> Error {
    let errno = match status.as_u16() {
        400 => libc::EINVAL,
        401 | 403 => libc::EACCES,
        404 => libc::ENOENT,
        409 => libc::EEXIST,
        429 => libc::EAGAIN,
        503 => libc::EAGAIN,
        _ => libc::EIO,
    };
    let detail = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error_description")
                .or_else(|| v.get("message"))
                .or_else(|| v.get("error"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| body.trim().chars().take(256).collect());
    if detail.is_empty() {
        Error::new(errno, format!("{context} failed (HTTP {})", status.as_u16()))
    } else {
        Error::new(
            errno,
            format!("{context} failed (HTTP {}): {detail}", status.as_u16()),
        )
    }
}

/// Discover OIDC Device Flow configuration from `GET {endpoint}/api/v1/auth/config`,
/// with fallback to `GET {oidc_issuer}/.well-known/openid-configuration` when provided.
pub fn discover_auth_config(
    endpoint: &str,
    oidc_issuer_fallback: Option<&str>,
    client_id_fallback: Option<&str>,
    timeout: Duration,
) -> Result<AuthDiscoveryConfig> {
    let http = build_http_client(timeout)?;
    let base = normalize_endpoint_key(endpoint);
    let config_url = format!("{base}/api/v1/auth/config");

    let server_err: Option<Error> = match http.get(&config_url).send() {
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().unwrap_or_default();
            if status.is_success() {
                let v: Value = serde_json::from_str(&body).map_err(|e| {
                    Error::new(libc::EPROTO, format!("parse {config_url}: {e}"))
                })?;
                let device_client_id = v
                    .get("device_client_id")
                    .or_else(|| v.get("client_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let device_auth_endpoint = v
                    .get("device_auth_endpoint")
                    .or_else(|| v.get("device_authorization_endpoint"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let token_endpoint = v
                    .get("token_endpoint")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let issuer = v
                    .get("issuer")
                    .or_else(|| v.get("oidc_issuer"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let default_scope = v
                    .get("scope")
                    .or_else(|| v.get("default_scope"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);

                if let (Some(cid), Some(dev_ep), Some(tok_ep)) =
                    (device_client_id.clone(), device_auth_endpoint, token_endpoint)
                {
                    return Ok(AuthDiscoveryConfig {
                        device_client_id: cid,
                        device_auth_endpoint: dev_ep,
                        token_endpoint: tok_ep,
                        issuer,
                        default_scope,
                    });
                }
                // Server returned an issuer + client_id without full endpoints: resolve via OIDC well-known.
                if let Some(iss) = issuer.as_deref().or(oidc_issuer_fallback) {
                    return discover_from_oidc_issuer(
                        &http,
                        iss,
                        device_client_id.as_deref().or(client_id_fallback),
                        default_scope,
                    );
                }
                Some(Error::new(
                    libc::EPROTO,
                    format!("{config_url} did not advertise device_client_id/device_auth_endpoint/token_endpoint"),
                ))
            } else {
                Some(http_status_to_err("GET /api/v1/auth/config", status, &body))
            }
        }
        Err(err) => Some(Error::new(
            libc::EIO,
            format!("GET {config_url} failed: {err}"),
        )),
    };

    if let Some(issuer) = oidc_issuer_fallback {
        return discover_from_oidc_issuer(&http, issuer, client_id_fallback, None);
    }

    Err(server_err.unwrap_or_else(|| {
        Error::new(
            libc::EOPNOTSUPP,
            "OIDC device flow configuration unavailable; pass --oidc-issuer URL",
        )
    }))
}

fn discover_from_oidc_issuer(
    http: &HttpClient,
    issuer: &str,
    client_id: Option<&str>,
    default_scope: Option<String>,
) -> Result<AuthDiscoveryConfig> {
    let trimmed = issuer.trim().trim_end_matches('/');
    let well_known = format!("{trimmed}/.well-known/openid-configuration");
    let resp = http.get(&well_known).send().map_err(|e| {
        Error::new(libc::EIO, format!("GET {well_known} failed: {e}"))
    })?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(http_status_to_err(
            "OIDC well-known discovery",
            status,
            &body,
        ));
    }
    let v: Value = serde_json::from_str(&body)
        .map_err(|e| Error::new(libc::EPROTO, format!("parse {well_known}: {e}")))?;
    let device_auth_endpoint = v
        .get("device_authorization_endpoint")
        .or_else(|| v.get("device_auth_endpoint"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{trimmed}/device/auth"));
    let token_endpoint = v
        .get("token_endpoint")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{trimmed}/token"));
    let cid = client_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("DTFS_OIDC_CLIENT_ID")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            Error::new(
                libc::EINVAL,
                "OIDC device_client_id not advertised by server; set DTFS_OIDC_CLIENT_ID",
            )
        })?;
    Ok(AuthDiscoveryConfig {
        device_client_id: cid,
        device_auth_endpoint,
        token_endpoint,
        issuer: Some(trimmed.to_owned()),
        default_scope,
    })
}

/// Start RFC 8628 Device Authorization (`POST {device_auth_endpoint}`).
pub fn start_device_authorization(
    cfg: &AuthDiscoveryConfig,
    timeout: Duration,
) -> Result<DeviceAuthResponse> {
    let http = build_http_client(timeout)?;
    let scope = cfg
        .default_scope
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_DEVICE_SCOPE);
    let resp = http
        .post(&cfg.device_auth_endpoint)
        .form(&[("client_id", cfg.device_client_id.as_str()), ("scope", scope)])
        .send()
        .map_err(|e| {
            Error::new(
                libc::EIO,
                format!("POST {} failed: {e}", cfg.device_auth_endpoint),
            )
        })?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(http_status_to_err("device authorization request", status, &body));
    }
    serde_json::from_str::<DeviceAuthResponse>(&body)
        .map_err(|e| Error::new(libc::EPROTO, format!("parse device auth response: {e}")))
}

/// Poll RFC 8628 `POST {token_endpoint}` until authorized, denied, or expired.
pub fn poll_device_authorization(
    cfg: &AuthDiscoveryConfig,
    auth: &DeviceAuthResponse,
    timeout: Duration,
) -> Result<DeviceTokenPayload> {
    let http = build_http_client(timeout)?;
    let mut state = DevicePollState::new(auth.interval, auth.expires_in);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(auth.expires_in.max(1));

    loop {
        if Instant::now() >= deadline || state.is_expired() {
            return Err(Error::new(
                libc::ETIMEDOUT,
                "device authorization code expired before login completed",
            ));
        }

        let resp = http
            .post(&cfg.token_endpoint)
            .form(&[
                ("grant_type", DEVICE_CODE_GRANT_TYPE),
                ("client_id", cfg.device_client_id.as_str()),
                ("device_code", auth.device_code.as_str()),
            ])
            .send()
            .map_err(|e| {
                Error::new(libc::EIO, format!("POST {} failed: {e}", cfg.token_endpoint))
            })?;
        let status = resp.status().as_u16();
        let body = resp.text().unwrap_or_default();

        match state.on_http_response(status, &body) {
            DevicePollStep::Authorized(payload) => return Ok(payload),
            DevicePollStep::Pending { wait_secs } => {
                std::thread::sleep(Duration::from_secs(wait_secs));
                state.record_sleep(wait_secs);
            }
            DevicePollStep::SlowDown { new_interval_secs } => {
                std::thread::sleep(Duration::from_secs(new_interval_secs));
                state.record_sleep(new_interval_secs);
            }
            DevicePollStep::Expired => {
                return Err(Error::new(
                    libc::ETIMEDOUT,
                    "device authorization code expired before login completed",
                ));
            }
            DevicePollStep::AccessDenied => {
                return Err(Error::new(
                    libc::EACCES,
                    "device authorization was denied by the user",
                ));
            }
            DevicePollStep::Failed { error, description } => {
                let msg = match description {
                    Some(desc) => format!("device token poll failed ({error}): {desc}"),
                    None => format!("device token poll failed ({error})"),
                };
                return Err(Error::new(libc::EACCES, msg));
            }
        }
    }
}

/// Exchange an OIDC `id_token` (or `access_token`) at `POST {endpoint}/api/v1/auth/device/exchange`
/// for a scoped, revocable DTFS Personal Access Token (PAT).
pub fn exchange_device_token(
    endpoint: &str,
    tokens: &DeviceTokenPayload,
    prefix: &str,
    readonly: bool,
    ttl_secs: u64,
    timeout: Duration,
) -> Result<DeviceExchangeResponse> {
    let prefix = normalize_prefix(prefix)?;
    let http = build_http_client(timeout)?;
    let url = format!("{}/api/v1/auth/device/exchange", normalize_endpoint_key(endpoint));
    let mut payload = json!({
        "prefix": prefix,
        "readonly": readonly,
        "ttl_secs": ttl_secs,
    });
    if let Some(ref id_tok) = tokens.id_token {
        payload["id_token"] = json!(id_tok);
    }
    if let Some(ref acc_tok) = tokens.access_token {
        payload["access_token"] = json!(acc_tok);
    }
    let resp = http
        .post(&url)
        .json(&payload)
        .send()
        .map_err(|e| Error::new(libc::EIO, format!("POST {url} failed: {e}")))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(http_status_to_err("POST /api/v1/auth/device/exchange", status, &body));
    }
    serde_json::from_str::<DeviceExchangeResponse>(&body)
        .map_err(|e| Error::new(libc::EPROTO, format!("parse device exchange response: {e}")))
}

/// Run the complete interactive RFC 8628 Device Flow, exchange for a PAT, and persist
/// it atomically (`0600`) to `credentials_path`.
#[allow(clippy::too_many_arguments)]
pub fn interactive_device_login(
    endpoint: &str,
    prefix: &str,
    readonly: bool,
    ttl_secs: u64,
    oidc_issuer_fallback: Option<&str>,
    credentials_path: &Path,
    timeout: Duration,
    mut on_prompt: impl FnMut(&DeviceAuthResponse),
) -> Result<StoredCredential> {
    let norm_prefix = normalize_prefix(prefix)?;
    let disc = discover_auth_config(endpoint, oidc_issuer_fallback, None, timeout)?;
    let start = start_device_authorization(&disc, timeout)?;
    on_prompt(&start);
    let tokens = poll_device_authorization(&disc, &start, timeout)?;
    let exchanged = exchange_device_token(
        endpoint,
        &tokens,
        &norm_prefix,
        readonly,
        ttl_secs,
        timeout,
    )?;
    let cred = StoredCredential {
        endpoint: normalize_endpoint_key(endpoint),
        token: exchanged.token,
        token_id: exchanged.token_id,
        prefix: if exchanged.prefix.is_empty() {
            norm_prefix
        } else {
            exchanged.prefix
        },
        readonly: exchanged.readonly,
        expires_at: exchanged.expires_at,
        subject: exchanged.subject,
        updated_at: now_unix_secs(),
    };
    save_credential_atomic(credentials_path, cred.clone())?;
    Ok(cred)
}

/// `GET {endpoint}/api/v1/auth/whoami` using Bearer `token`.
pub fn whoami(endpoint: &str, token: &str, timeout: Duration) -> Result<Value> {
    if token.trim().is_empty() {
        return Err(Error::new(
            libc::EACCES,
            "not authenticated; run `dtfs login` or pass --token-file",
        ));
    }
    let http = build_http_client(timeout)?;
    let url = format!("{}/api/v1/auth/whoami", normalize_endpoint_key(endpoint));
    let resp = http
        .get(&url)
        .bearer_auth(token)
        .send()
        .map_err(|e| Error::new(libc::EIO, format!("GET {url} failed: {e}")))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(http_status_to_err("GET /api/v1/auth/whoami", status, &body));
    }
    serde_json::from_str::<Value>(&body)
        .map_err(|e| Error::new(libc::EPROTO, format!("parse whoami response: {e}")))
}

/// `POST {endpoint}/api/v1/auth/tokens` to mint a new scoped PAT.
pub fn token_create(
    endpoint: &str,
    token: &str,
    prefix: &str,
    readonly: bool,
    ttl_secs: u64,
    name: Option<&str>,
    timeout: Duration,
) -> Result<Value> {
    if token.trim().is_empty() {
        return Err(Error::new(
            libc::EACCES,
            "not authenticated; run `dtfs login` or pass --token-file",
        ));
    }
    let prefix = normalize_prefix(prefix)?;
    let http = build_http_client(timeout)?;
    let url = format!("{}/api/v1/auth/tokens", normalize_endpoint_key(endpoint));
    let mut body_json = json!({
        "prefix": prefix,
        "readonly": readonly,
        "ttl_secs": ttl_secs,
    });
    if let Some(n) = name.map(str::trim).filter(|s| !s.is_empty()) {
        body_json["name"] = json!(n);
    }
    let resp = http
        .post(&url)
        .bearer_auth(token)
        .json(&body_json)
        .send()
        .map_err(|e| Error::new(libc::EIO, format!("POST {url} failed: {e}")))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(http_status_to_err("POST /api/v1/auth/tokens", status, &body));
    }
    serde_json::from_str::<Value>(&body)
        .map_err(|e| Error::new(libc::EPROTO, format!("parse token create response: {e}")))
}

/// `GET {endpoint}/api/v1/auth/tokens` to list active PATs.
pub fn token_list(endpoint: &str, token: &str, timeout: Duration) -> Result<Value> {
    if token.trim().is_empty() {
        return Err(Error::new(
            libc::EACCES,
            "not authenticated; run `dtfs login` or pass --token-file",
        ));
    }
    let http = build_http_client(timeout)?;
    let url = format!("{}/api/v1/auth/tokens", normalize_endpoint_key(endpoint));
    let resp = http
        .get(&url)
        .bearer_auth(token)
        .send()
        .map_err(|e| Error::new(libc::EIO, format!("GET {url} failed: {e}")))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(http_status_to_err("GET /api/v1/auth/tokens", status, &body));
    }
    serde_json::from_str::<Value>(&body)
        .map_err(|e| Error::new(libc::EPROTO, format!("parse token list response: {e}")))
}

/// `DELETE {endpoint}/api/v1/auth/tokens/{token_id}` to revoke a PAT.
pub fn token_revoke(
    endpoint: &str,
    token: &str,
    token_id: &str,
    timeout: Duration,
) -> Result<Value> {
    if token.trim().is_empty() {
        return Err(Error::new(
            libc::EACCES,
            "not authenticated; run `dtfs login` or pass --token-file",
        ));
    }
    let tid = token_id.trim();
    if tid.is_empty() || tid.contains('/') || tid.contains("..") {
        return Err(Error::new(libc::EINVAL, "invalid token_id"));
    }
    let http = build_http_client(timeout)?;
    let url = format!(
        "{}/api/v1/auth/tokens/{tid}",
        normalize_endpoint_key(endpoint)
    );
    let resp = http
        .delete(&url)
        .bearer_auth(token)
        .send()
        .map_err(|e| Error::new(libc::EIO, format!("DELETE {url} failed: {e}")))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(http_status_to_err(
            "DELETE /api/v1/auth/tokens/{id}",
            status,
            &body,
        ));
    }
    if body.trim().is_empty() {
        Ok(json!({"revoked": true, "token_id": tid}))
    } else {
        serde_json::from_str::<Value>(&body)
            .or_else(|_| Ok(json!({"revoked": true, "token_id": tid})))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn device_poll_state_machine_handles_pending_slow_down_denial_expiry_and_success() {
        let mut st = DevicePollState::new(5, 60);
        assert_eq!(st.interval_secs(), 5);

        // 1. authorization_pending -> wait current interval (5s)
        assert_eq!(
            st.on_http_response(400, r#"{"error":"authorization_pending"}"#),
            DevicePollStep::Pending { wait_secs: 5 }
        );
        st.record_sleep(5);

        // 2. slow_down -> RFC 8628 §3.5 adds +5s to interval (5 -> 10s)
        assert_eq!(
            st.on_http_response(400, r#"{"error":"slow_down"}"#),
            DevicePollStep::SlowDown {
                new_interval_secs: 10
            }
        );
        assert_eq!(st.interval_secs(), 10);
        st.record_sleep(10);

        // 3. Another slow_down -> 10 -> 15s
        assert_eq!(
            st.on_http_response(400, r#"{"error":"slow_down"}"#),
            DevicePollStep::SlowDown {
                new_interval_secs: 15
            }
        );
        assert_eq!(st.interval_secs(), 15);
        st.record_sleep(15);

        // 4. Success with id_token -> Authorized
        let ok_body = r#"{"id_token":"eyJ.fake.jwt","access_token":"acc","token_type":"Bearer"}"#;
        match st.on_http_response(200, ok_body) {
            DevicePollStep::Authorized(tok) => {
                assert_eq!(tok.id_token.as_deref(), Some("eyJ.fake.jwt"));
                assert_eq!(tok.access_token.as_deref(), Some("acc"));
            }
            other => panic!("expected Authorized, got {other:?}"),
        }

        // 5. access_denied & expired_token terminal transitions
        let mut st_deny = DevicePollState::new(5, 60);
        assert_eq!(
            st_deny.on_http_response(400, r#"{"error":"access_denied"}"#),
            DevicePollStep::AccessDenied
        );

        let mut st_exp = DevicePollState::new(5, 60);
        assert_eq!(
            st_exp.on_http_response(400, r#"{"error":"expired_token"}"#),
            DevicePollStep::Expired
        );

        // 6. Local timeout exhaustion turns authorization_pending into Expired
        let mut st_local_exp = DevicePollState::new(5, 10);
        st_local_exp.record_sleep(6);
        assert_eq!(
            st_local_exp.on_http_response(400, r#"{"error":"authorization_pending"}"#),
            DevicePollStep::Expired
        );
    }

    #[test]
    fn credential_store_atomic_0600_prefix_coverage_and_logout() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dtfs-auth-test-{}-{}",
            std::process::id(),
            nanos
        ));
        let cred_path = dir.join("nested").join("credentials.json");

        let future_exp = now_unix_secs() + 3600;
        let cred = StoredCredential {
            endpoint: "http://127.0.0.1:9840/".to_owned(),
            token: "dtfs_pat_test_secret_value".to_owned(),
            token_id: Some("tok-123".to_owned()),
            prefix: "/team/ml".to_owned(),
            readonly: false,
            expires_at: Some(future_exp),
            subject: Some("alice".to_owned()),
            updated_at: 0,
        };
        save_credential_atomic(&cred_path, cred).expect("save_credential_atomic");

        // Verify strict 0600 permissions on file and 0700 on parent dir.
        let meta = fs::metadata(&cred_path).expect("stat credentials.json");
        assert_eq!(
            meta.mode() & 0o777,
            0o600,
            "credentials.json must have strict 0600 permissions"
        );
        let dir_meta = fs::metadata(cred_path.parent().unwrap()).expect("stat parent dir");
        assert_eq!(dir_meta.mode() & 0o777, 0o700);

        // Prefix coverage checks: /team/ml covers /team/ml and /team/ml/run1, NOT /team/ml2 or /.
        let hit1 = load_valid_credential_for_mount(
            &cred_path,
            "http://127.0.0.1:9840",
            "/team/ml",
            true,
        )
        .unwrap();
        assert!(hit1.is_some());
        let hit2 = load_valid_credential_for_mount(
            &cred_path,
            "http://127.0.0.1:9840",
            "/team/ml/run1",
            true,
        )
        .unwrap();
        assert!(hit2.is_some());
        assert!(
            load_valid_credential_for_mount(
                &cred_path,
                "http://127.0.0.1:9840",
                "/team/ml2",
                true,
            )
            .unwrap()
            .is_none(),
            "prefix /team/ml must NOT match sibling /team/ml2"
        );
        assert!(
            load_valid_credential_for_mount(&cred_path, "http://127.0.0.1:9840", "/", true)
                .unwrap()
                .is_none()
        );

        // Readonly credential must satisfy readonly mount (require_writable=false) but NOT rw mount.
        let ro_cred = StoredCredential {
            endpoint: "http://127.0.0.1:9841".to_owned(),
            token: "dtfs_pat_ro".to_owned(),
            token_id: Some("tok-ro".to_owned()),
            prefix: "/".to_owned(),
            readonly: true,
            expires_at: Some(future_exp),
            subject: Some("bob".to_owned()),
            updated_at: 0,
        };
        save_credential_atomic(&cred_path, ro_cred).unwrap();
        assert!(
            load_valid_credential_for_mount(&cred_path, "http://127.0.0.1:9841", "/any", false)
                .unwrap()
                .is_some()
        );
        assert!(
            load_valid_credential_for_mount(&cred_path, "http://127.0.0.1:9841", "/any", true)
                .unwrap()
                .is_none()
        );

        // Expired credential is rejected.
        let expired_cred = StoredCredential {
            endpoint: "http://127.0.0.1:9842".to_owned(),
            token: "dtfs_pat_old".to_owned(),
            token_id: None,
            prefix: "/".to_owned(),
            readonly: false,
            expires_at: Some(now_unix_secs().saturating_sub(5)),
            subject: None,
            updated_at: 0,
        };
        save_credential_atomic(&cred_path, expired_cred).unwrap();
        assert!(
            load_valid_credential_for_mount(&cred_path, "http://127.0.0.1:9842", "/", false)
                .unwrap()
                .is_none()
        );

        // Logout removes only the specified endpoint.
        assert!(remove_credential_atomic(&cred_path, "http://127.0.0.1:9840/").unwrap());
        assert!(!remove_credential_atomic(&cred_path, "http://127.0.0.1:9840").unwrap());
        assert!(load_valid_credential(&cred_path, "http://127.0.0.1:9840")
            .unwrap()
            .is_none());
        assert!(load_valid_credential(&cred_path, "http://127.0.0.1:9841")
            .unwrap()
            .is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_ttl_secs_supports_human_units() {
        assert_eq!(parse_ttl_secs("30d").unwrap(), 30 * 86_400);
        assert_eq!(parse_ttl_secs("12h").unwrap(), 12 * 3600);
        assert_eq!(parse_ttl_secs("15m").unwrap(), 900);
        assert_eq!(parse_ttl_secs("3600").unwrap(), 3600);
        assert_eq!(parse_ttl_secs("2w").unwrap(), 14 * 86_400);
        assert!(parse_ttl_secs("0s").is_err());
        assert!(parse_ttl_secs("abc").is_err());
    }
}
