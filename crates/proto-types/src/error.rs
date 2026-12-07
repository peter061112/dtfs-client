//! Shared errno-bearing error type and monotonic wall-clock helper.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    pub code: i32,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (errno {})", self.message, self.code)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::new(e.raw_os_error().unwrap_or(libc::EIO), e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::new(libc::EINVAL, e.to_string())
    }
}

/// Current Unix epoch timestamp in nanoseconds (saturated to `u64::MAX`).
pub fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_and_conversions() {
        let e = Error::new(libc::ENOENT, "missing");
        assert_eq!(e.code, libc::ENOENT);
        assert_eq!(e.to_string(), format!("missing (errno {})", libc::ENOENT));

        let io_err = std::io::Error::from_raw_os_error(libc::EACCES);
        let converted: Error = io_err.into();
        assert_eq!(converted.code, libc::EACCES);

        let json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let jconverted: Error = json_err.into();
        assert_eq!(jconverted.code, libc::EINVAL);

        assert!(now_ns() > 0);
    }
}
