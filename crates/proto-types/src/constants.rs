//! Shared wire-level filesystem constants.

/// Fixed 1 MiB content-addressed chunk granularity.
pub const CHUNK: usize = 1024 * 1024;

/// Extended attribute exposing the 64-byte lowercase hex SHA-256 file digest.
pub const DIGEST_XATTR: &str = "user.sha256";
