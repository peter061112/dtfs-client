//! Lightweight wire protocol types, routing helpers, constants, and host
//! bandwidth limiter shared across DTFS clients and servers.
//!
//! This crate intentionally carries zero network, crypto, compression, or
//! server-side engine dependencies so client crates can compile completely
//! standalone.

pub mod bw;
pub mod constants;
pub mod dentry;
pub mod direct;
pub mod error;
pub mod fuse_create_mode;
pub mod route;

pub use constants::{CHUNK, DIGEST_XATTR};
pub use error::{now_ns, Error, Result};
