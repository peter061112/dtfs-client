//! Pure deterministic object-storage shard routing (FNV-1a 32-bit).
//!
//! Cross-language contract: all DTFS clients (FUSE, clientd, kernel data plane)
//! and servers must compute identical bucket shard assignments via `fnv1a32`
//! and `route_key`. Routing is a pure function of the key string and the data
//! bucket count.

use crate::{Error, Result};

/// FNV-1a 32-bit hash matching the cross-client shard contract.
pub fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in bytes {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Route a backend key to a bucket index in `0..=data_buckets`.
///
/// - `metadata/`, `tree/`, and any non-content-addressed class -> `0` (metadata bucket).
/// - `chunks/<64hex>` and `group-packs/<64hex>` -> `1 + (fnv1a32(hex) as usize) % data_buckets`.
pub fn route_key(key: &str, data_buckets: usize) -> Result<usize> {
    if data_buckets == 0 {
        return Err(Error::new(libc::EINVAL, "no data buckets"));
    }
    let (class, name) = key
        .split_once('/')
        .ok_or_else(|| Error::new(libc::EINVAL, "backend key has no class prefix"))?;
    match class {
        "chunks" | "group-packs" => {
            if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::new(
                    libc::EINVAL,
                    "content-addressed key must end in a 64-hex digest",
                ));
            }
            let shard = (fnv1a32(name.as_bytes()) as usize) % data_buckets;
            Ok(1 + shard)
        }
        _ => Ok(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a32_reference_values() {
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9c_f968);
    }

    #[test]
    fn route_vectors_match_contract() {
        let digest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let key = format!("chunks/{digest}");
        let idx2 = route_key(&key, 2).unwrap();
        let idx4 = route_key(&key, 4).unwrap();
        assert_eq!(idx2, 1 + (fnv1a32(digest.as_bytes()) as usize) % 2);
        assert_eq!(idx4, 1 + (fnv1a32(digest.as_bytes()) as usize) % 4);
        assert!((1..=4).contains(&idx4));
        let pack = format!("group-packs/{digest}");
        assert_eq!(route_key(&pack, 4).unwrap(), route_key(&key, 4).unwrap());
    }

    #[test]
    fn metadata_and_unknown_classes_pin_to_zero() {
        assert_eq!(route_key("metadata/current", 5).unwrap(), 0);
        assert_eq!(route_key("tree/root", 5).unwrap(), 0);
        assert_eq!(route_key("provenance/anything", 5).unwrap(), 0);
    }

    #[test]
    fn malformed_content_keys_fail_closed() {
        assert!(route_key("chunks/short", 5).is_err());
        assert!(route_key("group-packs/zz", 5).is_err());
        assert!(route_key("nodigest", 5).is_err());
        assert!(route_key("chunks/00", 0).is_err());
    }
}
