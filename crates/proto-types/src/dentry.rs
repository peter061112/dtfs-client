//! Lossless Linux names for the string-keyed metadata tree and ListCookie.
//! Only internal keys can exceed NAME_MAX. External components, including
//! literal spellings of the prefix, are always limited to 255 bytes.
use std::borrow::Cow;

const PREFIX: &str = ".dtfs-raw-v1-";
const MAX: usize = 255;

pub fn encode(bytes: &[u8]) -> Result<Cow<'_, str>, i32> {
    if bytes.len() > MAX {
        return Err(libc::ENAMETOOLONG);
    }
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&0)
        || bytes.contains(&b'/')
    {
        return Err(libc::EINVAL);
    }
    if let Ok(name) = std::str::from_utf8(bytes) {
        return Ok(Cow::Borrowed(name));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut key = String::with_capacity((PREFIX.len() + bytes.len() * 2).max(MAX + 1));
    key.push_str(PREFIX);
    for &b in bytes {
        key.push(HEX[(b >> 4) as usize] as char);
        key.push(HEX[(b & 15) as usize] as char);
    }
    while key.len() <= MAX {
        key.push('~');
    }
    Ok(Cow::Owned(key))
}

/// Reject malformed or non-canonical keys instead of exposing aliases.
pub fn decode(key: &str) -> Result<Cow<'_, [u8]>, i32> {
    if key.len() <= MAX {
        return Ok(Cow::Borrowed(key.as_bytes()));
    }
    if key.len() > PREFIX.len() + MAX * 2 {
        return Err(libc::EIO);
    }
    let hex = key
        .strip_prefix(PREFIX)
        .ok_or(libc::EIO)?
        .trim_end_matches('~');
    if !hex.is_ascii() || hex.len() % 2 != 0 {
        return Err(libc::EIO);
    }
    let mut raw = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        raw.push(u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| libc::EIO)?);
    }
    if encode(&raw).map_err(|_| libc::EIO)?.as_ref() != key {
        return Err(libc::EIO);
    }
    Ok(Cow::Owned(raw))
}

/// Transfer ownership to byte-oriented directory replies without copying UTF-8 names.
pub fn into_bytes(key: String) -> Result<Vec<u8>, i32> {
    if key.len() <= MAX {
        Ok(key.into_bytes())
    } else {
        Ok(decode(&key)?.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_names_round_trip_without_claiming_any_legacy_spelling() {
        for n in 1..=255 {
            let raw = vec![0xff; n];
            let key = encode(&raw).unwrap();
            assert!(key.len() > MAX);
            assert_eq!(encode(key.as_bytes()), Err(libc::ENAMETOOLONG));
            assert_eq!(decode(&key).unwrap().as_ref(), raw.as_slice());
            let legacy = &key[..MAX];
            assert_eq!(encode(legacy.as_bytes()).unwrap(), legacy);
            assert_eq!(decode(legacy).unwrap().as_ref(), legacy.as_bytes());
        }
        assert_eq!(encode(&[0xff; 256]), Err(libc::ENAMETOOLONG));
        for name in ["raw-%FF", "raw-�", "路", "é", "e\u{301}", ".dtfs-raw-v1-ff~"] {
            assert_eq!(encode(name.as_bytes()).unwrap(), name);
        }
    }

    #[test]
    fn malformed_internal_names_do_not_decode_to_aliases() {
        for hex in ["2f", "00", "2e2e", "61", "ff00", "ff2f", "FF", "zz", "f"] {
            let key = format!("{PREFIX}{hex:~<243}");
            assert_eq!(decode(&key), Err(libc::EIO), "{hex}");
        }
        assert_eq!(decode(&"x".repeat(256)), Err(libc::EIO));
    }
}
