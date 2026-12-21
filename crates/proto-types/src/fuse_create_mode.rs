//! FUSE CREATE, MKDIR and MKNOD share a u32 mode in gRPC and the C ABI.
//! Bits 0..15 retain the Linux type and permissions after applying umask.
//! Bits 16..24 carry only the requested rwx bits removed by umask. Bits
//! 25..31 tag that extension. Older servers extract S_IFMT and persist
//! mode & 07777, so they may over-restrict inherited permissions but never
//! grant an unmasked mode. A zero extension is the original wire format.

const TAG: u32 = 0x5a00_0000;
const TAG_MASK: u32 = 0xfe00_0000;
const LINUX_MODE: u32 = 0xffff;

/// Only for FUSE_DONT_MASK with POSIX ACLs enabled. No per-parent lookup.
pub fn encode(mode: u32, umask: u32) -> u32 {
    let mode = mode & LINUX_MODE;
    let removed = mode & umask & 0o777;
    if removed == 0 {
        return mode;
    }
    TAG | (removed << 16) | (mode & !removed)
}

/// Resolve under the same directory write lock as default ACL inheritance.
/// The restored bits are an upper bound, still subject to the parent's ACL.
pub fn resolve(mode: u32, has_default_acl: bool) -> u32 {
    let masked = mode & LINUX_MODE;
    if has_default_acl && mode & TAG_MASK == TAG {
        masked | ((mode >> 16) & 0o777)
    } else {
        masked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_bits_are_conservative_and_default_acl_recovers_only_requested_bits() {
        for requested in 0..=0o777 {
            let mode = libc::S_IFIFO | 0o7000 | requested;
            for umask in 0..=0o777 {
                let wire = encode(mode, umask);
                assert_eq!(wire & libc::S_IFMT, libc::S_IFIFO);
                assert_eq!(wire & 0o7777, mode & !umask & 0o7777);
                assert_eq!(resolve(wire, false), mode & !umask);
                assert_eq!(resolve(wire, true), mode);
            }
        }
        assert_eq!(encode(0o2750, 0o027), 0o2750);
        assert_eq!(resolve(0o640, true), 0o640);
        assert_eq!(resolve(0xffff_0000 | 0o640, true), 0o640);
    }
}
