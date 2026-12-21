//! Explicit range operations on an existing file. Linux FUSE 5.15 and 6.8
//! reject both shift flags before sending a request to the daemon.
use super::{Args, Error, Result};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

const BLOCK: usize = 4096;
const MAX_REWRITE: u64 = 16 << 20;
const USAGE: &str = "dtfs range collapse|insert PATH OFFSET LENGTH (bytes)";

pub(super) fn is_dtfs_fuse(file: &File) -> Result<bool> {
    // Identify the open inode's mount, never a pathname resolved a second time.
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    let id = info
        .lines()
        .find_map(|s| s.strip_prefix("mnt_id:").map(str::trim))
        .ok_or_else(|| Error::new(libc::EOPNOTSUPP, "missing file mount ID"))?;
    let mounts = std::fs::read_to_string("/proc/self/mountinfo")?;
    Ok(mounts.lines().any(|line| {
        line.split_whitespace().next() == Some(id)
            && matches!(
                line.split_once(" - ")
                    .and_then(|(_, s)| s.split_whitespace().next()),
                Some("fuse.dtfs" | "fuse.dtfs-fuse")
            )
    }))
}

pub(super) fn validate(insert: bool, size: u64, offset: u64, length: u64) -> Result<u64> {
    if length == 0 || (offset | length) % BLOCK as u64 != 0 || offset >= size {
        return Err(Error::new(
            libc::EINVAL,
            "expected aligned offset before EOF and positive aligned length",
        ));
    }
    if insert {
        size.checked_add(length)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| Error::new(libc::EFBIG, "insert would exceed maximum file size"))
    } else if length >= size - offset {
        Err(Error::new(
            libc::EINVAL,
            "collapse must leave bytes after the range",
        ))
    } else {
        Ok(size - length)
    }
}

fn allocate(file: &File, mode: i32, offset: u64, length: u64) -> io::Result<()> {
    // SAFETY: the caller owns the descriptor and the range fits signed off_t.
    if unsafe { libc::fallocate(file.as_raw_fd(), mode, offset as _, length as _) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// Keep holes separate from allocated zero pages. Never infer allocation
// from the payload: a completely zero-filled data page is still data.
fn extents(file: &File, start: u64, end: u64) -> Result<Vec<bool>> {
    let mut pages = vec![false; ((end - start) as usize).div_ceil(BLOCK)];
    let mut pos = start;
    while pos < end {
        // SAFETY: the file stays open and pos is within the original file.
        let data = unsafe { libc::lseek(file.as_raw_fd(), pos as _, libc::SEEK_DATA) };
        if data < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(e.into());
        }
        let data = data as u64;
        if data < pos || data >= end {
            return Err(Error::new(libc::EIO, "inconsistent SEEK_DATA"));
        }
        // SAFETY: data is a valid offset returned for this same file.
        let hole = unsafe { libc::lseek(file.as_raw_fd(), data as _, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let hole = hole as u64;
        if hole <= data || hole > end {
            return Err(Error::new(libc::EIO, "inconsistent SEEK_HOLE"));
        }
        pages[(data - start) as usize / BLOCK..((hole - start) as usize).div_ceil(BLOCK)]
            .fill(true);
        pos = hole;
    }
    Ok(pages)
}

fn rewrite(file: &File, start: u64, gap: usize, bytes: &[u8], pages: &[bool]) -> Result<()> {
    let size = start + (gap + bytes.len()) as u64;
    if size > file.metadata()?.len() {
        file.set_len(size)?;
    }
    let mut page = 0;
    while page < pages.len() {
        let data = pages[page];
        let first = page * BLOCK;
        while page < pages.len() && pages[page] == data {
            page += 1;
        }
        let stop = (page * BLOCK).min(gap + bytes.len());
        let offset = start + first as u64;
        if data {
            file.write_all_at(&bytes[first - gap..stop - gap], offset)?;
        } else {
            allocate(
                file,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset,
                (page * BLOCK - first) as u64,
            )?;
        }
    }
    if file.metadata()?.len() != size {
        file.set_len(size)?;
    }
    file.sync_all()?;
    let mut block = [0u8; BLOCK];
    for i in 0..gap / BLOCK {
        file.read_exact_at(&mut block, start + (i * BLOCK) as u64)?;
        if block.iter().any(|&byte| byte != 0) {
            return Err(Error::new(libc::EIO, "inserted gap is not zero"));
        }
    }
    for (i, chunk) in bytes.chunks(BLOCK).enumerate() {
        file.read_exact_at(&mut block[..chunk.len()], start + (gap + i * BLOCK) as u64)?;
        if &block[..chunk.len()] != chunk {
            return Err(Error::new(libc::EIO, "range readback mismatch"));
        }
    }
    if file.metadata()?.len() != size || extents(file, start, size)? != pages {
        return Err(Error::new(libc::EIO, "range size or sparse layout changed"));
    }
    Ok(())
}

pub(super) fn shift(
    file: &File,
    insert: bool,
    offset: u64,
    length: u64,
    size: u64,
    target: u64,
) -> Result<()> {
    if validate(insert, size, offset, length)? != target {
        return Err(Error::new(libc::EINVAL, "inconsistent range size"));
    }
    // Do not start a multi-write edit if the process cannot restore the
    // original tail without crossing its file-size limit.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit fills the supplied structure and does not retain it.
    if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if size.max(target) > limit.rlim_cur {
        return Err(Error::new(
            libc::EFBIG,
            "file size exceeds the process limit",
        ));
    }
    if size.max(target) - offset > MAX_REWRITE {
        return Err(Error::new(
            libc::EOPNOTSUPP,
            "FUSE range rewrite exceeds 16 MiB",
        ));
    }
    let mut original = Vec::new();
    let tail = (size - offset) as usize;
    original
        .try_reserve_exact(tail)
        .map_err(|_| Error::new(libc::ENOMEM, "range buffer"))?;
    original.resize(tail, 0);
    let before = file.metadata()?;
    if before.len() != size {
        return Err(Error::new(libc::EAGAIN, "file size changed"));
    }
    file.read_exact_at(&mut original, offset)?;
    let layout = extents(file, offset, size)?;
    let after = file.metadata()?;
    if before.len() != after.len()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        return Err(Error::new(
            libc::EAGAIN,
            "file changed while reading the range",
        ));
    }
    let length = length as usize;
    let (skip, gap) = if insert { (0, length) } else { (length, 0) };
    let mut next = vec![false; gap / BLOCK];
    next.extend_from_slice(&layout[skip / BLOCK..]);
    // Reserve the new logical size before rewriting. A rejected extension
    // must not trigger any writes to the untouched original file.
    if insert {
        file.set_len(target)?;
    }
    if let Err(error) = rewrite(file, offset, gap, &original[skip..], &next) {
        // Retain the bounded snapshot until fsync and readback both succeed.
        if let Err(restore) = rewrite(file, offset, 0, &original, &layout) {
            return Err(Error::new(
                libc::EIO,
                format!("range failed ({error}); restore failed ({restore}); inspect the file"),
            ));
        }
        return Err(error);
    }
    Ok(())
}

pub(super) fn command(args: &Args) -> Result<()> {
    let [_, operation, path, offset, length] = args.words.as_slice() else {
        return Err(Error::new(libc::EINVAL, USAGE));
    };
    if !args.options.is_empty() {
        return Err(Error::new(libc::EINVAL, USAGE));
    }
    let insert = match operation.as_str() {
        "insert" => true,
        "collapse" => false,
        _ => return Err(Error::new(libc::EINVAL, USAGE)),
    };
    let number = |s: &str| {
        s.parse::<u64>()
            .map_err(|_| Error::new(libc::EINVAL, USAGE))
    };
    let (offset, length) = (number(offset)?, number(length)?);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::new(libc::EINVAL, "regular file required"));
    }
    // Cooperating callers serialize on the inode, including through hard links.
    // SAFETY: this descriptor stays open until after the final readback.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let size = file.metadata()?.len();
    let target = validate(insert, size, offset, length)?;
    file.sync_all()?;
    let mode = if insert {
        libc::FALLOC_FL_INSERT_RANGE
    } else {
        libc::FALLOC_FL_COLLAPSE_RANGE
    };
    let backend = match allocate(&file, mode, offset, length) {
        Ok(()) => {
            file.sync_all()?;
            "native"
        }
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) && is_dtfs_fuse(&file)? => {
            shift(&file, insert, offset, length, size, target)?;
            "fuse-compat"
        }
        Err(e) => return Err(e.into()),
    };
    if file.metadata()?.len() != target {
        return Err(Error::new(libc::EIO, "unexpected final size"));
    }
    println!(
        "{}",
        serde_json::json!({"backend":backend,"size":target,"operation":operation})
    );
    Ok(())
}
