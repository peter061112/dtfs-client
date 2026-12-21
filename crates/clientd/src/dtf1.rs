//! High-speed async Tokio TCP DTF1 loopback data-plane server (`127.0.0.1:7945`).
//!
//! Wire framing matches `kernel/dtf1_proto.h`, `kernel/WIRE.md`,
//! `crates/server/src/native.rs`, and `crates/server/src/dtf1_batch.rs`:
//! - Request header: 56 bytes big-endian (`struct dtfs_request`).
//! - Response header: 24 bytes big-endian (`struct dtfs_response`).
//! - Opcodes: `AUTH(1)`, `READ(9)`, `WRITE(10)`, `HEARTBEAT(27)`, `ENDMOUNT(28)`,
//!   `READ_BATCH(31)`, `WRITE_BATCH(32)`, `CAPS(34)`, `DATA_BARRIER(46)`.

use crate::write_buf::{DataEngine, ReadRequest};
use dtfs_proto_types::{direct::DirectMtimeMode, now_ns, Error, Result};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
};

static DTF1_ERR_LOG_SEQ: AtomicU64 = AtomicU64::new(0);

fn log_dtf1_error_ratelimited(op: &str, ino: u64, err: &Error) {
    if err.code == libc::ENOENT {
        return;
    }
    let n = DTF1_ERR_LOG_SEQ.fetch_add(1, Ordering::Relaxed);
    if n < 20 || n % 64 == 0 {
        eprintln!(
            "dtfs-clientd DTF1 {op} error (#{n}): ino={ino} errno={} msg={}",
            err.code, err.message
        );
    }
}

pub const DTFS_MAGIC: u32 = 0x4454_4631;
pub const DTFS_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 56;
pub const REPLY_LEN: usize = 24;
pub const DTFS_MAX_PAYLOAD: usize = 1 << 20;
pub const DTFS_WRITE_FRAME_MAX: usize = 4 << 20;
pub const DTFS_MAX_TOKEN: usize = 4096;

pub const DTFS_BATCH_MAX_ITEMS: usize = 32;
pub const DTFS_BATCH_HEADER_BYTES: usize = 4;
pub const DTFS_BATCH_ITEM_BYTES: usize = 28;
pub const DTFS_BATCH_REPLY_BYTES: usize = 8;

pub const OP_AUTH: u16 = 1;
pub const OP_READ: u16 = 9;
pub const OP_WRITE: u16 = 10;
pub const OP_HEARTBEAT: u16 = 27;
pub const OP_ENDMOUNT: u16 = 28;
pub const OP_READ_BATCH: u16 = 31;
pub const OP_WRITE_BATCH: u16 = 32;
pub const OP_CAPS: u16 = 34;
pub const OP_DATA_BARRIER: u16 = 46;

pub const CAP_BATCH: u32 = 1 << 2;
pub const CAP_WRITE_FRAME_4M: u32 = 1 << 16;
pub const CAP_WRITE_MTIME: u32 = 1 << 17;
pub const CAP_STATELESS_DATA: u32 = 1 << 18;
pub const CAP_DATA_BARRIER: u32 = 1 << 19;
pub const CAP_DATA_BARRIER_SIZE: u32 = 1 << 20;
pub const CAP_WRITE_FRESH: u32 = 1 << 21;
pub const SUPPORTED_DATA_CAPS: u32 = CAP_BATCH
    | CAP_WRITE_FRAME_4M
    | CAP_WRITE_MTIME
    | CAP_STATELESS_DATA
    | CAP_DATA_BARRIER
    | CAP_DATA_BARRIER_SIZE
    | CAP_WRITE_FRESH;

pub const WRITE_FLAG_PUNCH: u32 = 1 << 27;
pub const WRITE_FLAG_PUNCH_TAIL: u32 = 1 << 28;
pub const WRITE_FLAG_FRESH_INODE: u32 = 1 << 29;
pub const WRITE_FLAG_KEEP_MTIME: u32 = 1 << 30;
pub const WRITE_FLAG_SET_MTIME: u32 = 1 << 31;
pub const WRITE_FLAG_MTIME_MASK: u32 = WRITE_FLAG_KEEP_MTIME | WRITE_FLAG_SET_MTIME;

pub const BARRIER_FLUSH: u32 = 1;
pub const BARRIER_TRUNCATE: u32 = 2;
pub const BARRIER_DISCARD: u32 = 3;
pub const BARRIER_INVALIDATE: u32 = 4;
pub const BARRIER_PENDING_SIZE: u32 = 5;

#[derive(Debug, Clone, Copy)]
pub struct RequestHeader {
    pub op: u16,
    pub request_id: u64,
    pub ino: u64,
    #[allow(dead_code)]
    pub fh: u64,
    pub offset: u64,
    pub size: u64,
    pub flags: u32,
    pub len: u32,
}

impl RequestHeader {
    pub fn parse(b: &[u8; HEADER_LEN]) -> Result<Self> {
        let magic = be32(b, 0);
        let version = be16(b, 4);
        if magic != DTFS_MAGIC || version != DTFS_VERSION {
            return Err(Error::new(libc::EPROTO, "invalid DTF1 magic/version"));
        }
        let op = be16(b, 6);
        let len = be32(b, 52);
        let max_len = if matches!(op, OP_WRITE | OP_WRITE_BATCH) {
            DTFS_WRITE_FRAME_MAX
        } else {
            DTFS_MAX_PAYLOAD
        };
        if len as usize > max_len {
            return Err(Error::new(libc::EMSGSIZE, "DTF1 request payload too large"));
        }
        Ok(Self {
            op,
            request_id: be64(b, 8),
            ino: be64(b, 16),
            fh: be64(b, 24),
            offset: be64(b, 32),
            size: be64(b, 40),
            flags: be32(b, 48),
            len,
        })
    }
}

pub async fn serve_listener(
    listener: TcpListener,
    engine: Arc<DataEngine>,
    expected_token: Arc<String>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let max_conns = engine.config().max_dtf1_connections.max(1);
    let max_inflight = engine.config().max_dtf1_inflight.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let inflight_sem = Arc::new(Semaphore::new(max_inflight));
    let mut conn_tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("dtfs-clientd dtf1 accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        continue;
                    }
                };
                while conn_tasks.try_join_next().is_some() {}
                let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
                    engine
                        .metrics()
                        .dtf1_conn_rejected_total
                        .fetch_add(1, Ordering::Relaxed);
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let eng = Arc::clone(&engine);
                let tok = Arc::clone(&expected_token);
                let req_sem = Arc::clone(&inflight_sem);
                let conn_shutdown = shutdown.clone();
                conn_tasks.spawn(async move {
                    let _conn_permit = conn_permit;
                    eng.metrics().active_connections.fetch_add(1, Ordering::Relaxed);
                    handle_connection(stream, eng.clone(), tok, req_sem, conn_shutdown).await;
                    eng.metrics().active_connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
    drop(listener);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    conn_tasks.abort_all();
    Ok(())
}

async fn handle_connection(
    mut stream: TcpStream,
    engine: Arc<DataEngine>,
    expected_token: Arc<String>,
    inflight_sem: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut authed = false;
    let mut mount_id = 0u64;
    let mut last_batch_req_id: Option<u64> = None;
    let mut header_buf = [0u8; HEADER_LEN];
    let mut body_buf: Vec<u8> = Vec::new();
    let mut small_frame_streak: u32 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }
        let read_res = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
            res = stream.read_exact(&mut header_buf) => res,
        };
        if read_res.is_err() {
            break;
        }
        let req = match RequestHeader::parse(&header_buf) {
            Ok(r) => r,
            Err(_) => break,
        };

        if !authed && (req.op != OP_AUTH || req.len == 0 || req.len as usize > DTFS_MAX_TOKEN) {
            let _ = write_reply(
                &mut stream,
                &req,
                Err(Error::new(libc::EACCES, "DTF1 AUTH required")),
            )
            .await;
            break;
        }

        let payload_len = req.len as usize;
        if payload_len > 0 {
            if body_buf.len() < payload_len {
                body_buf.resize(payload_len, 0);
            }
            if stream.read_exact(&mut body_buf[..payload_len]).await.is_err() {
                break;
            }
        }
        let body = &body_buf[..payload_len];

        let result = if !authed {
            let auth_res = validate_auth(body, expected_token.as_str());
            // Zero token bytes in receive buffer.
            body_buf[..payload_len].fill(0);
            match auth_res {
                Ok(()) => {
                    authed = true;
                    mount_id = req.ino;
                    Ok(synthetic_root_stat_bytes())
                }
                Err(e) => Err(e),
            }
        } else {
            let Ok(_inflight_permit) = inflight_sem.acquire().await else {
                break;
            };
            dispatch_authed(
                &engine,
                &req,
                body,
                mount_id,
                &mut last_batch_req_id,
            )
            .await
        };

        let close_after = !authed;
        if write_reply(&mut stream, &req, result).await.is_err() || close_after {
            break;
        }
        // Shrink huge temporary buffer only after sustained small traffic (avoiding
        // munmap + re-fault churn when HEARTBEAT / BARRIER frames interleave with 4 MiB writes).
        if payload_len > 64 * 1024 {
            small_frame_streak = 0;
        } else if body_buf.capacity() > DTFS_MAX_PAYLOAD {
            small_frame_streak = small_frame_streak.saturating_add(1);
            if small_frame_streak >= 16 {
                body_buf = Vec::new();
                small_frame_streak = 0;
            }
        }
    }
}

async fn dispatch_authed(
    engine: &Arc<DataEngine>,
    req: &RequestHeader,
    body: &[u8],
    mount_id: u64,
    last_batch_req_id: &mut Option<u64>,
) -> Result<Vec<u8>> {
    match req.op {
        OP_AUTH => Err(Error::new(libc::EALREADY, "already authenticated")),
        OP_CAPS => handle_caps(body),
        OP_HEARTBEAT => Ok(Vec::new()),
        OP_ENDMOUNT => {
            engine.flush(0, true).await?;
            Ok(Vec::new())
        }
        OP_WRITE => {
            let (mtime_mode, mtime_ns) = decode_write_mtime(req.flags, req.size)?;
            let fresh_inode = (req.flags & WRITE_FLAG_FRESH_INODE) != 0;
            let written = engine
                .write_async_with_fresh(
                    req.ino,
                    req.offset,
                    body,
                    mtime_mode,
                    mtime_ns,
                    mount_id,
                    fresh_inode,
                )
                .await?;
            // Exact wire contract: `OP_WRITE(10)` replies with `be64(written)` (8 bytes),
            // matching `crates/server/src/dtf1_batch.rs:327` and `kernel/dtfs.c:11686`.
            Ok((written as u64).to_be_bytes().to_vec())
        }
        OP_WRITE_BATCH => {
            if *last_batch_req_id == Some(req.request_id) {
                return Err(Error::new(libc::EINVAL, "duplicate batch request_id"));
            }
            *last_batch_req_id = Some(req.request_id);
            let (mtime_mode, mtime_ns) = decode_write_mtime(req.flags, req.size)?;
            let fresh_inode = (req.flags & WRITE_FLAG_FRESH_INODE) != 0;
            handle_write_batch(engine, body, mtime_mode, mtime_ns, mount_id, fresh_inode).await
        }
        OP_READ => {
            let size = usize::try_from(req.size)
                .ok()
                .filter(|n| *n <= DTFS_MAX_PAYLOAD)
                .ok_or_else(|| Error::new(libc::EMSGSIZE, "READ size exceeds 1 MiB"))?;
            let mut res = engine
                .read_batch(&[ReadRequest {
                    ino: req.ino,
                    offset: req.offset,
                    size,
                }])
                .await;
            let out = res
                .pop()
                .unwrap_or_else(|| Err(Error::new(libc::EIO, "missing read result")));
            if let Err(ref e) = out {
                log_dtf1_error_ratelimited("READ", req.ino, e);
            }
            out
        }
        OP_READ_BATCH => {
            if *last_batch_req_id == Some(req.request_id) {
                return Err(Error::new(libc::EINVAL, "duplicate batch request_id"));
            }
            *last_batch_req_id = Some(req.request_id);
            handle_read_batch(engine, body).await
        }
        OP_DATA_BARRIER => match req.flags {
            BARRIER_FLUSH => {
                if let Err(e) = engine.flush(req.ino, true).await {
                    log_dtf1_error_ratelimited("BARRIER_FLUSH", req.ino, &e);
                    return Err(e);
                }
                Ok(Vec::new())
            }
            BARRIER_TRUNCATE => {
                engine.truncate(req.ino, req.offset).await?;
                Ok(Vec::new())
            }
            BARRIER_DISCARD => {
                engine.discard(req.ino);
                Ok(Vec::new())
            }
            BARRIER_INVALIDATE => {
                engine.invalidate(req.ino);
                Ok(Vec::new())
            }
            BARRIER_PENDING_SIZE => {
                let (pending_size, flags) = engine.pending_size(req.ino);
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(&pending_size.to_be_bytes());
                out.extend_from_slice(&flags.to_be_bytes());
                Ok(out)
            }
            _ => Err(Error::new(libc::EINVAL, "unknown DATA_BARRIER flags")),
        },
        _ => Err(Error::new(libc::ENOSYS, "unsupported DTF1 data-plane opcode")),
    }
}

fn validate_auth(body: &[u8], expected_token: &str) -> Result<()> {
    if body.is_empty() || body.len() > DTFS_MAX_TOKEN || body.contains(&0) {
        return Err(Error::new(libc::EACCES, "invalid AUTH token bounds"));
    }
    let presented = std::str::from_utf8(body)
        .map_err(|_| Error::new(libc::EACCES, "non-UTF8 AUTH token"))?;
    if constant_time_eq(presented.as_bytes(), expected_token.as_bytes()) {
        Ok(())
    } else {
        Err(Error::new(libc::EACCES, "AUTH token mismatch"))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Synthetic 64-byte root `struct dtfs_stat` matching `kernel/WIRE.md` & `kernel/dtfs.c:2616`.
fn synthetic_root_stat_bytes() -> Vec<u8> {
    let now = now_ns();
    let mut out = Vec::with_capacity(64);
    // u64: ino=1, size=0, atime_ns, mtime_ns, ctime_ns
    for n in [1u64, 0u64, now, now, now] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    // u32: mode=0o755, uid=0, gid=0, nlink=2, kind=2 (Dir), rdev=0
    for n in [0o755u32, 0, 0, 2, 2, 0] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out
}

fn handle_caps(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() != 16 {
        return Err(Error::new(libc::EINVAL, "CAPS payload must be 16 bytes"));
    }
    let client_caps = be32(body, 0);
    let data_min = be32(body, 4);
    let data_max = be32(body, 8);
    let reserved = be32(body, 12);
    if reserved != 0 || data_min > data_max {
        return Err(Error::new(libc::EINVAL, "invalid CAPS request fields"));
    }
    let granted = client_caps & SUPPORTED_DATA_CAPS;
    let mut out = vec![0u8; 56];
    out[..4].copy_from_slice(&granted.to_be_bytes());
    Ok(out)
}

fn decode_write_mtime(flags: u32, size: u64) -> Result<(DirectMtimeMode, u64)> {
    if flags & (WRITE_FLAG_PUNCH | WRITE_FLAG_PUNCH_TAIL) != 0 {
        return match flags {
            WRITE_FLAG_PUNCH if size != 0 => Ok((DirectMtimeMode::Punch, size)),
            WRITE_FLAG_PUNCH_TAIL if size != 0 => Ok((DirectMtimeMode::PunchTail, size)),
            _ => Err(Error::new(libc::EINVAL, "invalid punch flags")),
        };
    }
    match flags & WRITE_FLAG_MTIME_MASK {
        0 => Ok((DirectMtimeMode::Now, 0)),
        WRITE_FLAG_KEEP_MTIME => Ok((DirectMtimeMode::Preserve, 0)),
        WRITE_FLAG_SET_MTIME if size != 0 => Ok((DirectMtimeMode::Set, size)),
        _ => Err(Error::new(libc::EINVAL, "invalid WRITE mtime flags")),
    }
}

async fn handle_write_batch(
    engine: &Arc<DataEngine>,
    body: &[u8],
    mtime_mode: DirectMtimeMode,
    mtime_ns: u64,
    mount_id: u64,
    fresh_inode: bool,
) -> Result<Vec<u8>> {
    if body.len() < DTFS_BATCH_HEADER_BYTES {
        return Err(Error::new(libc::EINVAL, "short WRITE_BATCH header"));
    }
    if body.len() > DTFS_WRITE_FRAME_MAX {
        return Err(Error::new(libc::EMSGSIZE, "WRITE_BATCH exceeds 4 MiB"));
    }
    let count = be32(body, 0) as usize;
    if count == 0 || count > DTFS_BATCH_MAX_ITEMS {
        return Err(Error::new(libc::EINVAL, "WRITE_BATCH count out of range"));
    }

    // Validate all items up front before applying any write (atomic framing validation).
    let mut items: Vec<(u64, u64, &[u8])> = Vec::with_capacity(count);
    let mut rem = &body[DTFS_BATCH_HEADER_BYTES..];
    for _ in 0..count {
        if rem.len() < DTFS_BATCH_ITEM_BYTES {
            return Err(Error::new(libc::EINVAL, "WRITE_BATCH record truncated"));
        }
        let (rec, tail) = rem.split_at(DTFS_BATCH_ITEM_BYTES);
        let ino = be64(rec, 0);
        let _fh = be64(rec, 8);
        let offset = be64(rec, 16);
        let size = be32(rec, 24) as usize;
        if size == 0 {
            return Err(Error::new(libc::EINVAL, "WRITE_BATCH zero-size item"));
        }
        if size > DTFS_MAX_PAYLOAD {
            return Err(Error::new(libc::EMSGSIZE, "WRITE_BATCH item exceeds 1 MiB"));
        }
        if tail.len() < size {
            return Err(Error::new(libc::EINVAL, "WRITE_BATCH payload truncated"));
        }
        let (data, next) = tail.split_at(size);
        items.push((ino, offset, data));
        rem = next;
    }
    if !rem.is_empty() {
        return Err(Error::new(libc::EINVAL, "WRITE_BATCH trailing bytes"));
    }

    // Defensive: header-level `WRITE_FLAG_FRESH_INODE` is only applied when every item
    // in the batch belongs to the same inode (preventing cross-inode clobbering).
    let single_ino_fresh = fresh_inode
        && !items.is_empty()
        && items.iter().all(|(ino, _, _)| *ino == items[0].0);

    // Exact wire reply: `count * 8B {errno: be32, written: be32}` (NO leading count!).
    let mut out = Vec::with_capacity(count * DTFS_BATCH_REPLY_BYTES);
    for (idx, (ino, offset, data)) in items.into_iter().enumerate() {
        match engine
            .write_async_with_fresh(
                ino,
                offset,
                data,
                mtime_mode,
                mtime_ns,
                mount_id,
                single_ino_fresh && idx == 0,
            )
            .await
        {
            Ok(written) => {
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(written as u32).to_be_bytes());
            }
            Err(e) => {
                log_dtf1_error_ratelimited("WRITE_BATCH", ino, &e);
                out.extend_from_slice(&wire_errno(&e).to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
            }
        }
    }
    Ok(out)
}

async fn handle_read_batch(engine: &Arc<DataEngine>, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() < DTFS_BATCH_HEADER_BYTES {
        return Err(Error::new(libc::EINVAL, "short READ_BATCH header"));
    }
    if body.len() > DTFS_MAX_PAYLOAD {
        return Err(Error::new(libc::EMSGSIZE, "READ_BATCH exceeds 1 MiB"));
    }
    let count = be32(body, 0) as usize;
    if count == 0 || count > DTFS_BATCH_MAX_ITEMS {
        return Err(Error::new(libc::EINVAL, "READ_BATCH count out of range"));
    }
    if body.len() != DTFS_BATCH_HEADER_BYTES + count * DTFS_BATCH_ITEM_BYTES {
        return Err(Error::new(libc::EINVAL, "READ_BATCH length mismatch"));
    }

    let mut reqs = Vec::with_capacity(count);
    let mut max_reply = count * DTFS_BATCH_REPLY_BYTES;
    for rec in body[DTFS_BATCH_HEADER_BYTES..].chunks_exact(DTFS_BATCH_ITEM_BYTES) {
        let ino = be64(rec, 0);
        let _fh = be64(rec, 8);
        let offset = be64(rec, 16);
        let size = be32(rec, 24) as usize;
        if size == 0 {
            return Err(Error::new(libc::EINVAL, "READ_BATCH zero-size item"));
        }
        if size > DTFS_MAX_PAYLOAD {
            return Err(Error::new(libc::EMSGSIZE, "READ_BATCH item exceeds 1 MiB"));
        }
        max_reply = max_reply
            .checked_add(size)
            .filter(|t| *t <= DTFS_MAX_PAYLOAD)
            .ok_or_else(|| Error::new(libc::EMSGSIZE, "READ_BATCH reply exceeds 1 MiB"))?;
        reqs.push(ReadRequest { ino, offset, size });
    }

    let results = engine.read_batch(&reqs).await;
    // Exact wire reply: per item `{errno: be32, length: be32}` + `data[length]` if errno == 0 (NO leading count!).
    let mut out = Vec::with_capacity(count * DTFS_BATCH_REPLY_BYTES);
    for (req, res) in reqs.iter().zip(results.into_iter()) {
        match res {
            Ok(data) if data.len() <= req.size => {
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(&data);
            }
            Ok(_) => {
                out.extend_from_slice(&(libc::EIO as u32).to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
            }
            Err(e) => {
                log_dtf1_error_ratelimited("READ_BATCH", req.ino, &e);
                out.extend_from_slice(&wire_errno(&e).to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
            }
        }
    }
    Ok(out)
}

fn wire_errno(err: &Error) -> u32 {
    if err.code == libc::ENOMEM {
        libc::EBUSY as u32
    } else if (1..=4095).contains(&err.code) {
        err.code as u32
    } else {
        libc::EIO as u32
    }
}

async fn write_reply(
    stream: &mut TcpStream,
    req: &RequestHeader,
    res: Result<Vec<u8>>,
) -> std::io::Result<()> {
    let (errno, data) = match res {
        Ok(b) if b.len() <= DTFS_MAX_PAYLOAD => (0u32, b),
        Ok(_) => (libc::EMSGSIZE as u32, Vec::new()),
        Err(e) => (wire_errno(&e), Vec::new()),
    };
    let mut hdr = [0u8; REPLY_LEN];
    hdr[0..4].copy_from_slice(&DTFS_MAGIC.to_be_bytes());
    hdr[4..6].copy_from_slice(&DTFS_VERSION.to_be_bytes());
    hdr[6..8].copy_from_slice(&req.op.to_be_bytes());
    hdr[8..16].copy_from_slice(&req.request_id.to_be_bytes());
    hdr[16..20].copy_from_slice(&errno.to_be_bytes());
    hdr[20..24].copy_from_slice(&(data.len() as u32).to_be_bytes());

    if data.is_empty() {
        stream.write_all(&hdr).await
    } else if data.len() <= 4096 {
        let mut combined = Vec::with_capacity(REPLY_LEN + data.len());
        combined.extend_from_slice(&hdr);
        combined.extend_from_slice(&data);
        stream.write_all(&combined).await
    } else {
        stream.write_all(&hdr).await?;
        stream.write_all(&data).await
    }
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn be64(b: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(b[i..i + 8].try_into().expect("fixed wire field"))
}
