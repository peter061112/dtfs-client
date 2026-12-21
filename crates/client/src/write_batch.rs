//! A short cohort of small typed writes shares one bounded authority request.
use super::{Client, Error, RawFileIo, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

pub(super) const MAX_WRITE: usize = 16 * 1024;
const MAX_ITEMS: usize = 32;
const PAGE_BYTES: usize = 4096;
const COLLECTION_WINDOW: Duration = Duration::from_micros(80);
const REQUEST_RECORD: usize = 28;
const REPLY_RECORD: usize = 8;
const MAGIC: &[u8; 8] = b"DTFWB001";

struct Write {
    io: RawFileIo,
    data: Vec<u8>,
    deadline: Instant,
    result: mpsc::SyncSender<Result<usize>>,
}

struct PagePack {
    bytes: Vec<u8>,
    hashes: Vec<String>,
    indices: Vec<usize>,
}

#[derive(Serialize)]
struct PagePackCommit<'a> {
    receipt: &'a Value,
    writes: Vec<PagePackWrite>,
}

#[derive(Serialize)]
struct PagePackWrite {
    ino: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    fh: Option<u64>,
    offset: u64,
    page_index: usize,
}

#[derive(Default)]
struct Pending {
    writes: Vec<Write>,
    // None with pending writes means the cohort is sealed while acquiring a
    // transport permit. Only one bounded cohort waits without a permit.
    collect_until: Option<Instant>,
}

#[derive(Default)]
pub(super) struct WriteBatch {
    active: AtomicUsize,
    pending: Mutex<Pending>,
    changed: Condvar,
}

struct ActiveWrite<'a>(&'a AtomicUsize);

impl Drop for ActiveWrite<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// ETIMEDOUT here is ambiguous: the sealed cohort may already have been
// executed by the authority and only its reply was lost. Callers must treat it
// as transient pressure, not as "not applied", and must not blindly replay a
// mutation with different bytes. The FUSE writeback queue retries the same
// offset with the same content, which is idempotent.
fn deadline_error() -> Error {
    Error::new(libc::ETIMEDOUT, "batched write deadline expired")
}

fn queue_error() -> Error {
    Error::new(libc::EIO, "write batch queue unavailable")
}

fn protocol_error() -> Error {
    Error::new(libc::EPROTO, "invalid write batch response")
}

fn is_page(io: RawFileIo) -> bool {
    io.size == PAGE_BYTES && io.offset % PAGE_BYTES as u64 == 0
}

fn page_pack(writes: &[Write]) -> Result<Option<PagePack>> {
    if writes.is_empty()
        || writes.len() > MAX_ITEMS
        || !writes
            .iter()
            .all(|write| is_page(write.io) && write.data.len() == PAGE_BYTES)
    {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(writes.len() * PAGE_BYTES)
        .map_err(|_| Error::new(libc::ENOMEM, "peer page pack allocation"))?;
    let mut pages = BTreeMap::new();
    let mut hashes = Vec::with_capacity(writes.len());
    let mut indices = Vec::with_capacity(writes.len());
    for write in writes {
        let digest = Sha256::digest(&write.data);
        let key: [u8; 32] = digest.into();
        let index = if let Some(&index) = pages.get(&key) {
            let start = index * PAGE_BYTES;
            if bytes[start..start + PAGE_BYTES] != write.data {
                return Err(Error::new(libc::EIO, "peer page digest collision"));
            }
            index
        } else {
            let index = hashes.len();
            pages.insert(key, index);
            hashes.push(format!("{digest:x}"));
            bytes.extend_from_slice(&write.data);
            index
        };
        indices.push(index);
    }
    Ok(Some(PagePack {
        bytes,
        hashes,
        indices,
    }))
}

fn decode_reply(frame: &[u8], writes: &[Write]) -> Result<Vec<Result<usize>>> {
    let records = frame.strip_prefix(MAGIC).ok_or_else(protocol_error)?;
    if records.len() != writes.len() * REPLY_RECORD {
        return Err(protocol_error());
    }
    records
        .chunks_exact(REPLY_RECORD)
        .zip(writes)
        .map(|(record, write)| {
            let errno = u32::from_le_bytes(record[..4].try_into().expect("fixed record width"));
            let written =
                u32::from_le_bytes(record[4..].try_into().expect("fixed record width")) as usize;
            match errno {
                0 if written <= write.io.size => Ok(Ok(written)),
                1..=4095 if written == 0 => {
                    Ok(Err(Error::new(errno as i32, "batched write item failed")))
                }
                _ => Err(protocol_error()),
            }
        })
        .collect()
}

impl Client {
    /// Send a pre-coalesced cohort of same-inode writes directly over
    /// `/api/v1/write-batch` (up to 32 <=16 KiB items per HTTP POST) when raw
    /// HTTP IO is active, avoiding 1-item-per-RTT degradation in single-worker
    /// background writeback drains.
    pub fn write_many_at(
        &self,
        ino: u64,
        items: &[(u64, u64, i32, &[u8])],
    ) -> Vec<Result<usize>> {
        if items.is_empty() {
            return Vec::new();
        }
        if !self.0.config.raw_http_io
            || self.0.config.peer_writes
            || items.len() == 1
            || items.iter().any(|(_, _, flags, data)| {
                flags & libc::O_APPEND != 0 || data.is_empty() || data.len() > MAX_WRITE
            })
        {
            return items
                .iter()
                .map(|(fh, offset, flags, data)| self.write_at(ino, *fh, *offset, *flags, data))
                .collect();
        }
        let mut out = Vec::with_capacity(items.len());
        let mut idx = 0;
        while idx < items.len() {
            let end = (idx + MAX_ITEMS).min(items.len());
            let slice = &items[idx..end];
            let total_bytes: usize = slice.iter().map(|(_, _, _, d)| d.len()).sum();
            let deadline = Instant::now() + crate::pressure_timeout();
            if let Err(err) = self.0.write.charge(total_bytes, crate::pressure_timeout()) {
                out.extend((0..slice.len()).map(|_| Err(err.clone())));
                idx = end;
                continue;
            }
            let mut writes = Vec::with_capacity(slice.len());
            let mut build_err: Option<Error> = None;
            for &(fh, offset, _flags, data) in slice {
                match RawFileIo::new(ino, Some(fh), offset, data.len(), true) {
                    Ok(io) => {
                        let (tx, _rx) = mpsc::sync_channel(1);
                        writes.push(Write {
                            io,
                            data: data.to_vec(),
                            deadline,
                            result: tx,
                        });
                    }
                    Err(e) => {
                        build_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(err) = build_err {
                out.extend((0..slice.len()).map(|_| Err(err.clone())));
                idx = end;
                continue;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                out.extend((0..slice.len()).map(|_| Err(deadline_error())));
                idx = end;
                continue;
            }
            let _permit = match self.0.data_gate.acquire(remaining) {
                Ok(permit) => permit,
                Err(err) => {
                    out.extend((0..slice.len()).map(|_| Err(err.clone())));
                    idx = end;
                    continue;
                }
            };
            match self.send_write_batch(&mut writes, deadline) {
                Ok(batch_res) => out.extend(batch_res),
                Err(err) => out.extend((0..slice.len()).map(|_| Err(err.clone()))),
            }
            idx = end;
        }
        out
    }

    pub(super) fn write_batch_or_raw(&self, io: RawFileIo, data: Vec<u8>) -> Result<usize> {
        let deadline = Instant::now() + crate::pressure_timeout();
        self.0.write.charge(io.size, crate::pressure_timeout())?;
        let active = &self.0.write_batch.active;
        let overlaps = active.fetch_add(1, Ordering::Relaxed) != 0;
        let _active = ActiveWrite(active);
        // At depth one there is no competing write to amortize the wait.
        if overlaps {
            self.write_coalesced(io, data, deadline, COLLECTION_WINDOW)
        } else if self.0.config.peer_page_writes && is_page(io) {
            self.write_coalesced(io, data, deadline, Duration::ZERO)
        } else {
            self.write_raw_until(io, Cow::Owned(data), deadline)
        }
    }

    fn write_coalesced(
        &self,
        io: RawFileIo,
        data: Vec<u8>,
        deadline: Instant,
        window: Duration,
    ) -> Result<usize> {
        let batch = &self.0.write_batch;
        let mut pending = batch.pending.lock().map_err(|_| queue_error())?;
        if deadline.saturating_duration_since(Instant::now()) < window
            || pending.writes.len() == MAX_ITEMS
            || (!pending.writes.is_empty() && pending.collect_until.is_none())
        {
            // The write has not been enqueued or sent. The direct path is
            // selected only here, before either transport can send anything.
            drop(pending);
            return self.write_raw_until(io, Cow::Owned(data), deadline);
        }

        let (result, receive) = mpsc::sync_channel(1);
        let lead = pending.writes.is_empty();
        pending.writes.push(Write {
            io,
            data,
            deadline,
            result,
        });
        if lead {
            let collect_until = Instant::now() + window;
            pending.collect_until = Some(collect_until);
            while pending.writes.len() < MAX_ITEMS {
                let until = pending
                    .writes
                    .iter()
                    .map(|write| write.deadline)
                    .fold(collect_until, Instant::min);
                let remaining = until.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                pending = batch
                    .changed
                    .wait_timeout(pending, remaining)
                    .map_err(|_| queue_error())?
                    .0;
            }
            pending.collect_until = None;
            let now = Instant::now();
            let admission_deadline = pending
                .writes
                .iter()
                .map(|write| write.deadline)
                .filter(|deadline| *deadline > now)
                .min();
            drop(pending);
            let admitted = admission_deadline
                .ok_or_else(deadline_error)
                .and_then(|deadline| {
                    self.0
                        .data_gate
                        .acquire(deadline.saturating_duration_since(Instant::now()))
                });
            let mut pending = batch.pending.lock().map_err(|_| queue_error())?;
            let writes = std::mem::take(&mut pending.writes);
            drop(pending);
            match admitted {
                Ok(_permit) => self.dispatch_write_batch(writes),
                Err(error) => {
                    for write in writes {
                        let _ = write.result.send(Err(error.clone()));
                    }
                }
            }
        } else {
            if pending.writes.len() == MAX_ITEMS
                || pending.collect_until.is_some_and(|until| deadline < until)
            {
                batch.changed.notify_one();
            }
            drop(pending);
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(deadline_error());
        }
        let response = receive
            .recv_timeout(remaining)
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => deadline_error(),
                mpsc::RecvTimeoutError::Disconnected => queue_error(),
            })?;
        if Instant::now() >= deadline {
            return Err(deadline_error());
        }
        response
    }

    fn dispatch_write_batch(&self, mut writes: Vec<Write>) {
        let now = Instant::now();
        writes.retain(|write| {
            if write.deadline <= now {
                let _ = write.result.send(Err(deadline_error()));
                false
            } else {
                true
            }
        });
        let Some(deadline) = writes.iter().map(|write| write.deadline).min() else {
            return;
        };
        let result = if self.0.config.peer_page_writes {
            self.send_page_pack_batch(&mut writes, deadline)
        } else {
            self.send_write_batch(&mut writes, deadline)
        };
        match result {
            Ok(results) => {
                for (write, result) in writes.into_iter().zip(results) {
                    let _ = write.result.send(result);
                }
            }
            Err(error) => {
                for write in writes {
                    let _ = write.result.send(Err(error.clone()));
                }
            }
        }
    }

    fn send_page_pack_batch(
        &self,
        writes: &mut [Write],
        deadline: Instant,
    ) -> Result<Vec<Result<usize>>> {
        let Some(pack) = page_pack(writes)? else {
            return self.send_write_batch(writes, deadline);
        };
        let receipt = match self.stage_page_pack(pack.bytes, &pack.hashes, deadline) {
            Ok(receipt) => receipt,
            Err(_) => return self.send_write_batch(writes, deadline),
        };
        let body = serde_json::to_vec(&PagePackCommit {
            receipt: &receipt,
            writes: writes
                .iter()
                .zip(pack.indices)
                .map(|(write, page_index)| PagePackWrite {
                    ino: write.io.ino,
                    fh: write.io.handle,
                    offset: write.io.offset,
                    page_index,
                })
                .collect(),
        })
        .map_err(|_| protocol_error())?;
        // A missing or malformed commit result cannot authorize any replay.
        let mut results = self.exchange_write_frame(
            "/api/v1/write-page-pack-batch",
            "application/json",
            body,
            writes,
            deadline,
        )?;
        if results
            .iter()
            .any(|result| result.as_ref().is_ok_and(|&n| n != PAGE_BYTES))
        {
            return Err(protocol_error());
        }
        let unsupported = |result: &Result<usize>| {
            result
                .as_ref()
                .is_err_and(|error| error.code == libc::EOPNOTSUPP)
        };
        if let Some(first) = results.iter().position(unsupported) {
            if !results[first..].iter().all(unsupported) {
                return Err(protocol_error());
            }
            // The authority marks only an explicitly untouched suffix. The
            // original bytes and permit are still ours for exactly one send.
            results.truncate(first);
            match self.send_write_batch(&mut writes[first..], deadline) {
                Ok(suffix) => results.extend(suffix),
                Err(error) => results.extend((first..writes.len()).map(|_| Err(error.clone()))),
            }
        }
        Ok(results)
    }

    fn send_write_batch(
        &self,
        writes: &mut [Write],
        deadline: Instant,
    ) -> Result<Vec<Result<usize>>> {
        let frame_len = MAGIC.len()
            + writes
                .iter()
                .map(|write| REQUEST_RECORD + write.io.size)
                .sum::<usize>();
        let mut frame = Vec::new();
        frame
            .try_reserve_exact(frame_len)
            .map_err(|_| Error::new(libc::ENOMEM, "write batch frame allocation"))?;
        frame.extend_from_slice(MAGIC);
        for write in writes.iter_mut() {
            let io = write.io;
            frame.extend_from_slice(&io.ino.to_le_bytes());
            frame.extend_from_slice(&io.handle.unwrap_or(0).to_le_bytes());
            frame.extend_from_slice(&io.offset.to_le_bytes());
            frame.extend_from_slice(&(io.size as u32).to_le_bytes());
            frame.extend_from_slice(&std::mem::take(&mut write.data));
        }
        self.exchange_write_frame(
            "/api/v1/write-batch",
            "application/octet-stream",
            frame,
            writes,
            deadline,
        )
    }

    fn exchange_write_frame(
        &self,
        path: &str,
        content_type: &str,
        frame: Vec<u8>,
        writes: &[Write],
        deadline: Instant,
    ) -> Result<Vec<Result<usize>>> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(deadline_error());
        }
        let mut request = self
            .0
            .http
            .post(format!(
                "{}{path}",
                self.0.config.endpoints[0].trim_end_matches('/')
            ))
            .timeout(remaining.min(self.0.config.timeout))
            .header("content-type", content_type)
            .body(frame);
        if !self.0.config.token.is_empty() {
            request = request.bearer_auth(&self.0.config.token);
        }
        let response = request.send().map_err(|error| {
            if error.is_timeout() {
                deadline_error()
            } else {
                Error::new(libc::EHOSTUNREACH, "DTFS write batch request failed")
            }
        })?;
        let limit = MAGIC.len() + writes.len() * REPLY_RECORD;
        let bytes = Self::read_raw_response(response, limit as u64)?;
        decode_reply(&bytes, writes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use std::{
        collections::{BTreeSet, HashMap},
        io::{BufRead, BufReader, Read, Write as _},
        net::{TcpListener, TcpStream},
        sync::{Arc, Barrier},
        thread,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn fixture() -> (Client, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = Client::new(Config {
            endpoints: vec![format!("http://{}", listener.local_addr().unwrap())],
            timeout: Duration::from_secs(3),
            token: "write-batch-test".into(),
            raw_http_io: true,
            raw_write_batch: true,
            ..Config::default()
        })
        .unwrap();
        (client, listener)
    }

    fn request(
        listener: &TcpListener,
        path: &str,
    ) -> (TcpStream, HashMap<String, String>, Vec<u8>) {
        request_type(listener, path, "application/octet-stream")
    }

    fn request_type(
        listener: &TcpListener,
        path: &str,
        content_type: &str,
    ) -> (TcpStream, HashMap<String, String>, Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("expected write request: {error}"),
            }
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, format!("POST {path} HTTP/1.1\r\n"));
        let mut headers = HashMap::new();
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        assert_eq!(headers["authorization"], "Bearer write-batch-test");
        assert_eq!(headers["content-type"], content_type);
        let size = headers["content-length"].parse::<usize>().unwrap();
        assert!(size <= MAGIC.len() + MAX_ITEMS * (REQUEST_RECORD + MAX_WRITE));
        let mut body = vec![0; size];
        reader.read_exact(&mut body).unwrap();
        (socket, headers, body)
    }

    fn reply(socket: TcpStream, body: &[u8]) {
        reply_type(socket, "application/octet-stream", body);
    }

    fn reply_type(mut socket: TcpStream, content_type: &str, body: &[u8]) {
        write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
        socket.write_all(body).unwrap();
    }

    fn page_fixture() -> (Client, TcpListener, TcpListener) {
        let authority = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpListener::bind("127.0.0.1:0").unwrap();
        authority.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let client = Client::new(Config {
            endpoints: vec![
                format!("http://{}", authority.local_addr().unwrap()),
                format!("http://{}", peer.local_addr().unwrap()),
            ],
            timeout: Duration::from_secs(3),
            max_inflight: 1,
            token: "write-batch-test".into(),
            raw_http_io: true,
            raw_read_batch: true,
            raw_write_batch: true,
            peer_reads: true,
            peer_writes: true,
            peer_page_writes: true,
            ..Config::default()
        })
        .unwrap();
        (client, authority, peer)
    }

    fn cohort() -> Vec<Write> {
        [
            (7, Some(9), 0, 11),
            (8, None, PAGE_BYTES as u64, 11),
            (7, Some(9), 0, 12),
        ]
        .into_iter()
        .map(|(ino, fh, offset, byte)| Write {
            io: RawFileIo::new(ino, fh, offset, PAGE_BYTES, true).unwrap(),
            data: vec![byte; PAGE_BYTES],
            deadline: Instant::now() + Duration::from_secs(3),
            result: mpsc::sync_channel(1).0,
        })
        .collect()
    }

    fn stage_reply(peer: &TcpListener, reverse_hashes: bool) -> Value {
        let (socket, headers, body) = request(peer, "/api/v1/peer-page-pack");
        assert_eq!(body, [vec![11; PAGE_BYTES], vec![12; PAGE_BYTES]].concat());
        let pack = format!("{:x}", Sha256::digest(&body));
        assert_eq!(headers["x-dtfs-hash"], pack);
        let mut pages: Vec<_> = body
            .chunks_exact(PAGE_BYTES)
            .map(|page| format!("{:x}", Sha256::digest(page)))
            .collect();
        if reverse_hashes {
            pages.reverse();
        }
        let expires_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 30_000;
        let receipt = serde_json::json!({"pack":pack,"peer":format!("http://{}",peer.local_addr().unwrap()),
                                        "expires_ms":expires_ms,"pages":pages,"mac":"a".repeat(64)});
        reply_type(
            socket,
            "application/json",
            &serde_json::to_vec(&serde_json::json!({"ok":true,"result":receipt})).unwrap(),
        );
        receipt
    }

    fn batch_reply(records: &[(i32, u32)]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        for (code, written) in records {
            bytes.extend_from_slice(&code.to_le_bytes());
            bytes.extend_from_slice(&written.to_le_bytes());
        }
        bytes
    }

    fn assert_no_more(listener: &TcpListener) {
        assert!(listener
            .accept()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn peer_page_pack_deduplicates_and_replays_only_the_untouched_suffix() {
        let (client, authority, peer) = page_fixture();
        let server = thread::spawn(move || {
            let receipt = stage_reply(&peer, false);
            let (socket, _, body) = request_type(
                &authority,
                "/api/v1/write-page-pack-batch",
                "application/json",
            );
            let commit: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                commit,
                serde_json::json!({"receipt":receipt,"writes":[
                    {"ino":7,"fh":9,"offset":0,"page_index":0},
                    {"ino":8,"offset":PAGE_BYTES,"page_index":0},
                    {"ino":7,"fh":9,"offset":0,"page_index":1},
                ]})
            );
            reply(
                socket,
                &batch_reply(&[
                    (0, PAGE_BYTES as u32),
                    (libc::EOPNOTSUPP, 0),
                    (libc::EOPNOTSUPP, 0),
                ]),
            );
            let (socket, _, suffix) = request(&authority, "/api/v1/write-batch");
            let width = REQUEST_RECORD + PAGE_BYTES;
            assert_eq!(suffix.len(), MAGIC.len() + 2 * width);
            let first = &suffix[MAGIC.len()..MAGIC.len() + width];
            let last = &suffix[MAGIC.len() + width..];
            assert_eq!(u64::from_le_bytes(first[..8].try_into().unwrap()), 8);
            assert_eq!(
                u64::from_le_bytes(first[16..24].try_into().unwrap()),
                PAGE_BYTES as u64
            );
            assert_eq!(&first[REQUEST_RECORD..], &[11; PAGE_BYTES]);
            assert_eq!(u64::from_le_bytes(last[..8].try_into().unwrap()), 7);
            assert_eq!(&last[REQUEST_RECORD..], &[12; PAGE_BYTES]);
            reply(
                socket,
                &batch_reply(&[(libc::EACCES, 0), (0, PAGE_BYTES as u32)]),
            );
            (authority, peer)
        });
        let _permit = client.0.data_gate.acquire(Duration::from_secs(1)).unwrap();
        let results = client
            .send_page_pack_batch(&mut cohort(), Instant::now() + Duration::from_secs(3))
            .unwrap();
        assert_eq!(results[0].as_ref().unwrap(), &PAGE_BYTES);
        assert_eq!(results[1].as_ref().unwrap_err().code, libc::EACCES);
        assert_eq!(results[2].as_ref().unwrap(), &PAGE_BYTES);
        let (authority, peer) = server.join().unwrap();
        assert_no_more(&authority);
        assert_no_more(&peer);
    }

    #[test]
    fn peer_page_pack_does_not_replay_an_ambiguous_or_malformed_commit() {
        for answer in [
            None,
            Some(batch_reply(&[
                (libc::EOPNOTSUPP, 0),
                (0, PAGE_BYTES as u32),
                (0, PAGE_BYTES as u32),
            ])),
        ] {
            let (client, authority, peer) = page_fixture();
            let expected = if answer.is_some() {
                libc::EPROTO
            } else {
                libc::EHOSTUNREACH
            };
            let server = thread::spawn(move || {
                stage_reply(&peer, false);
                let (socket, _, _) = request_type(
                    &authority,
                    "/api/v1/write-page-pack-batch",
                    "application/json",
                );
                if let Some(answer) = answer {
                    reply(socket, &answer);
                }
                (authority, peer)
            });
            let _permit = client.0.data_gate.acquire(Duration::from_secs(1)).unwrap();
            assert_eq!(
                client
                    .send_page_pack_batch(&mut cohort(), Instant::now() + Duration::from_secs(3))
                    .unwrap_err()
                    .code,
                expected
            );
            let (authority, peer) = server.join().unwrap();
            assert_no_more(&authority);
            assert_no_more(&peer);
        }
    }

    #[test]
    fn peer_page_pack_stage_rejection_falls_back_without_submitting_commit() {
        let (client, authority, peer) = page_fixture();
        let server = thread::spawn(move || {
            stage_reply(&peer, true);
            let (socket, _, raw) = request(&authority, "/api/v1/write-batch");
            assert_eq!(raw.len(), MAGIC.len() + 3 * (REQUEST_RECORD + PAGE_BYTES));
            reply(socket, &batch_reply(&[(0, PAGE_BYTES as u32); 3]));
            (authority, peer)
        });
        let _permit = client.0.data_gate.acquire(Duration::from_secs(1)).unwrap();
        let results = client
            .send_page_pack_batch(&mut cohort(), Instant::now() + Duration::from_secs(3))
            .unwrap();
        assert!(results
            .iter()
            .all(|result| result.as_ref().is_ok_and(|&n| n == PAGE_BYTES)));
        let (authority, peer) = server.join().unwrap();
        assert_no_more(&authority);
        assert_no_more(&peer);
    }

    #[test]
    fn full_cohort_sends_once_with_ordered_binary_writes_and_per_item_results() {
        let (client, listener) = fixture();
        let server = thread::spawn(move || {
            let (socket, _, body) = request(&listener, "/api/v1/write-batch");
            assert_eq!(body.len(), 8 + 32 * (28 + 3));
            assert_eq!(&body[..8], b"DTFWB001");
            let mut seen = BTreeSet::new();
            let mut response = MAGIC.to_vec();
            for item in body[8..].chunks_exact(31) {
                let ino = u64::from_le_bytes(item[..8].try_into().unwrap());
                let fh = u64::from_le_bytes(item[8..16].try_into().unwrap());
                assert!((1..=32).contains(&ino) && seen.insert(ino));
                assert_eq!(fh, if ino % 2 == 0 { 90 + ino } else { 0 });
                assert_eq!(
                    u64::from_le_bytes(item[16..24].try_into().unwrap()),
                    4096 * ino
                );
                assert_eq!(u32::from_le_bytes(item[24..28].try_into().unwrap()), 3);
                assert_eq!(&item[28..], &[ino as u8, 0, 0xff]);
                let (errno, written) = match ino {
                    1 => (libc::EACCES as u32, 0u32),
                    2 => (0, 2),
                    _ => (0, 3),
                };
                response.extend_from_slice(&errno.to_le_bytes());
                response.extend_from_slice(&written.to_le_bytes());
            }
            reply(socket, &response);
            listener
        });
        let barrier = Arc::new(Barrier::new(33));
        let workers: Vec<_> = (1..=32)
            .map(|ino| {
                let barrier = Arc::clone(&barrier);
                let client = client.clone();
                thread::Builder::new()
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        barrier.wait();
                        let io = RawFileIo::new(
                            ino,
                            (ino % 2 == 0).then_some(90 + ino),
                            4096 * ino,
                            3,
                            true,
                        )
                        .unwrap();
                        let result = client.write_coalesced(
                            io,
                            vec![ino as u8, 0, 0xff],
                            Instant::now() + Duration::from_secs(3),
                            Duration::from_secs(1),
                        );
                        match ino {
                            1 => assert_eq!(result.unwrap_err().code, libc::EACCES),
                            2 => assert_eq!(result.unwrap(), 2),
                            _ => assert_eq!(result.unwrap(), 3),
                        }
                    })
                    .unwrap()
            })
            .collect();
        barrier.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        let listener = server.join().unwrap();
        assert!(listener
            .accept()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn ambiguous_or_invalid_batch_result_is_never_replayed() {
        for response in [None, Some(&b"DTFWB001\0\0\0\0\x02\0\0\0"[..])] {
            let (client, listener) = fixture();
            let server = thread::spawn(move || {
                let (socket, _, body) = request(&listener, "/api/v1/write-batch");
                assert_eq!(body.len(), 8 + 28 + 1);
                assert_eq!(body.last(), Some(&0xff));
                if let Some(response) = response {
                    reply(socket, response);
                }
                listener
            });
            let active = &client.0.write_batch.active;
            active.fetch_add(1, Ordering::Relaxed);
            let _overlapping = ActiveWrite(active);
            let error = client
                .write_at_owned(7, 11, 12, libc::O_WRONLY, vec![0xff])
                .unwrap_err();
            assert_eq!(
                error.code,
                if response.is_some() {
                    libc::EPROTO
                } else {
                    libc::EHOSTUNREACH
                }
            );
            let listener = server.join().unwrap();
            assert!(listener
                .accept()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock));
        }
    }

    #[test]
    fn solo_and_excluded_writes_use_existing_raw_transport() {
        let (client, listener) = fixture();
        let server = thread::spawn(move || {
            for (offset, len) in [(0, 3), (4, 3), (8, 3), (12, MAX_WRITE + 1)] {
                let (socket, headers, body) = request(&listener, "/api/v1/data");
                assert_eq!(headers["x-dtfs-io"], "write");
                assert_eq!(headers["x-dtfs-offset"], offset.to_string());
                assert_eq!(body, vec![0xe0; len]);
                reply(socket, &(len as u64).to_le_bytes());
            }
        });
        assert_eq!(
            client
                .write_at_owned(1, 2, 0, libc::O_WRONLY, vec![0xe0; 3])
                .unwrap(),
            3
        );
        assert_eq!(client.0.write_batch.active.load(Ordering::Relaxed), 0);
        let active = &client.0.write_batch.active;
        active.fetch_add(1, Ordering::Relaxed);
        let _overlapping = ActiveWrite(active);
        assert_eq!(
            client
                .write_at_owned(1, 2, 4, libc::O_WRONLY | libc::O_APPEND, vec![0xe0; 3])
                .unwrap(),
            3
        );
        assert_eq!(
            client
                .write_owned(
                    serde_json::json!({"ino":1,"fh":2,"offset":8}),
                    vec![0xe0; 3]
                )
                .unwrap(),
            3
        );
        assert_eq!(
            client
                .write_at_owned(1, 2, 12, libc::O_WRONLY, vec![0xe0; MAX_WRITE + 1])
                .unwrap(),
            MAX_WRITE + 1
        );
        server.join().unwrap();
    }

    #[test]
    fn malformed_write_replies_fail_as_a_whole() {
        let writes = [Write {
            io: RawFileIo::new(1, None, 0, 2, true).unwrap(),
            data: vec![1, 2],
            deadline: Instant::now(),
            result: mpsc::sync_channel(1).0,
        }];
        for (errno, count) in [(4096u32, 0u32), (libc::EIO as u32, 1), (0, 3)] {
            let mut frame = MAGIC.to_vec();
            frame.extend_from_slice(&errno.to_le_bytes());
            frame.extend_from_slice(&count.to_le_bytes());
            assert_eq!(
                decode_reply(&frame, &writes).unwrap_err().code,
                libc::EPROTO
            );
        }
        for frame in [
            &b"DTFWB001\0\0\0\0\x01\0\0\0\0"[..],
            &b"DTFWB001\0\0\0\0\x01\0\0"[..],
            &b"DTFRB001\0\0\0\0\x01\0\0\0"[..],
        ] {
            assert_eq!(decode_reply(frame, &writes).unwrap_err().code, libc::EPROTO);
        }
        let zero = b"DTFWB001\0\0\0\0\0\0\0\0";
        assert_eq!(
            decode_reply(zero, &writes).unwrap()[0].as_ref().unwrap(),
            &0
        );
    }

    #[test]
    fn batching_requires_raw_and_respects_paused_write_rate() {
        assert!(Client::new(Config {
            raw_write_batch: true,
            ..Config::default()
        })
        .is_err_and(|error| error.code == libc::EINVAL));
        let (client, listener) = fixture();
        let paused = Client::new(Config {
            write_bits_per_second: Some(0),
            ..client.0.config.clone()
        })
        .unwrap();
        assert_eq!(
            paused
                .write_at_owned(1, 2, 3, libc::O_WRONLY, vec![1])
                .unwrap_err()
                .code,
            libc::EAGAIN
        );
        assert!(listener
            .accept()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn write_many_at_splits_after_32_and_keeps_short_and_failed_acks_in_order() {
        let (client, listener) = fixture();
        let server = thread::spawn(move || {
            for range in [0u8..32, 32..33] {
                let (socket, _, frame) = request(&listener, "/api/v1/write-batch");
                let mut records = frame.strip_prefix(b"DTFWB001").unwrap();
                let mut results = Vec::new();
                for index in range {
                    let n = if index == 31 { 16384 } else { 3 };
                    let (record, tail) = records.split_at(28 + n);
                    records = tail;
                    assert_eq!(&record[..8], &7u64.to_le_bytes());
                    assert_eq!(&record[8..16], &(100 + u64::from(index)).to_le_bytes());
                    assert_eq!(
                        &record[16..24],
                        &(4095 + 2 * u64::from(index)).to_le_bytes()
                    );
                    assert_eq!(&record[24..28], &(n as u32).to_le_bytes());
                    assert_eq!(&record[28..], vec![index; n]);
                    results.push(match index {
                        30 => (libc::EDQUOT, 0),
                        31 => (0, 4097),
                        32 => (libc::EAGAIN, 0),
                        _ => (0, 3),
                    });
                }
                assert!(records.is_empty());
                reply(socket, &batch_reply(&results));
            }
            listener
        });
        let payloads: Vec<_> = (0u8..33)
            .map(|i| vec![i; if i == 31 { 16384 } else { 3 }])
            .collect();
        let items: Vec<_> = (0u64..)
            .zip(&payloads)
            .map(|(i, data)| (100 + i, 4095 + i * 2, 0, data.as_slice()))
            .collect();
        let results = client.write_many_at(7, &items);
        assert_no_more(&server.join().unwrap());
        assert_eq!(results.len(), 33);
        assert!(results[..30].iter().all(|r| matches!(r, Ok(3))));
        assert_eq!(results[30].as_ref().unwrap_err().code, libc::EDQUOT);
        assert_eq!(results[31].as_ref().copied().unwrap(), 4097);
        assert_eq!(results[32].as_ref().unwrap_err().code, libc::EAGAIN);
    }

    // P1-9: `write_many_at` must acquire `data_gate` like single writes.
    #[test]
    fn write_many_at_enforces_data_gate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = Client::new(Config {
            endpoints: vec![format!("http://{}", listener.local_addr().unwrap())],
            timeout: Duration::from_secs(3),
            token: "write-batch-test".into(),
            max_inflight: 1,
            raw_http_io: true,
            raw_write_batch: true,
            ..Config::default()
        })
        .unwrap();

        // Hold the sole data_gate permit.
        let permit = client.0.data_gate.acquire(Duration::from_secs(1)).unwrap();

        let server = thread::spawn(move || {
            let (mut socket, _headers, body) = request(&listener, "/api/v1/write-batch");
            assert_eq!(&body[..8], MAGIC);
            let mut reply = MAGIC.to_vec();
            for len in [4u32, 4u32] {
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.extend_from_slice(&len.to_le_bytes());
            }
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            )
            .unwrap();
            socket.write_all(&reply).unwrap();
        });

        let writer = client.clone();
        let worker = thread::spawn(move || {
            writer.write_many_at(7, &[(1, 0, 0, b"aaaa"), (1, 4, 0, b"bbbb")])
        });

        // While the permit is held, `write_many_at` must block on `data_gate`.
        thread::sleep(Duration::from_millis(80));
        assert!(
            !worker.is_finished(),
            "write_many_at bypassed data_gate while permit was held"
        );
        drop(permit);

        let results = worker.join().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].as_ref().copied().unwrap(), 4);
        assert_eq!(results[1].as_ref().copied().unwrap(), 4);
        server.join().unwrap();
    }

    // P1-9: `exchange_write_frame` must cap per-HTTP timeout to `config.timeout`,
    // not stretch to the 120s `pressure_timeout()`.
    #[test]
    fn write_many_at_caps_request_timeout_to_config_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Blackhole the TCP stream longer than config.timeout (200ms).
            thread::sleep(Duration::from_millis(700));
            drop(stream);
        });
        let client = Client::new(Config {
            endpoints: vec![format!("http://{addr}")],
            timeout: Duration::from_millis(200),
            raw_http_io: true,
            raw_write_batch: true,
            ..Config::default()
        })
        .unwrap();
        let started = Instant::now();
        let results = client.write_many_at(7, &[(1, 0, 0, b"aaaa"), (1, 4, 0, b"bbbb")]);
        assert_eq!(results.len(), 2);
        for res in results {
            assert_eq!(res.unwrap_err().code, libc::ETIMEDOUT);
        }
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "write_many_at ignored config.timeout: {:?}",
            started.elapsed()
        );
        server.join().unwrap();
    }
}
