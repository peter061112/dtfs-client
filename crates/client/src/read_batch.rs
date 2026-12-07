//! A short cohort of independent reads shares bounded HTTP requests.
use super::{CacheMode, Client, Error, Gate, RawFileIo, Result, MAX_IO};
use std::{
    borrow::Cow,
    ops::Range,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

pub(super) const MAX_COALESCED_READ: usize = 16 * 1024;
const COLLECTION_WINDOW: Duration = Duration::from_micros(80);
pub(super) const MAX_ITEMS: usize = 32;
const REQUEST_RECORD: usize = 28;
const REPLY_RECORD: usize = 8;
const MAGIC: &[u8; 8] = b"DTFRB001";

// None asks the original caller to make one whole authority read. It has not
// sent an authority data request yet and still owns its original deadline.
pub(super) type ReadResult = Result<Option<Vec<u8>>>;

pub(super) struct Read {
    pub(super) io: RawFileIo,
    pub(super) deadline: Instant,
    result: mpsc::SyncSender<ReadResult>,
}

#[derive(Default)]
struct Pending {
    reads: Vec<Read>,
    // None with pending reads means the cohort is sealed while acquiring a
    // dispatch permit. Keep its queue bounded until the permit is available.
    collect_until: Option<Instant>,
}

pub(super) struct ReadBatch {
    active: AtomicUsize,
    pending: Mutex<Pending>,
    changed: Condvar,
    peer_cohorts: Gate,
}

impl ReadBatch {
    pub(super) fn new(max_inflight: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            pending: Mutex::new(Pending::default()),
            changed: Condvar::new(),
            // Each cohort assembles up to 512 KiB of output while independently
            // acquiring transport slots for its plans, peer reads and fallback.
            peer_cohorts: Gate::new(max_inflight.min(16)),
        }
    }
}

struct ActiveRead<'a>(&'a AtomicUsize);

impl Drop for ActiveRead<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// A timed-out read cohort may still complete server-side; the timeout says
// nothing about visibility. Reads are retryable because they are idempotent;
// write cohorts carry the same ambiguity in write_batch.rs.
fn deadline_error() -> Error {
    Error::new(libc::ETIMEDOUT, "batched read deadline expired")
}

fn queue_error() -> Error {
    Error::new(libc::EIO, "read batch queue poisoned")
}

fn protocol_error() -> Error {
    Error::new(libc::EPROTO, "invalid read batch response")
}

pub(super) fn reply_limit(items: usize, size: usize) -> u64 {
    (MAGIC.len() + items * REPLY_RECORD + size) as u64
}

pub(super) fn decode_reply(
    bytes: &[u8],
    sizes: impl ExactSizeIterator<Item = usize>,
    exact: bool,
) -> Result<Vec<Result<Vec<u8>>>> {
    decode_reply_with(bytes, sizes, exact, |range| {
        let payload = &bytes[range];
        let mut data = Vec::new();
        data.try_reserve_exact(payload.len())
            .map_err(|_| Error::new(libc::ENOMEM, "read batch item allocation"))?;
        data.extend_from_slice(payload);
        Ok(data)
    })
}

/// Returns each successful payload's range within the original reply frame.
pub(super) fn decode_reply_ranges(
    bytes: &[u8],
    sizes: impl ExactSizeIterator<Item = usize>,
    require_full: bool,
) -> Result<Vec<Result<Range<usize>>>> {
    decode_reply_with(bytes, sizes, require_full, Ok)
}

fn decode_reply_with<T>(
    bytes: &[u8],
    sizes: impl ExactSizeIterator<Item = usize>,
    exact: bool,
    mut payload: impl FnMut(Range<usize>) -> Result<T>,
) -> Result<Vec<Result<T>>> {
    let mut frame = bytes.strip_prefix(MAGIC).ok_or_else(protocol_error)?;
    let mut items = Vec::with_capacity(sizes.len());
    for size in sizes {
        let (header, rest) = frame
            .split_at_checked(REPLY_RECORD)
            .ok_or_else(protocol_error)?;
        let errno = u32::from_le_bytes(header[..4].try_into().expect("fixed record width"));
        let len = u32::from_le_bytes(header[4..].try_into().expect("fixed record width")) as usize;
        if errno > 4095
            || len > size
            || (errno != 0 && len != 0)
            || (errno == 0 && exact && len != size)
        {
            return Err(protocol_error());
        }
        let (_, rest) = rest.split_at_checked(len).ok_or_else(protocol_error)?;
        if errno == 0 {
            let end = bytes.len() - rest.len();
            items.push(Ok(payload(end - len..end)?));
        } else {
            items.push(Err(Error::new(errno as i32, "batched read item failed")));
        }
        frame = rest;
    }
    if !frame.is_empty() {
        return Err(protocol_error());
    }
    Ok(items)
}

impl Client {
    /// Coalesce `io` with other concurrent reads, bounded by an explicit
    /// absolute deadline. The cohort window, permit wait, dispatch and reply
    /// all charge against the caller's deadline, so a read that enters late
    /// (a FUSE request that queued behind a dead data plane) cannot extend
    /// its budget here.
    pub(super) fn read_batch_or_raw_until(
        &self,
        io: RawFileIo,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        let active = &self.0.read_batch.active;
        let overlaps = active.fetch_add(1, Ordering::Relaxed) != 0;
        let _active = ActiveRead(active);
        // At depth one a collection window cannot amortize the round trip.
        if overlaps {
            self.read_coalesced(io, COLLECTION_WINDOW, deadline)
        } else {
            // Coalescing is only reached from non-direct reads; direct reads
            // skip the batch window in `read_at_mode`.
            self.read_raw_until(io, CacheMode::Cached, deadline)
        }
    }

    fn read_coalesced(&self, io: RawFileIo, window: Duration, deadline: Instant) -> Result<Vec<u8>> {
        self.0.read.charge(
            io.size,
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        )?;
        let batch = &self.0.read_batch;
        let mut pending = batch.pending.lock().map_err(|_| queue_error())?;
        if deadline.saturating_duration_since(Instant::now()) < window
            || pending.reads.len() == MAX_ITEMS
            || (!pending.reads.is_empty() && pending.collect_until.is_none())
        {
            // No item was enqueued. This path is never used to replay an item
            // after the batch has been sent or failed.
            drop(pending);
            return if self.0.config.peer_reads {
                self.read_peers(io, deadline, CacheMode::Cached)
            } else {
                self.raw_io_until(io, false, Cow::Borrowed(&[]), deadline)
            };
        }

        let (result, receive) = mpsc::sync_channel(1);
        let lead = pending.reads.is_empty();
        pending.reads.push(Read {
            io,
            deadline,
            result,
        });
        if lead {
            let collect_until = Instant::now() + window;
            pending.collect_until = Some(collect_until);
            while pending.reads.len() < MAX_ITEMS {
                let until = pending
                    .reads
                    .iter()
                    .map(|read| read.deadline)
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
                .reads
                .iter()
                .map(|read| read.deadline)
                .filter(|deadline| *deadline > now)
                .min();
            drop(pending);
            let dispatch_gate = if self.0.config.peer_reads {
                &batch.peer_cohorts
            } else {
                self.0.data_gate.as_ref()
            };
            let admitted = admission_deadline
                .ok_or_else(deadline_error)
                .and_then(|deadline| {
                    dispatch_gate.acquire(deadline.saturating_duration_since(Instant::now()))
                });
            let mut pending = batch.pending.lock().map_err(|_| queue_error())?;
            let reads = std::mem::take(&mut pending.reads);
            drop(pending);
            match admitted {
                Ok(_permit) => self.dispatch_read_batch(reads),
                Err(error) => {
                    for read in reads {
                        let _ = read.result.send(Err(error.clone()));
                    }
                }
            }
        } else {
            if pending.reads.len() == MAX_ITEMS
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
        match response? {
            Some(data) => Ok(data),
            None => self.raw_io_until(io, false, Cow::Borrowed(&[]), deadline),
        }
    }

    fn dispatch_read_batch(&self, mut reads: Vec<Read>) {
        let now = Instant::now();
        reads.retain(|read| {
            if read.deadline <= now {
                let _ = read.result.send(Err(deadline_error()));
                false
            } else {
                true
            }
        });
        let Some(deadline) = reads.iter().map(|read| read.deadline).min() else {
            return;
        };
        let results = if self.0.config.peer_reads {
            self.send_peer_read_batch(&reads, deadline)
        } else {
            self.send_read_batch(&reads, deadline)
                .map(|results| results.into_iter().map(|result| result.map(Some)).collect())
        };
        match results {
            Ok(results) => {
                for (read, result) in reads.into_iter().zip(results) {
                    let _ = read.result.send(result);
                }
            }
            Err(error) => {
                for read in reads {
                    let _ = read.result.send(Err(error.clone()));
                }
            }
        }
    }

    fn send_read_batch(&self, reads: &[Read], deadline: Instant) -> Result<Vec<Result<Vec<u8>>>> {
        if reads.is_empty() || reads.len() > MAX_ITEMS {
            return Err(Error::new(
                libc::EINVAL,
                "read batch exceeds request bounds",
            ));
        }
        let size = reads
            .iter()
            .try_fold(0usize, |total, read| total.checked_add(read.io.size))
            .filter(|size| *size <= MAX_IO)
            .ok_or_else(|| Error::new(libc::EINVAL, "read batch exceeds byte bound"))?;
        let mut frame = Vec::with_capacity(MAGIC.len() + reads.len() * REQUEST_RECORD);
        frame.extend_from_slice(MAGIC);
        for read in reads {
            let io = read.io;
            frame.extend_from_slice(&io.ino.to_le_bytes());
            frame.extend_from_slice(&io.handle.unwrap_or(0).to_le_bytes());
            frame.extend_from_slice(&io.offset.to_le_bytes());
            frame.extend_from_slice(&(io.size as u32).to_le_bytes());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(deadline_error());
        }
        let mut request = self
            .0
            .http
            .post(format!(
                "{}/api/v1/read-batch",
                self.0.config.endpoints[0].trim_end_matches('/')
            ))
            .timeout(remaining.min(self.0.config.timeout))
            .header("content-type", "application/octet-stream")
            .body(frame);
        if !self.0.config.token.is_empty() {
            request = request.bearer_auth(&self.0.config.token);
        }
        let response = request.send().map_err(|error| {
            if error.is_timeout() {
                deadline_error()
            } else {
                Error::new(libc::EHOSTUNREACH, "DTFS read batch request failed")
            }
        })?;
        let bytes = Self::read_raw_response(response, reply_limit(reads.len(), size))?;
        decode_reply(&bytes, reads.iter().map(|read| read.io.size), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use serde_json::{json, Value};
    use std::{
        collections::{BTreeSet, HashMap},
        io::{BufRead, BufReader, Read as _, Write},
        net::{TcpListener, TcpStream},
        sync::{Arc, Barrier},
        thread,
    };

    fn accept(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    return socket;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("expected read batch connection: {e}"),
            }
        }
    }

    fn request(socket: &mut TcpStream) -> (String, HashMap<String, String>, Vec<u8>) {
        let mut reader = BufReader::new(socket);
        let mut method = String::new();
        reader.read_line(&mut method).unwrap();
        let mut headers = HashMap::new();
        let mut line = String::new();
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        assert_eq!(headers["authorization"], "Bearer read-batch-test");
        let mut body = vec![0; headers["content-length"].parse().unwrap()];
        reader.read_exact(&mut body).unwrap();
        (method, headers, body)
    }

    fn respond(socket: &mut TcpStream, status: &str, content_type: &str, reply: &[u8]) {
        write!(socket, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len()).unwrap();
        socket.write_all(reply).unwrap();
    }

    fn fixture(
        path: &'static str,
        status: &'static str,
        content_type: &'static str,
        handle: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> (Client, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = Client::new(Config {
            endpoints: vec![format!("http://{}", listener.local_addr().unwrap())],
            token: "read-batch-test".into(),
            timeout: Duration::from_secs(4),
            raw_http_io: true,
            raw_read_batch: true,
            ..Config::default()
        })
        .unwrap();
        let server = thread::spawn(move || {
            let mut socket = accept(&listener);
            let (method, headers, request) = request(&mut socket);
            assert_eq!(method, format!("POST {path} HTTP/1.1\r\n"));
            assert_eq!(headers["content-type"], "application/octet-stream");
            if path == "/api/v1/read-batch" {
                assert!((36..=904).contains(&request.len()));
            } else {
                assert!(request.is_empty());
            }
            respond(&mut socket, status, content_type, &handle(&request));
        });
        (client, server)
    }

    #[test]
    fn full_cohort_uses_one_authenticated_frame_with_independent_results() {
        let (client, server) = fixture(
            "/api/v1/read-batch",
            "200 OK",
            "application/octet-stream",
            |request| {
                assert_eq!(request.len(), 8 + 32 * 28);
                assert_eq!(&request[..8], b"DTFRB001");
                let mut seen = BTreeSet::new();
                let mut response = b"DTFRB001".to_vec();
                for record in request[8..].chunks_exact(28) {
                    let ino = u64::from_le_bytes(record[..8].try_into().unwrap());
                    let fh = u64::from_le_bytes(record[8..16].try_into().unwrap());
                    let offset = u64::from_le_bytes(record[16..24].try_into().unwrap());
                    assert!((1..=32).contains(&ino) && seen.insert(ino));
                    assert_eq!(fh, if ino % 2 == 0 { 100 + ino } else { 0 });
                    assert_eq!(offset, u64::MAX - ino);
                    assert_eq!(u32::from_le_bytes(record[24..].try_into().unwrap()), 4);
                    let (errno, data) = match ino {
                        2 => (libc::ENOENT as u32, vec![]),
                        3 => (0, vec![]),
                        _ => (0, vec![ino as u8, 0xff]),
                    };
                    response.extend_from_slice(&errno.to_le_bytes());
                    response.extend_from_slice(&(data.len() as u32).to_le_bytes());
                    response.extend_from_slice(&data);
                }
                response
            },
        );
        let barrier = Arc::new(Barrier::new(33));
        let workers: Vec<_> = (1..=32)
            .map(|ino| {
                let barrier = barrier.clone();
                let client = client.clone();
                thread::Builder::new()
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        barrier.wait();
                        let io = RawFileIo::new(
                            ino,
                            (ino % 2 == 0).then_some(100 + ino),
                            u64::MAX - ino,
                            4,
                            false,
                        )
                        .unwrap();
                        let result = client.read_coalesced(
                            io,
                            Duration::from_secs(1),
                            Instant::now() + Duration::from_secs(30),
                        );
                        match ino {
                            2 => assert_eq!(result.unwrap_err().code, libc::ENOENT),
                            3 => assert!(result.unwrap().is_empty()),
                            _ => assert_eq!(result.unwrap(), [ino as u8, 0xff]),
                        }
                    })
                    .unwrap()
            })
            .collect();
        barrier.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        server.join().unwrap();
    }

    #[test]
    fn public_batch_read_preserves_whole_request_error() {
        let (client, server) = fixture(
            "/api/v1/read-batch",
            "403 Forbidden",
            "application/json",
            |request| {
                assert_eq!(&request[..8], b"DTFRB001");
                assert_eq!(request.len(), 36);
                br#"{"ok":false,"error":{"code":13,"message":"denied"}}"#.to_vec()
            },
        );
        // The production chooser only enters the batch path if it overlaps
        // another eligible call. Hold that slot while exercising the wire.
        let active = &client.0.read_batch.active;
        active.fetch_add(1, Ordering::Relaxed);
        let _overlapping = ActiveRead(active);
        let error = client.read_at(7, None, 4, 8).unwrap_err();
        assert_eq!(error.code, libc::EACCES);
        assert_eq!(error.message, "denied");
        assert_eq!(active.load(Ordering::Relaxed), 1);
        server.join().unwrap();
    }

    #[test]
    fn solo_typed_read_uses_raw_without_a_collection_window() {
        let (client, server) = fixture(
            "/api/v1/data",
            "200 OK",
            "application/octet-stream",
            |request| {
                assert!(request.is_empty());
                vec![0xff, 0]
            },
        );
        assert!(client.raw_read_batch_limit().unwrap() > 1);
        assert_eq!(client.read_at(7, None, 4, 8).unwrap(), [0xff, 0]);
        assert_eq!(client.0.read_batch.active.load(Ordering::Relaxed), 0);
        server.join().unwrap();
    }

    #[test]
    fn peer_batch_fans_out_and_only_retries_failed_files_as_whole_reads() {
        let authority = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(Config {
            endpoints: [&authority, &peer_a, &peer_b]
                .into_iter()
                .map(|listener| format!("http://{}", listener.local_addr().unwrap()))
                .collect(),
            token: "read-batch-test".into(),
            timeout: Duration::from_secs(3),
            max_inflight: 2,
            raw_http_io: true,
            raw_read_batch: true,
            peer_reads: true,
            ..Config::default()
        })
        .unwrap();
        let hash = |owner| {
            (0..64)
                .map(|n| format!("{n:064x}"))
                .find(|hash| client.chunk_owner_in(hash, 1) == Some(owner))
                .unwrap()
        };
        let chunk = 1024 * 1024;
        let first =
            json!({"offset":chunk-2,"size":2,"extent_size":chunk,"base":hash(1),"overlay":null});
        let second = json!({"offset":0,"size":2,"extent_size":2,"base":hash(2),"overlay":null});
        let independent =
            json!({"offset":1,"size":2,"extent_size":4,"base":hash(2),"overlay":null});
        let hole = json!({"offset":0,"size":2,"extent_size":2,"base":null,"overlay":null});
        let reply = json!({"ok":true,"result":[
            {"errno":0,"plan":{"size":2,"extents":[independent]}},
            {"errno":0,"plan":{"size":4,"extents":[first,second]}},
            {"errno":libc::EACCES,"plan":null},
            {"errno":0,"plan":null},
            {"errno":0,"plan":{"size":2,"extents":[hole]}},
            {"errno":0,"plan":{"size":0,"extents":[]}}
        ]});
        let (release_fallback, wait_fallback) = mpsc::channel();
        let authority_worker = thread::spawn(move || {
            let mut socket = accept(&authority);
            let (method, headers, body) = request(&mut socket);
            assert_eq!(method, "POST /api/v1/peer-read-plan-batch HTTP/1.1\r\n");
            assert_eq!(headers["content-type"], "application/json");
            let rpc: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                rpc,
                json!({"op":"read_plan_batch","args":{"reads":[
                    {"ino":2,"offset":1,"size":2},{"ino":1,"offset":chunk-2,"size":4,"fh":101},
                    {"ino":3,"offset":0,"size":2},
                    {"ino":4,"offset":8,"size":2},{"ino":5,"offset":0,"size":2},
                    {"ino":6,"offset":0,"size":2}
                ]}})
            );
            respond(
                &mut socket,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&reply).unwrap(),
            );
            let mut fallback_requests = BTreeSet::new();
            for first in [true, false] {
                let mut socket = accept(&authority);
                let (method, headers, body) = request(&mut socket);
                assert_eq!(method, "POST /api/v1/data HTTP/1.1\r\n");
                assert!(body.is_empty());
                let ino: u64 = headers["x-dtfs-inode"].parse().unwrap();
                assert!(fallback_requests.insert(ino));
                let (offset, data) = match ino {
                    1 => (chunk - 2, &b"full"[..]),
                    4 => (8, &b"ok"[..]),
                    _ => panic!("unexpected authority fallback for inode {ino}"),
                };
                assert_eq!(headers["x-dtfs-offset"], offset.to_string());
                assert_eq!(headers["x-dtfs-size"], data.len().to_string());
                assert_eq!(
                    headers.get("x-dtfs-handle").map(String::as_str),
                    (ino == 1).then_some("101")
                );
                if first {
                    wait_fallback.recv_timeout(Duration::from_secs(2)).unwrap();
                }
                respond(&mut socket, "200 OK", "application/octet-stream", data);
            }
        });
        let (started_a, from_a) = mpsc::channel();
        let (started_b, from_b) = mpsc::channel();
        let serve_peer = |listener,
                          started: mpsc::Sender<()>,
                          other: mpsc::Receiver<()>,
                          expected: Value,
                          records: Vec<(i32, &'static [u8])>| {
            thread::spawn(move || {
                let mut socket = accept(&listener);
                let (method, headers, body) = request(&mut socket);
                assert_eq!(method, "POST /api/v1/peer-read-batch HTTP/1.1\r\n");
                assert_eq!(headers["content-type"], "application/json");
                assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
                started.send(()).unwrap();
                other.recv_timeout(Duration::from_secs(2)).unwrap();
                let mut frame = MAGIC.to_vec();
                for (errno, data) in records {
                    frame.extend_from_slice(&errno.to_le_bytes());
                    frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
                    frame.extend_from_slice(data);
                }
                respond(&mut socket, "200 OK", "application/octet-stream", &frame);
            })
        };
        let a = serve_peer(peer_a, started_a, from_b, json!([first]), vec![(0, b"xx")]);
        let b = serve_peer(
            peer_b,
            started_b,
            from_a,
            json!([independent, second]),
            vec![(0, b"zz"), (libc::EIO, b"")],
        );
        let (result, results) = mpsc::channel();
        let mut workers = Vec::new();
        let enqueue_deadline = Instant::now() + Duration::from_millis(500);
        for (index, (ino, offset, size, handle)) in [
            (2, 1, 2, None),
            (1, chunk - 2, 4, Some(101)),
            (3, 0, 2, None),
            (4, 8, 2, None),
            (5, 0, 2, None),
            (6, 0, 2, None),
        ]
        .into_iter()
        .enumerate()
        {
            let worker_client = client.clone();
            let result = result.clone();
            workers.push(thread::spawn(move || {
                let io = RawFileIo::new(ino, handle, offset as u64, size, false).unwrap();
                result
                    .send((
                        ino,
                        worker_client.read_coalesced(
                            io,
                            Duration::from_secs(1),
                            Instant::now() + Duration::from_secs(30),
                        ),
                    ))
                    .unwrap();
            }));
            while client.0.read_batch.pending.lock().unwrap().reads.len() <= index {
                assert!(
                    Instant::now() < enqueue_deadline,
                    "test read did not join cohort"
                );
                thread::yield_now();
            }
        }
        let mut completed: HashMap<_, _> = (0..4)
            .map(|_| results.recv_timeout(Duration::from_secs(2)).unwrap())
            .collect();
        assert_eq!(completed.remove(&2).unwrap().unwrap(), b"zz");
        assert_eq!(
            completed.remove(&3).unwrap().unwrap_err().code,
            libc::EACCES
        );
        assert_eq!(completed.remove(&5).unwrap().unwrap(), b"\0\0");
        assert!(completed.remove(&6).unwrap().unwrap().is_empty());
        release_fallback.send(()).unwrap();
        completed.extend((0..2).map(|_| results.recv_timeout(Duration::from_secs(2)).unwrap()));
        assert_eq!(completed.remove(&1).unwrap().unwrap(), b"full");
        assert_eq!(completed.remove(&4).unwrap().unwrap(), b"ok");
        for worker in workers {
            worker.join().unwrap();
        }
        a.join().unwrap();
        b.join().unwrap();
        authority_worker.join().unwrap();
    }

    #[test]
    fn invalid_response_frame_is_rejected_as_a_whole() {
        for (errno, len, payload) in [
            (4096u32, 0u32, &b""[..]),
            (libc::EIO as u32, 1, &b"x"[..]),
            (0, 2, &b"xx"[..]),
            (0, 1, &b""[..]),
            (0, 0, &b"trailing"[..]),
        ] {
            let mut frame = b"DTFRB001".to_vec();
            frame.extend_from_slice(&errno.to_le_bytes());
            frame.extend_from_slice(&len.to_le_bytes());
            frame.extend_from_slice(payload);
            assert_eq!(
                decode_reply(&frame, [1].into_iter(), false)
                    .unwrap_err()
                    .code,
                libc::EPROTO
            );
            assert_eq!(
                decode_reply_ranges(&frame, [1].into_iter(), false)
                    .unwrap_err()
                    .code,
                libc::EPROTO
            );
        }
        for frame in [&b"invalid!\0\0\0\0\0\0\0\0"[..], &b"DTFRB001"[..]] {
            assert_eq!(
                decode_reply(frame, [1].into_iter(), false)
                    .unwrap_err()
                    .code,
                libc::EPROTO
            );
            assert_eq!(
                decode_reply_ranges(frame, [1].into_iter(), false)
                    .unwrap_err()
                    .code,
                libc::EPROTO
            );
        }
        let short_success = b"DTFRB001\0\0\0\0\0\0\0\0";
        assert!(decode_reply(short_success, [1].into_iter(), false).is_ok());
        assert!(decode_reply_ranges(short_success, [1].into_iter(), false).is_ok());
        assert_eq!(
            decode_reply(short_success, [1].into_iter(), true)
                .unwrap_err()
                .code,
            libc::EPROTO
        );
        assert_eq!(
            decode_reply_ranges(short_success, [1].into_iter(), true)
                .unwrap_err()
                .code,
            libc::EPROTO
        );
    }

    #[test]
    fn reply_ranges_address_payloads_in_the_original_frame() {
        let mut frame = b"DTFRB001".to_vec();
        for (errno, payload) in [
            (0, &b"ab"[..]),
            (libc::EACCES as u32, &b""[..]),
            (0, &b""[..]),
        ] {
            frame.extend_from_slice(&errno.to_le_bytes());
            frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            frame.extend_from_slice(payload);
        }

        let items = decode_reply_ranges(&frame, [2, 4, 0].into_iter(), true).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].as_ref().unwrap(), &(16..18));
        assert_eq!(&frame[items[0].as_ref().unwrap().clone()], b"ab");
        assert_eq!(items[1].as_ref().unwrap_err().code, libc::EACCES);
        assert_eq!(items[2].as_ref().unwrap(), &(34..34));

        frame.push(0);
        assert_eq!(
            decode_reply_ranges(&frame, [2, 4, 0].into_iter(), true)
                .unwrap_err()
                .code,
            libc::EPROTO
        );
    }

    #[test]
    fn invalid_batch_config_and_paused_rate_do_not_send() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        for (raw, peers) in [(false, false), (true, true)] {
            assert!(Client::new(Config {
                raw_http_io: raw,
                raw_read_batch: true,
                peer_reads: peers,
                ..Config::default()
            })
            .is_err_and(|e| e.code == libc::EINVAL));
        }
        let client = Client::new(Config {
            endpoints: vec![format!("http://{}", listener.local_addr().unwrap())],
            raw_http_io: true,
            raw_read_batch: true,
            read_bits_per_second: Some(0),
            ..Config::default()
        })
        .unwrap();
        assert_eq!(
            client.read_at(1, None, 0, 1).unwrap_err().code,
            libc::EAGAIN
        );
        assert!(listener
            .accept()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock));
    }
}
