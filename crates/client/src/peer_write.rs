//! Immutable staging may fall back before commit; an issued commit is never replayed.
use super::*;
use bytes::Bytes;
use std::time::{SystemTime, UNIX_EPOCH};
const CHUNK: usize = 1024 * 1024;
const PAGE_BYTES: u64 = 4096;
const PAGE_PACK_STAGE: &str = "/api/v1/peer-page-pack";
const RECEIPT_LIMIT: u64 = 4096;
fn bad() -> Error {
    Error::new(libc::EPROTO, "invalid peer staging receipt")
}
fn hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn receipt(value: Value, hash: &str, selected: &str, now: u64) -> Result<Value> {
    let object = value.as_object().ok_or_else(bad)?;
    if object.len() != 4
        || !["hash", "peer", "expires_ms", "mac"]
            .iter()
            .all(|key| object.contains_key(*key))
    {
        return Err(bad());
    }
    if value["hash"].as_str() != Some(hash) || !hex(hash) {
        return Err(bad());
    }
    validate_binding(&value, selected, now)?;
    Ok(value)
}

fn pack_receipt(
    value: Value,
    pack: &str,
    hashes: &[String],
    selected: &str,
    now: u64,
    allow_shared: bool,
) -> Result<Value> {
    let object = value.as_object().ok_or_else(bad)?;
    if value["pack"].as_str() != Some(pack) {
        return Err(bad());
    }
    if let Some(location) = object.get("location") {
        if !allow_shared || object.len() != 6 {
            return Err(bad());
        }
        let location = location.as_object().ok_or_else(bad)?;
        let offset = location
            .get("offset")
            .and_then(Value::as_u64)
            .ok_or_else(bad)?;
        if location.len() != 2
            || !location
                .get("pack")
                .and_then(Value::as_str)
                .is_some_and(hex)
            || offset % PAGE_BYTES != 0
            || offset
                .checked_add(hashes.len() as u64 * PAGE_BYTES)
                .is_none_or(|end| end > CHUNK as u64)
        {
            return Err(bad());
        }
    } else if object.len() != 5 {
        return Err(bad());
    }
    let pages = value["pages"].as_array().ok_or_else(bad)?;
    if pages.len() != hashes.len()
        || pages
            .iter()
            .zip(hashes)
            .any(|(page, hash)| page.as_str() != Some(hash.as_str()))
    {
        return Err(bad());
    }
    validate_binding(&value, selected, now)?;
    Ok(value)
}

fn validate_binding(value: &Value, selected: &str, now: u64) -> Result<()> {
    if !value["mac"].as_str().is_some_and(hex) {
        return Err(bad());
    }
    let peer = value["peer"].as_str().ok_or_else(bad)?;
    if peer != selected
        || peer.is_empty()
        || peer.len() > 512
        || !peer.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(bad());
    }
    let expiry = value["expires_ms"].as_u64().ok_or_else(bad)?;
    if expiry <= now || expiry > now.saturating_add(120_000) {
        return Err(bad());
    }
    Ok(())
}
pub(super) fn eligible(io: RawFileIo, args: &Value) -> bool {
    let flags = match args.get("flags") {
        None => 0,
        Some(flags) => {
            let Some(value) = flags.as_i64().and_then(|value| i32::try_from(value).ok()) else {
                return false;
            };
            value
        }
    };
    eligible_flags(io, flags)
}
pub(super) fn eligible_flags(io: RawFileIo, flags: i32) -> bool {
    io.size == CHUNK && io.offset % CHUNK as u64 == 0 && flags & libc::O_APPEND == 0
}

pub(super) enum RawWriteBody<'a> {
    Borrowed(&'a [u8]),
    Shared(Bytes),
}

impl RawWriteBody<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(data) => data,
            Self::Shared(data) => data,
        }
    }

    pub(super) fn to_http_body(&self) -> Result<Body> {
        match self {
            Self::Borrowed(data) => super::copy_raw_request(data),
            Self::Shared(data) => Ok(data.clone().into()),
        }
    }
}

impl Client {
    fn stage_peer(&self, data: &RawWriteBody<'_>, deadline: Instant) -> Result<Value> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "peer stage deadline"));
        }
        // Admission bounds hashing and any copy needed for a borrowed buffer.
        let _permit = self.0.data_gate.acquire(remaining)?;
        let payload = data.as_slice();
        let hash = format!("{:x}", Sha256::digest(payload));
        self.stage_on_peer(
            "/api/v1/peer-stage",
            &hash,
            payload.len(),
            deadline,
            || data.to_http_body(),
            |value, selected, now| receipt(value, &hash, selected, now),
        )
    }

    // The sealed cohort already holds its transport admission permit.
    pub(super) fn stage_page_pack(
        &self,
        payload: Vec<u8>,
        hashes: &[String],
        deadline: Instant,
    ) -> Result<Value> {
        let len = payload.len();
        let hash = format!("{:x}", Sha256::digest(&payload));
        self.stage_on_peer(
            PAGE_PACK_STAGE,
            &hash,
            len,
            deadline,
            || Ok(payload.into()),
            |value, selected, now| {
                pack_receipt(
                    value,
                    &hash,
                    hashes,
                    selected,
                    now,
                    self.0.config.peer_page_pack_coalescing,
                )
            },
        )
    }

    fn stage_on_peer(
        &self,
        path: &str,
        hash: &str,
        len: usize,
        deadline: Instant,
        make_body: impl FnOnce() -> Result<Body>,
        verify: impl FnOnce(Value, &str, u64) -> Result<Value>,
    ) -> Result<Value> {
        let owner = self.chunk_owner_in(hash, 1).ok_or_else(bad)?;
        let endpoint = &self.0.config.endpoints[owner];
        if self
            .0
            .peer_cooldown
            .lock()
            .map_err(|_| Error::new(libc::EIO, "peer cooldown poisoned"))?[owner]
            .is_some_and(|until| Instant::now() < until)
        {
            return Err(Error::new(libc::EAGAIN, "peer in cooldown"));
        }
        let result = (|| {
            let body = make_body()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "peer stage deadline"));
            }
            let mut request = self
                .0
                .http
                .post(format!("{}{path}", endpoint.trim_end_matches('/')))
                .timeout(
                    (remaining / 2)
                        .min(Duration::from_secs(1))
                        .min(self.0.config.timeout),
                )
                .bearer_auth(&self.0.config.token)
                .header("content-type", "application/octet-stream")
                .header("content-length", len)
                .header("x-dtfs-hash", hash)
                .body(body);
            if path == PAGE_PACK_STAGE && self.0.config.peer_page_pack_coalescing {
                request = request.header("x-dtfs-page-pack-layout", "2");
            }
            let response = request.send().map_err(|e| {
                Error::new(
                    if e.is_timeout() {
                        libc::ETIMEDOUT
                    } else {
                        libc::EHOSTUNREACH
                    },
                    "peer stage request failed",
                )
            })?;
            let status = response.status();
            if response.content_length().is_some_and(|n| n > RECEIPT_LIMIT) {
                return Err(bad());
            }
            let encodings = response
                .headers()
                .get_all(reqwest::header::CONTENT_ENCODING);
            let mut encodings = encodings.iter();
            if let Some(e) = encodings.next() {
                if encodings.next().is_some()
                    || !e
                        .to_str()
                        .ok()
                        .is_some_and(|s| s.eq_ignore_ascii_case("identity"))
                {
                    return Err(bad());
                }
            }
            if !response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
            {
                return Err(bad());
            }
            let mut bytes = Vec::new();
            response
                .take(RECEIPT_LIMIT + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| bad())?;
            if bytes.len() as u64 > RECEIPT_LIMIT {
                return Err(bad());
            }
            let mut envelope: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
            if status != reqwest::StatusCode::OK || envelope.get("ok") != Some(&Value::Bool(true)) {
                return Err(Error::new(libc::EIO, "peer stage rejected"));
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| bad())?
                .as_millis();
            verify(
                envelope
                    .get_mut("result")
                    .map(Value::take)
                    .unwrap_or(Value::Null),
                endpoint,
                u64::try_from(now).map_err(|_| bad())?,
            )
        })();
        if result.is_err() {
            if let Ok(mut cooldown) = self.0.peer_cooldown.lock() {
                cooldown[owner] = Some(Instant::now() + Duration::from_secs(1));
            }
        }
        result
    }
    pub(super) fn peer_write(
        &self,
        io: RawFileIo,
        data: &RawWriteBody<'_>,
        deadline: Instant,
    ) -> Option<Result<usize>> {
        let receipt = match self.stage_peer(data, deadline) {
            Ok(value) => value,
            Err(_) => return None,
        };
        let mut args = json!({"ino":io.ino,"offset":io.offset,"receipt":receipt});
        if let Some(fh) = io.handle {
            args["fh"] = json!(fh);
        }
        // Crossing this boundary forbids fallback even on an ambiguous network error.
        Some(
            self.rpc_until(0, "write_commit", args, deadline)
                .and_then(|value| {
                    if value.as_object().is_none_or(|o| o.len() != 1)
                        || value["written"].as_u64() != Some(CHUNK as u64)
                    {
                        return Err(Error::new(libc::EPROTO, "invalid peer commit count"));
                    }
                    Ok(CHUNK)
                }),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_http_bodies_retain_the_owned_payload_allocation() {
        for capacity in [CHUNK, CHUNK + 1] {
            let mut payload = Vec::with_capacity(capacity);
            payload.resize(CHUNK, 0x5a);
            let original = payload.as_ptr();
            let payload = RawWriteBody::Shared(Bytes::from(payload));

            let stage = payload.to_http_body().unwrap();
            let fallback = payload.to_http_body().unwrap();
            drop(payload);
            assert_eq!(stage.as_bytes().unwrap().as_ptr(), original);
            assert_eq!(fallback.as_bytes().unwrap().as_ptr(), original);
        }
    }

    #[test]
    fn receipt_shape_hash_and_expiry_are_strict() {
        let h = "a".repeat(64);
        let v = json!({"hash":h,"peer":"http://peer-1","expires_ms":2000,"mac":"b".repeat(64)});
        assert!(receipt(v.clone(), &h, "http://peer-1", 1000).is_ok());
        for key in ["hash", "peer", "expires_ms", "mac"] {
            let mut x = v.clone();
            x.as_object_mut().unwrap().remove(key);
            assert!(receipt(x, &h, "http://peer-1", 1000).is_err());
        }
        assert!(receipt(v.clone(), &h, "http://different-peer", 1000).is_err());
        let mut future = v.clone();
        future["expires_ms"] = json!(121001);
        assert!(receipt(future, &h, "http://peer-1", 1000).is_err());
        assert!(receipt(v.clone(), &h, "http://peer-1", 2000).is_err());
        assert!(receipt(v, &"c".repeat(64), "http://peer-1", 1000).is_err());
    }
    #[test]
    fn shared_pack_receipt_requires_negotiation_and_a_bounded_aligned_location() {
        let cohort = "a".repeat(64);
        let hashes = ["b".repeat(64), "c".repeat(64)];
        let peer = "http://peer-1";
        let legacy = json!({"pack":cohort,"peer":peer,"expires_ms":2000,
                            "pages":hashes,"mac":"d".repeat(64)});
        assert!(pack_receipt(legacy.clone(), &cohort, &hashes, peer, 1000, false).is_ok());
        assert!(pack_receipt(legacy.clone(), &cohort, &hashes, peer, 1000, true).is_ok());
        let mut shared = legacy;
        shared["location"] = json!({"pack":"e".repeat(64),"offset":CHUNK as u64 - 2 * PAGE_BYTES});
        assert!(pack_receipt(shared.clone(), &cohort, &hashes, peer, 1000, true).is_ok());
        assert!(pack_receipt(shared.clone(), &cohort, &hashes, peer, 1000, false).is_err());
        for offset in [1, CHUNK as u64 - PAGE_BYTES, u64::MAX] {
            let mut invalid = shared.clone();
            invalid["location"]["offset"] = json!(offset);
            assert!(pack_receipt(invalid, &cohort, &hashes, peer, 1000, true).is_err());
        }
        shared["location"]["unexpected"] = json!(0);
        assert!(pack_receipt(shared, &cohort, &hashes, peer, 1000, true).is_err());
    }

    #[test]
    fn page_stage_sends_layout_header_only_for_negotiated_writes() {
        use std::{io::Write as _, net::TcpListener, thread};

        for (coalescing, shared_receipt) in [(false, false), (true, false), (true, true)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let client = Client::new(Config {
                endpoints: vec!["http://127.0.0.1:1".into(), origin.clone()],
                token: "fixture-root-bearer".into(),
                raw_http_io: true,
                raw_read_batch: true,
                raw_write_batch: true,
                peer_reads: true,
                peer_writes: true,
                peer_page_writes: true,
                peer_page_pack_coalescing: coalescing,
                ..Config::default()
            })
            .unwrap();
            let payload = vec![7; PAGE_BYTES as usize];
            let hash = format!("{:x}", Sha256::digest(&payload));
            let server_hash = hash.clone();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    headers.push(byte[0]);
                    assert!(headers.len() < 8192);
                }
                let headers = String::from_utf8(headers).unwrap();
                assert!(headers.starts_with("POST /api/v1/peer-page-pack HTTP/1.1\r\n"));
                assert_eq!(
                    headers.contains("x-dtfs-page-pack-layout: 2\r\n"),
                    coalescing
                );
                let mut body = [0; PAGE_BYTES as usize];
                socket.read_exact(&mut body).unwrap();
                assert_eq!(body, [7; PAGE_BYTES as usize]);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64;
                let mut result = json!({"pack":server_hash,"peer":origin,"expires_ms":now+60_000,
                                        "pages":[server_hash],"mac":"d".repeat(64)});
                if shared_receipt {
                    result["location"] = json!({"pack":"e".repeat(64),"offset":PAGE_BYTES});
                }
                let reply = json!({"ok":true,"result":result}).to_string();
                write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
            });
            let result = client
                .stage_page_pack(payload, &[hash], Instant::now() + Duration::from_secs(4))
                .unwrap();
            server.join().unwrap();
            assert_eq!(result.get("location").is_some(), shared_receipt);
        }
    }

    #[test]
    fn only_aligned_full_nonappend_writes_stage() {
        let io = RawFileIo {
            ino: 1,
            handle: None,
            offset: 0,
            size: CHUNK,
        };
        assert!(eligible(io, &json!({})));
        assert!(!eligible(io, &json!({"flags":libc::O_APPEND})));
        assert!(!eligible(io, &json!({"flags":"bad"})));
        assert!(!eligible(RawFileIo { offset: 1, ..io }, &json!({})));
        assert!(!eligible(RawFileIo { size: 4096, ..io }, &json!({})));
    }
    #[test]
    fn writes_require_canonical_origins_and_read_opt_in() {
        for config in [
            Config {
                peer_page_pack_coalescing: true,
                ..Config::default()
            },
            Config {
                peer_writes: true,
                ..Config::default()
            },
            Config {
                peer_writes: true,
                peer_reads: true,
                raw_http_io: true,
                endpoints: vec!["http://authority".into(), "http://peer/".into()],
                ..Config::default()
            },
            Config {
                peer_writes: true,
                peer_reads: true,
                raw_http_io: true,
                endpoints: vec!["http://authority".into(), "http://peer/path".into()],
                ..Config::default()
            },
        ] {
            assert!(Client::new(config).is_err());
        }
    }
}
