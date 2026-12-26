//! Single-bucket worker transport. All calls are synchronous from the FUSE
//! dispatch thread. No DTFS service, ambient credentials or fallback endpoint.
use super::{build_signed_request, read_body_bounded, sha256_hex, DirectBucketTarget};
use bytes::Bytes;
use dtfs_proto_types::{Error, Result, CHUNK};
use reqwest::{header, Method, StatusCode};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

const ROOT: &str = "worker-v1/HEAD";
pub const MAX_MANIFEST: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    endpoint: String,
    region: String,
    bucket: String,
    prefix: String,
    credentials_file: PathBuf,
    #[serde(default)]
    virtual_hosted: bool,
    #[serde(default)]
    allow_http: bool,
    #[serde(default)]
    ca_file: Option<PathBuf>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    access_key: String,
    secret_key: String,
}

fn private_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(Error::new(
            libc::EACCES,
            "worker files must be owner-only regular files",
        ));
    }
    let mut data = Vec::new();
    file.take(16385).read_to_end(&mut data)?;
    if data.len() > 16384 {
        return Err(Error::new(
            libc::EFBIG,
            "worker configuration exceeds 16 KiB",
        ));
    }
    serde_json::from_slice(&data).map_err(|_| Error::new(libc::EINVAL, "invalid worker JSON"))
}

fn read_ca(path: &Path) -> Result<Vec<u8>> {
    const MAX_CA: u64 = 1024 * 1024;
    if !path.is_absolute() {
        return Err(Error::new(libc::EINVAL, "absolute CA file path required"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::new(libc::EINVAL, "expected a regular CA file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CA + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CA {
        return Err(Error::new(libc::EFBIG, "CA exceeds 1 MiB"));
    }
    Ok(bytes)
}

pub struct Objects {
    runtime: tokio::runtime::Runtime,
    http: reqwest::Client,
    target: DirectBucketTarget,
    credentials: Credentials,
    virtual_hosted: bool,
    etag: Option<String>,
    fenced: bool,
}

impl Objects {
    pub fn connect(path: &Path) -> Result<Self> {
        let cfg: Settings = private_json(path)?;
        let endpoint = reqwest::Url::parse(&cfg.endpoint)
            .map_err(|_| Error::new(libc::EINVAL, "invalid S3 endpoint"))?;
        let timeout = cfg.timeout_secs.unwrap_or(30);
        let isolated = endpoint
            .host_str()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
            && !cfg.virtual_hosted;
        if !(endpoint.scheme() == "https"
            || (cfg.allow_http && isolated && endpoint.scheme() == "http"))
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || endpoint.host_str().is_none()
            || !(1..=120).contains(&timeout)
            || !cfg.credentials_file.is_absolute()
            || cfg.region.is_empty()
            || !cfg
                .region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !(3..=63).contains(&cfg.bucket.len())
            || !cfg
                .bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
            || cfg
                .bucket
                .split('.')
                .any(|part| part.is_empty() || part.starts_with('-') || part.ends_with('-'))
            || cfg.prefix.len() > 900
            || cfg.prefix.contains('\\')
        {
            return Err(Error::new(
                libc::EINVAL,
                "invalid S3 settings or TLS disabled",
            ));
        }
        super::safe_key(&cfg.prefix)?;
        let credentials: Credentials = private_json(&cfg.credentials_file)?;
        if credentials.access_key.is_empty()
            || credentials.secret_key.is_empty()
            || !credentials
                .access_key
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b",/".contains(&b))
        {
            return Err(Error::new(libc::EINVAL, "invalid worker credentials"));
        }
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // `Objects` runs on a single-threaded `block_on()` runtime that cannot poll
            // idle keep-alive sockets between calls; disable idle pooling so half-closed
            // peer sockets (e.g. MinIO closing after 412 without `Connection: close`)
            // are never reused into EPIPE (`S3 transport failure`).
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(timeout));
        if let Some(path) = cfg.ca_file {
            let cert = reqwest::Certificate::from_pem(&read_ca(&path)?)
                .map_err(|_| Error::new(libc::EINVAL, "invalid S3 CA"))?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder
            .build()
            .map_err(|_| Error::new(libc::EIO, "cannot build S3 client"))?;
        let store = Self {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            http,
            target: DirectBucketTarget {
                role: "metadata-data".into(),
                endpoint: endpoint.to_string(),
                bucket: cfg.bucket,
                prefix: cfg.prefix,
                region: cfg.region,
            },
            credentials,
            virtual_hosted: cfg.virtual_hosted,
            etag: None,
            fenced: false,
        };
        store.probe_conditions()?;
        Ok(store)
    }

    // No provider error body, request URL, key or response header is logged.
    fn request(
        &self,
        key: &str,
        body: Option<Bytes>,
        condition: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<u8>, Option<String>)> {
        self.runtime.block_on(async {
            let method = if body.is_some() {
                Method::PUT
            } else {
                Method::GET
            };
            let data = body.unwrap_or_default();
            let mut req = build_signed_request(
                &self.http,
                method.clone(),
                &self.target,
                None,
                self.virtual_hosted,
                &self.credentials.access_key,
                &self.credentials.secret_key,
                key,
                &sha256_hex(&data),
                data,
                None,
            )?;
            if let Some(etag) = condition {
                req = if etag == "*" {
                    req.header(header::IF_NONE_MATCH, "*")
                } else {
                    req.header(header::IF_MATCH, etag)
                };
            }
            let resp = req
                .send()
                .await
                .map_err(|_| Error::new(libc::EAGAIN, "S3 transport failure"))?;
            let status = resp.status();
            if status != StatusCode::OK
                && !(method == Method::PUT && matches!(status.as_u16(), 201 | 204))
            {
                super::drain_small_response_body(resp).await;
                let errno = match status.as_u16() {
                    401 | 403 => libc::EACCES,
                    404 => libc::ENOENT,
                    409 => libc::ESTALE,
                    412 => libc::EEXIST,
                    408 | 429 | 500..=599 => libc::EAGAIN,
                    _ => libc::EIO,
                };
                return Err(Error::new(errno, format!("S3 {method} returned {status}")));
            }
            let etag = resp
                .headers()
                .get(header::ETAG)
                .and_then(|h| h.to_str().ok())
                .filter(|s| {
                    s.starts_with('"')
                        && s.ends_with('"')
                        && s.len() > 2
                        && !s[1..s.len() - 1].contains('"')
                })
                .map(str::to_owned);
            let data = if method == Method::GET {
                read_body_bounded(resp, limit)
                    .await
                    .map_err(|_| Error::new(libc::EIO, "invalid or oversized S3 object"))?
            } else {
                super::drain_small_response_body(resp).await;
                vec![]
            };
            Ok((data, etag))
        })
    }

    fn probe_conditions(&self) -> Result<()> {
        // Exercise both conditions on an expendable key before touching HEAD.
        const KEY: &str = "worker-v1/cas-probe";
        self.request(KEY, Some(Bytes::from_static(b"probe")), None, 0)?;
        for condition in ["*", "\"00000000000000000000000000000000\""] {
            match self.request(KEY, Some(Bytes::from_static(b"reject")), Some(condition), 0) {
                Err(e) if e.code == libc::EEXIST => (),
                Err(e) => return Err(e),
                Ok(_) => return Err(Error::new(libc::EOPNOTSUPP, "unsafe S3 conditional PUT")),
            }
        }
        Ok(())
    }

    pub fn load_manifest(&mut self) -> Result<Vec<u8>> {
        let (bytes, etag) = self.request(ROOT, None, None, MAX_MANIFEST)?;
        self.etag = Some(etag.ok_or_else(|| Error::new(libc::EIO, "missing strong ETag"))?);
        Ok(bytes)
    }

    pub fn writable(&self) -> Result<()> {
        if self.fenced {
            Err(Error::new(
                libc::ESTALE,
                "remount after uncertain or conflicting commit",
            ))
        } else {
            Ok(())
        }
    }

    /// An exact read-back settles an ambiguous PUT. Retry only the identical
    /// bytes with the original precondition, never with a newly observed ETag.
    pub fn publish(&mut self, manifest: Vec<u8>) -> Result<()> {
        self.writable()?;
        if manifest.is_empty() || manifest.len() > MAX_MANIFEST {
            return Err(Error::new(libc::ENOSPC, "manifest size limit"));
        }
        let desired = Bytes::from(manifest);
        let condition = self.etag.as_deref().unwrap_or("*");
        for attempt in 0..2 {
            let result = self.request(ROOT, Some(desired.clone()), Some(condition), 0);
            match result {
                Ok((_, Some(etag))) => {
                    self.etag = Some(etag);
                    return Ok(());
                }
                Err(ref e) if !matches!(e.code, libc::ESTALE | libc::EEXIST | libc::EAGAIN) => {
                    return Err(e.clone())
                }
                _ => (),
            }
            if let Ok((bytes, Some(etag))) = self.request(ROOT, None, None, MAX_MANIFEST) {
                if bytes == desired {
                    self.etag = Some(etag);
                    return Ok(());
                }
            }
            if attempt == 0 && matches!(&result, Err(e) if e.code == libc::EAGAIN) {
                continue;
            }
            self.fenced = true;
            if matches!(&result, Err(e) if e.code==libc::EEXIST) && self.etag.is_some() {
                return Err(Error::new(
                    libc::ESTALE,
                    "workspace changed; remount before writing",
                ));
            }
            return Err(result
                .err()
                .unwrap_or_else(|| Error::new(libc::EIO, "unconfirmed S3 commit")));
        }
        unreachable!()
    }

    pub fn upload_chunk(&self, data: Vec<u8>) -> Result<String> {
        self.writable()?;
        if data.is_empty() || data.len() > CHUNK {
            return Err(Error::new(libc::EINVAL, "invalid chunk size"));
        }
        let digest = sha256_hex(&data);
        let key = format!("worker-v1/chunks/{digest}");
        match self.request(&key, Some(data.into()), Some("*"), 0) {
            Ok(_) => (),
            Err(e) if matches!(e.code, libc::EEXIST | libc::EAGAIN | libc::ESTALE) => {
                // Deduplication or lost PUT response. Never trust an existing
                // object until its content matches the requested digest.
                self.download_chunk(&digest)?;
            }
            Err(e) => return Err(e),
        }
        Ok(digest)
    }

    pub fn download_chunk(&self, digest: &str) -> Result<Vec<u8>> {
        if !dtfs_proto_types::direct::is_valid_digest(digest) {
            return Err(Error::new(libc::EIO, "invalid chunk digest"));
        }
        let (data, _) = self.request(&format!("worker-v1/chunks/{digest}"), None, None, CHUNK)?;
        if data.is_empty() || sha256_hex(&data) != digest {
            return Err(Error::new(libc::EIO, "S3 chunk verification failed"));
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_insecure_or_unknown_fields() {
        // fast-covers: crates/clientd/src/bos_pool.rs#@file
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#connect
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#private_json
        let path = std::env::temp_dir().join(format!(
            "dtfs-worker-settings-{}-{}",
            std::process::id(),
            dtfs_proto_types::now_ns()
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let mut cfg = serde_json::json!({"endpoint":"http://example.invalid","bucket":"bucket",
            "prefix":"example","region":"test","credentials_file":"/no-credentials"});
        std::fs::write(&path, cfg.to_string()).unwrap();
        assert_eq!(Objects::connect(&path).err().unwrap().code, libc::EINVAL);
        cfg["allow_http"] = true.into();
        std::fs::write(&path, cfg.to_string()).unwrap();
        assert_eq!(Objects::connect(&path).err().unwrap().code, libc::EINVAL);
        assert_eq!(
            read_ca(Path::new("/dev/zero")).unwrap_err().code,
            libc::EINVAL
        );
        file.set_len(1024 * 1024 + 1).unwrap();
        assert_eq!(read_ca(&path).unwrap_err().code, libc::EFBIG);
        std::fs::write(
            &path,
            br#"{"access_key":"example","secret_key":"do-not-echo","unknown":"do-not-echo"}"#,
        )
        .unwrap();
        let error = private_json::<Credentials>(&path).err().unwrap();
        assert!(!error.message.contains("do-not-echo"));
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert_eq!(
            private_json::<Credentials>(&path).err().unwrap().code,
            libc::EACCES
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn conditional_commit_and_uncertain_response() {
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#request
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#probe_conditions
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#load_manifest
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#writable
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#publish
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#upload_chunk
        // fast-covers: crates/clientd/src/bos_pool/worker.rs#download_chunk
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for (expected, condition, code, body) in [
                ("PUT", "", 200, ""),
                ("PUT", "if-none-match: *", 412, ""),
                ("PUT", "if-match:", 412, ""),
                ("GET", "", 200, "old"),
                ("PUT", "if-match: \"version\"", 0, ""),
                ("GET", "", 200, "new"),
                ("PUT", "if-none-match: *", 412, ""),
                ("GET", "", 200, "data"),
                ("PUT", "if-none-match: *", 403, ""),
                ("PUT", "if-match:", 412, ""),
                ("GET", "", 200, "different"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut header = String::new();
                while !header.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut header).unwrap() > 0);
                }
                let lower = header.to_ascii_lowercase();
                assert!(header.starts_with(&format!("{expected} /sample/work/worker-v1/")));
                assert!(lower.contains(condition));
                assert!(lower.contains("authorization: aws4-hmac-sha256"));
                assert!(lower.contains("/region/s3/aws4_request"));
                let len = lower
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .parse()
                    .unwrap();
                let mut bytes = vec![0; len];
                reader.read_exact(&mut bytes).unwrap();
                assert!(lower.contains(&sha256_hex(&bytes)));
                if code != 0 {
                    write!(stream,"HTTP/1.1 {code} Status\r\nConnection: close\r\nETag: \"version\"\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
                }
            }
        });
        let mut store = Objects {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .no_proxy()
                .build()
                .unwrap(),
            target: DirectBucketTarget {
                role: "metadata-data".into(),
                bucket: "sample".into(),
                prefix: "work".into(),
                endpoint: format!("http://{addr}"),
                region: "region".into(),
            },
            credentials: Credentials {
                access_key: "fixture".into(),
                secret_key: "fixture".into(),
            },
            virtual_hosted: false,
            etag: None,
            fenced: false,
        };
        store.probe_conditions().unwrap();
        assert_eq!(store.load_manifest().unwrap(), b"old");
        store.publish(b"new".to_vec()).unwrap();
        assert_eq!(
            store.upload_chunk(b"data".to_vec()).unwrap(),
            sha256_hex(b"data")
        );
        assert_eq!(
            store.upload_chunk(b"other".to_vec()).unwrap_err().code,
            libc::EACCES
        );
        assert_eq!(
            store.publish(b"stale".to_vec()).unwrap_err().code,
            libc::ESTALE
        );
        assert_eq!(store.writable().unwrap_err().code, libc::ESTALE);
        server.join().unwrap();
    }

    #[test]
    fn p0_412_peer_close_without_connection_close_never_triggers_stale_keepalive_epipe() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::{Shutdown, TcpListener};

        // Reproduces MinIO's exact conditional-PUT 412 behavior: sends HTTP 412 with a 418-byte
        // body and NO `Connection: close` header, then immediately closes the TCP socket.
        // Without `.pool_max_idle_per_host(0)` + draining non-2xx bodies, the next `block_on()`
        // call reuses the half-closed socket from hyper's idle pool and fails with EPIPE.
        const ITERS: usize = 20;
        let body_412 = vec![b'X'; 418];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let body_412_srv = body_412.clone();
        let server = std::thread::spawn(move || {
            // 3 initial probe_conditions() requests (200, 412, 412) + ITERS * (412, 200).
            let mut plan: Vec<u16> = vec![200, 412, 412];
            for _ in 0..ITERS {
                plan.push(412);
                plan.push(200);
            }
            for code in plan {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut header = String::new();
                while !header.ends_with("\r\n\r\n") {
                    let n = reader.read_line(&mut header).unwrap();
                    assert!(n > 0, "unexpected EOF while reading HTTP request headers");
                }
                let lower = header.to_ascii_lowercase();
                let content_len: usize = lower
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .trim()
                    .parse()
                    .unwrap();
                let mut req_body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut req_body).unwrap();
                }
                if code == 412 {
                    // Omit `Connection: close` and immediately close the socket after writing.
                    let resp_hdr = format!(
                        "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
                        body_412_srv.len()
                    );
                    stream.write_all(resp_hdr.as_bytes()).unwrap();
                    stream.write_all(&body_412_srv).unwrap();
                    stream.flush().unwrap();
                    let _ = stream.shutdown(Shutdown::Both);
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 0\r\n\r\n";
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.flush().unwrap();
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "dtfs-worker-412-keepalive-{}-{}",
            std::process::id(),
            dtfs_proto_types::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let creds_path = dir.join("creds.json");
        let cfg_path = dir.join("settings.json");
        for (p, content) in [
            (
                &creds_path,
                serde_json::json!({"access_key": "fixture", "secret_key": "fixture"}).to_string(),
            ),
            (
                &cfg_path,
                serde_json::json!({
                    "endpoint": format!("http://{addr}"),
                    "region": "us-east-1",
                    "bucket": "sample",
                    "prefix": "work",
                    "credentials_file": creds_path,
                    "allow_http": true,
                    "timeout_secs": 5
                })
                .to_string(),
            ),
        ] {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(p)
                .unwrap();
            f.write_all(content.as_bytes()).unwrap();
        }

        let store = Objects::connect(&cfg_path)
            .expect("Objects::connect probe_conditions must succeed despite 412 peer close");
        for i in 0..ITERS {
            let key = format!("worker-v1/test-{i}");
            let err = store
                .request(&key, Some(Bytes::from_static(b"reject")), Some("*"), 0)
                .unwrap_err();
            assert_eq!(
                err.code,
                libc::EEXIST,
                "iteration {i}: 412 must map to EEXIST, not S3 transport failure ({err})"
            );
            let (_, etag) = store
                .request(&key, Some(Bytes::from_static(b"ok")), None, 0)
                .unwrap_or_else(|e| {
                    panic!("iteration {i}: immediate follow-up PUT must succeed without stale keep-alive EPIPE, got {e}")
                });
            assert_eq!(etag.as_deref(), Some("\"v1\""));
        }

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
