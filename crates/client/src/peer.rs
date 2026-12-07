//! Immutable durable extent reads. Plans are never cached or used for writes.
use super::read_batch::{self, Read as BatchRead, ReadResult, MAX_ITEMS};
use super::*;
use std::{collections::BTreeMap, ops::Range};

const CHUNK: usize = 1024 * 1024;
const PAGE: usize = 4096;
const MAX_PLAN: usize = 8 * CHUNK;

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
struct PageLocation {
    pack: Option<String>,
    offset: u32,
}

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
struct Extent {
    offset: usize,
    size: usize,
    extent_size: usize,
    base: Option<String>,
    overlay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<PageLocation>,
}

impl Extent {
    fn owner_hash(&self) -> Option<&str> {
        // All slices from one physical pack should share the same reader.
        self.page
            .as_ref()
            .and_then(|page| page.pack.as_deref())
            .or(self.base.as_deref())
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Plan {
    size: usize,
    extents: Vec<Extent>,
}

struct PeerItem {
    file: usize,
    start: usize,
    whole_file: bool,
    extent: Extent,
}

struct PeerBatchReply {
    frame: Vec<u8>,
    ranges: Vec<Result<Range<usize>>>,
}

type PeerReply = Result<PeerBatchReply>;

fn cool_peer(cooldown: &Mutex<Vec<Option<Instant>>>, owner: usize) {
    if let Ok(mut cooldown) = cooldown.lock() {
        cooldown[owner] = Some(Instant::now() + Duration::from_secs(1));
    }
}

fn invalid() -> Error {
    Error::new(libc::EPROTO, "invalid durable read plan")
}
fn exact(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}
fn extent_shape(value: &Value, pages: bool) -> bool {
    if let Some(page) = value.get("page") {
        pages
            && exact(
                value,
                &["offset", "size", "extent_size", "base", "overlay", "page"],
            )
            && exact(page, &["pack", "offset"])
    } else {
        exact(value, &["offset", "size", "extent_size", "base", "overlay"])
    }
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate(value: Value, io: RawFileIo, pages: bool) -> Result<Plan> {
    if !exact(&value, &["size", "extents"]) || io.size > MAX_PLAN {
        return Err(invalid());
    }
    let extents = value["extents"].as_array().ok_or_else(invalid)?;
    if extents.len() > 9 || extents.iter().any(|extent| !extent_shape(extent, pages)) {
        return Err(invalid());
    }
    let plan: Plan = serde_json::from_value(value).map_err(|_| invalid())?;
    if plan.size > io.size
        || io.offset.checked_add(plan.size as u64).is_none()
        || (plan.size == 0) != plan.extents.is_empty()
    {
        return Err(invalid());
    }
    let mut remaining = plan.size;
    let mut offset = (io.offset % CHUNK as u64) as usize;
    for e in &plan.extents {
        if remaining == 0
            || e.offset != offset
            || e.extent_size > CHUNK
            || e.size != remaining.min(CHUNK - offset)
            || e.size == 0
            || e.offset
                .checked_add(e.size)
                .is_none_or(|end| end > e.extent_size)
        {
            return Err(invalid());
        }
        if e.base.is_none() && e.overlay.is_some() {
            return Err(invalid());
        }
        if [&e.base, &e.overlay]
            .into_iter()
            .flatten()
            .any(|hash| !valid_hash(hash))
        {
            return Err(invalid());
        }
        if let Some(page) = &e.page {
            let pack_offset = page.offset as usize;
            let valid_location = match &page.pack {
                None => pack_offset == 0,
                Some(hash) => {
                    valid_hash(hash) && pack_offset % PAGE == 0 && pack_offset <= CHUNK - PAGE
                }
            };
            if e.base.is_none()
                || e.overlay.is_some()
                || e.offset % PAGE + e.size > PAGE
                || !valid_location
            {
                return Err(invalid());
            }
        }
        remaining -= e.size;
        offset = 0;
    }
    if remaining != 0 {
        return Err(invalid());
    }
    Ok(plan)
}

fn plan_args(io: RawFileIo, pages: bool) -> Value {
    let mut args = json!({"ino":io.ino,"offset":io.offset,"size":io.size});
    if let Some(fh) = io.handle {
        args["fh"] = json!(fh);
    }
    if pages {
        args["pages"] = json!(true);
    }
    args
}

fn validate_plan_batch(
    value: Value,
    reads: impl ExactSizeIterator<Item = RawFileIo>,
    pages: bool,
) -> Result<Vec<Result<Option<Plan>>>> {
    let Value::Array(items) = value else {
        return Err(invalid());
    };
    if items.len() != reads.len() {
        return Err(invalid());
    }
    items
        .into_iter()
        .zip(reads)
        .map(|(mut item, read)| {
            if !exact(&item, &["errno", "plan"]) {
                return Err(invalid());
            }
            let errno = item["errno"].as_u64().ok_or_else(invalid)?;
            let plan = item["plan"].take();
            match (errno, plan) {
                (0, Value::Null) => Ok(Ok(None)),
                (0, plan) => Ok(Ok(Some(validate(plan, read, pages)?))),
                (1..=4095, Value::Null) => {
                    Ok(Err(Error::new(errno as i32, "read plan item failed")))
                }
                _ => Err(invalid()),
            }
        })
        .collect()
}

impl Client {
    fn peer_ready(&self, owner: usize) -> Result<()> {
        if self
            .0
            .peer_cooldown
            .lock()
            .map_err(|_| Error::new(libc::EIO, "peer cooldown poisoned"))?[owner]
            .is_some_and(|until| Instant::now() < until)
        {
            return Err(Error::new(libc::EAGAIN, "peer in short cooldown"));
        }
        Ok(())
    }

    fn peer_extent(
        &self,
        extent: &Extent,
        output: &mut [u8],
        deadline: Instant,
        mode: CacheMode,
    ) -> Result<()> {
        // A verified disk hit answers without contacting the peer (or waiting
        // out its cooldown); the authority plan already ran, so this saves the
        // peer data request and bytes, not the metadata RPC.
        if let Some(bytes) = self.cached_extent(extent, mode) {
            output.copy_from_slice(&bytes);
            return Ok(());
        }
        let hash = extent.owner_hash().ok_or_else(invalid)?;
        let owner = self
            .chunk_owner_in(hash, 1)
            .expect("peer configuration validated");
        self.peer_ready(owner)?;
        let result = self.peer_extent_request(extent, output, deadline, owner);
        if result.is_err() {
            cool_peer(&self.0.peer_cooldown, owner);
        } else {
            self.spill_whole_chunk(extent, output, mode);
        }
        result
    }
    fn peer_extent_request(
        &self,
        extent: &Extent,
        output: &mut [u8],
        deadline: Instant,
        owner: usize,
    ) -> Result<()> {
        let endpoint = &self.0.config.endpoints[owner];
        let body = serde_json::to_vec(extent).map_err(|_| invalid())?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "peer read deadline"));
        }
        let mut response = self
            .0
            .http
            .post(format!(
                "{}/api/v1/peer-read",
                endpoint.trim_end_matches('/')
            ))
            // One peer attempt cannot consume the whole authority fallback budget.
            .timeout(
                (remaining / 2)
                    .min(Duration::from_secs(1))
                    .min(self.0.config.timeout),
            )
            .bearer_auth(&self.0.config.token)
            .header("content-type", "application/json")
            .header("content-length", body.len())
            .body(body)
            .send()
            .map_err(|e| {
                Error::new(
                    if e.is_timeout() {
                        libc::ETIMEDOUT
                    } else {
                        libc::EHOSTUNREACH
                    },
                    "peer read transport",
                )
            })?;
        let encodings = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING);
        let mut encodings = encodings.iter();
        if let Some(encoding) = encodings.next() {
            if encodings.next().is_some()
                || !encoding
                    .to_str()
                    .ok()
                    .is_some_and(|e| e.eq_ignore_ascii_case("identity"))
            {
                return Err(invalid());
            }
        }
        let mime = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .unwrap_or("")
            .trim();
        if response.status() != reqwest::StatusCode::OK
            || !mime.eq_ignore_ascii_case("application/octet-stream")
        {
            let mut bytes = Vec::new();
            response
                .take(MAX_RAW_ERROR + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| Self::body_read_error(&error, "peer error body"))?;
            if bytes.len() as u64 > MAX_RAW_ERROR {
                return Err(invalid());
            }
            let envelope: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if envelope.get("ok") != Some(&Value::Bool(false)) {
                return Err(invalid());
            }
            let error: Error =
                serde_json::from_value(envelope.get("error").cloned().unwrap_or(Value::Null))
                    .map_err(|_| invalid())?;
            if !(1..=4095).contains(&error.code) {
                return Err(invalid());
            }
            return Err(error);
        }
        if response.content_length() != Some(output.len() as u64) {
            return Err(invalid());
        }
        response
            .read_exact(output)
            .map_err(|error| Self::body_read_error(&error, "short peer read"))?;
        if response
            .read(&mut [0; 1])
            .map_err(|error| Self::body_read_error(&error, "peer read framing"))?
            != 0
        {
            return Err(invalid());
        }
        Ok(())
    }
    /// Cached bytes for a read-plan extent, when the client-local disk tier is
    /// configured and the extent is a plain immutable chunk extent (`base`
    /// only, no overlay/page merge). The whole entry is re-verified against
    /// its digest on every hit (UC-033 A8), and the requested slice is copied
    /// out of it; a failed verification is a miss and is accounted as such.
    /// Direct reads bypass the tier entirely — no disk lookup happens.
    fn cached_extent(&self, extent: &Extent, mode: CacheMode) -> Option<Vec<u8>> {
        if mode == CacheMode::Direct {
            return None;
        }
        let disk = self.0.disk_cache.as_ref()?;
        if extent.overlay.is_some() || extent.page.is_some() {
            // Only `base`-identified immutable chunks are content-addressed;
            // overlay/page extents depend on more than one object.
            return None;
        }
        let base = extent.base.as_deref()?;
        let end = extent.offset.checked_add(extent.size)?;
        match disk.get_verified(base) {
            Ok(Some(chunk)) if end <= chunk.len() => {
                let bytes = chunk[extent.offset..end].to_vec();
                self.note_peer_cache_hit(bytes.len());
                Some(bytes)
            }
            Ok(Some(_)) => {
                // Plan geometry and cached chunk disagree; never slice past
                // the entry, just treat it as a miss.
                self.note_peer_cache_miss();
                None
            }
            Ok(None) | Err(_) => {
                self.note_peer_cache_miss();
                None
            }
        }
    }

    /// Spill a just-fetched extent into the local tier off the read path. Only
    /// whole immutable chunks are cacheable units; partial extents would
    /// require fetching bytes the caller never asked for, so they never fill
    /// the tier (a later whole-chunk read, or `chunk()`, can). Direct reads
    /// neither consult nor fill the tier.
    fn spill_whole_chunk(&self, extent: &Extent, bytes: &[u8], mode: CacheMode) {
        if mode == CacheMode::Direct {
            return;
        }
        let Some(disk) = self.0.disk_cache.as_ref() else {
            return;
        };
        if extent.overlay.is_some() || extent.page.is_some() {
            return;
        }
        let Some(base) = extent.base.as_deref() else {
            return;
        };
        if extent.offset != 0 || extent.size != extent.extent_size || bytes.len() != extent.size {
            return;
        }
        // `put_async` only enqueues (bounded, budget-reserved); a full queue or
        // an unusable entry is dropped, never awaited by the read.
        let _ = disk.put_async(base, Arc::from(bytes.to_vec()));
    }

    pub(super) fn read_peers(
        &self,
        io: RawFileIo,
        deadline: Instant,
        mode: CacheMode,
    ) -> Result<Vec<u8>> {
        let pages = self.0.config.peer_page_reads;
        let value = self.rpc_until(0, "read_plan", plan_args(io, pages), deadline)?;
        if value.is_null() {
            return self.raw_io_until(io, false, Cow::Borrowed(&[]), deadline);
        }
        let plan = validate(value, io, pages)?;
        if plan.size == 0 {
            return Ok(Vec::new());
        }
        // Account for the whole assembled output while each peer fills its slice.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "peer read deadline"));
        }
        let permit = self.0.data_gate.acquire(remaining)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(plan.size)
            .map_err(|_| Error::new(libc::ENOMEM, "peer read allocation"))?;
        output.resize(plan.size, 0);
        let mut cursor = 0;
        for extent in &plan.extents {
            if extent.base.is_some()
                && self
                    .peer_extent(
                        extent,
                        &mut output[cursor..cursor + extent.size],
                        deadline,
                        mode,
                    )
                    .is_err()
            {
                // Drop any partial version before one whole authority read. No
                // individual peer retries and no mutation fallback exists.
                drop(output);
                drop(permit);
                return self.raw_io_until(io, false, Cow::Borrowed(&[]), deadline);
            }
            cursor += extent.size;
        }
        Ok(output)
    }

    pub(super) fn send_peer_read_batch(
        &self,
        reads: &[BatchRead],
        deadline: Instant,
    ) -> Result<Vec<ReadResult>> {
        let pages = self.0.config.peer_page_reads;
        let requests: Vec<_> = reads.iter().map(|read| plan_args(read.io, pages)).collect();
        let response =
            self.rpc_until(0, "read_plan_batch", json!({"reads": requests}), deadline)?;
        let plans = validate_plan_batch(response, reads.iter().map(|read| read.io), pages)?;
        let mut files = Vec::with_capacity(plans.len());
        let mut groups: BTreeMap<usize, Vec<PeerItem>> = BTreeMap::new();
        for (file, plan) in plans.into_iter().enumerate() {
            let plan = match plan {
                Ok(Some(plan)) => plan,
                Ok(None) => {
                    files.push(Ok(None));
                    continue;
                }
                Err(error) => {
                    files.push(Err(error));
                    continue;
                }
            };
            let whole_file =
                matches!(plan.extents.as_slice(), [extent] if extent.owner_hash().is_some());
            let mut data = Vec::new();
            data.try_reserve_exact(plan.size)
                .map_err(|_| Error::new(libc::ENOMEM, "peer read allocation"))?;
            if !whole_file {
                // Multi-extent plans need a buffer for out-of-order fills and holes.
                data.resize(plan.size, 0);
            }
            let mut start = 0;
            for extent in plan.extents {
                let extent_start = start;
                start += extent.size;
                let Some(hash) = extent.owner_hash() else {
                    continue;
                };
                // A verified disk hit fills its slice here and never reaches a
                // peer group; misses keep the existing per-peer batching.
                match self.cached_extent(&extent, CacheMode::Cached) {
                    Some(bytes) => {
                        if whole_file {
                            data.extend_from_slice(&bytes);
                        } else {
                            data[extent_start..extent_start + bytes.len()].copy_from_slice(&bytes);
                        }
                    }
                    None => {
                        let owner = self
                            .chunk_owner_in(hash, 1)
                            .expect("peer configuration validated");
                        groups.entry(owner).or_default().push(PeerItem {
                            file,
                            start: extent_start,
                            whole_file,
                            extent,
                        });
                    }
                }
            }
            files.push(Ok(Some(data)));
        }

        self.fetch_peer_groups(&groups, &mut files, deadline);
        Ok(files)
    }

    fn fetch_peer_groups(
        &self,
        groups: &BTreeMap<usize, Vec<PeerItem>>,
        files: &mut [ReadResult],
        deadline: Instant,
    ) {
        let now = Instant::now();
        let peer_deadline =
            now + (deadline.saturating_duration_since(now) / 2).min(Duration::from_secs(1));
        let executor = self
            .0
            .peer_executor
            .as_ref()
            .expect("peer batch configured");
        let mut inline = None;
        let mut queued = Vec::new();
        for (&owner, group) in groups {
            let ready = self.peer_ready(owner);
            for items in group.chunks(MAX_ITEMS) {
                if let Err(error) = &ready {
                    apply_peer_reply(files, items, Err(error.clone()));
                    continue;
                }
                let job = self.peer_batch_job(owner, items, peer_deadline);
                if inline.is_none() {
                    inline = Some((items, job));
                } else {
                    queued.push((items, executor.submit(job)));
                }
            }
        }
        if let Some((items, job)) = inline {
            apply_peer_reply(files, items, job());
        }
        for (items, receiver) in queued {
            let reply = receiver
                .recv_timeout(peer_deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|_| Err(Error::new(libc::ETIMEDOUT, "peer batch deadline")));
            apply_peer_reply(files, items, reply);
        }
    }

    fn peer_batch_job(
        &self,
        owner: usize,
        items: &[PeerItem],
        deadline: Instant,
    ) -> impl FnOnce() -> PeerReply + Send + 'static {
        let gate = Arc::clone(&self.0.data_gate);
        let cooldown = Arc::clone(&self.0.peer_cooldown);
        let extents: Vec<_> = items.iter().map(|item| &item.extent).collect();
        let sizes: Vec<_> = extents.iter().map(|extent| extent.size).collect();
        let body = serde_json::to_vec(&extents).map_err(|_| invalid());
        let request = self
            .0
            .http
            .post(format!(
                "{}/api/v1/peer-read-batch",
                self.0.config.endpoints[owner].trim_end_matches('/')
            ))
            .bearer_auth(&self.0.config.token)
            .header("content-type", "application/json");
        // The executor belongs to the session. Capture the detached transport
        // and gate, so a worker cannot drop the session and join itself.
        move || {
            let body = body?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "peer batch deadline"));
            }
            let _permit = gate.acquire(remaining)?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "peer batch deadline"));
            }
            let response = request
                .timeout(remaining)
                .body(body)
                .send()
                .map_err(|error| {
                    Error::new(
                        if error.is_timeout() {
                            libc::ETIMEDOUT
                        } else {
                            libc::EHOSTUNREACH
                        },
                        "peer batch transport",
                    )
                });
            let reply = response.and_then(|response| {
                let limit = read_batch::reply_limit(sizes.len(), sizes.iter().sum());
                let frame = Self::read_raw_response(response, limit)?;
                let ranges = read_batch::decode_reply_ranges(&frame, sizes.into_iter(), true)?;
                Ok(PeerBatchReply { frame, ranges })
            });
            if reply.is_err() {
                cool_peer(&cooldown, owner);
            }
            reply
        }
    }
}

fn apply_peer_reply(files: &mut [ReadResult], items: &[PeerItem], reply: PeerReply) {
    match reply {
        Ok(PeerBatchReply { frame, ranges }) => {
            for (item, result) in items.iter().zip(ranges) {
                match result {
                    Ok(range) => {
                        if let Ok(Some(file)) = &mut files[item.file] {
                            let data = &frame[range];
                            if item.whole_file {
                                file.extend_from_slice(data);
                            } else {
                                file[item.start..item.start + item.extent.size]
                                    .copy_from_slice(data);
                            }
                        }
                    }
                    Err(_) => files[item.file] = Ok(None),
                }
            }
        }
        Err(_) => {
            for item in items {
                files[item.file] = Ok(None);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn io() -> RawFileIo {
        RawFileIo {
            ino: 1,
            handle: None,
            offset: CHUNK as u64 - 2,
            size: 4,
        }
    }
    fn valid() -> Value {
        json!({"size":4,"extents":[{"offset":CHUNK-2,"size":2,"extent_size":CHUNK,"base":"a".repeat(64),"overlay":null},{"offset":0,"size":2,"extent_size":2,"base":null,"overlay":null}]})
    }

    #[test]
    fn peer_reply_assembles_frame_slices_and_discards_partial_failures() {
        let item = |file, start, whole_file| PeerItem {
            file,
            start,
            whole_file,
            extent: Extent {
                offset: 0,
                size: 2,
                extent_size: CHUNK,
                base: Some("a".repeat(64)),
                overlay: None,
                page: None,
            },
        };
        let items = [item(0, 0, true), item(1, 2, false), item(2, 0, true)];
        let whole = Vec::with_capacity(2);
        let backing = whole.as_ptr();
        let mut files = [Ok(Some(whole)), Ok(Some(vec![0; 4])), Ok(Some(Vec::new()))];
        apply_peer_reply(
            &mut files,
            &items,
            Ok(PeerBatchReply {
                frame: b"_ab_cd".to_vec(),
                ranges: vec![
                    Ok(1..3),
                    Ok(4..6),
                    Err(Error::new(libc::EIO, "missing extent")),
                ],
            }),
        );
        let whole = files[0].as_ref().unwrap().as_ref().unwrap();
        assert_eq!(whole.as_slice(), b"ab");
        assert_eq!(whole.as_ptr(), backing);
        assert_eq!(files[1].as_ref().unwrap().as_deref(), Some(&b"\0\0cd"[..]));
        assert!(files[2].as_ref().unwrap().is_none());

        // A different peer can fail after a partial fill. That file must still
        // ask the authority for the whole range.
        apply_peer_reply(
            &mut files,
            &[item(1, 0, false)],
            Err(Error::new(libc::ETIMEDOUT, "peer batch deadline")),
        );
        assert!(files[1].as_ref().unwrap().is_none());
    }

    #[test]
    fn page_opt_in_keeps_legacy_wire_and_accepts_exact_page_locations() {
        let mut request = io();
        request.handle = Some(9);
        assert_eq!(
            plan_args(request, false),
            json!({"ino":1,"offset":CHUNK-2,"size":4,"fh":9})
        );
        assert_eq!(
            plan_args(request, true),
            json!({"ino":1,"offset":CHUNK-2,"size":4,"fh":9,"pages":true})
        );
        let legacy = valid();
        let plan = validate(legacy.clone(), request, true).unwrap();
        assert_eq!(
            serde_json::to_value(&plan.extents).unwrap(),
            legacy["extents"]
        );
        assert!(Client::new(Config {
            peer_page_reads: true,
            ..Config::default()
        })
        .is_err_and(|error| error.code == libc::EINVAL));

        let hash = "b".repeat(64);
        for (location, expected_owner) in [
            (json!({"pack":null,"offset":0}), "a".repeat(64)),
            (json!({"pack":hash,"offset":CHUNK-PAGE}), hash),
        ] {
            let mut value = legacy.clone();
            value["extents"][0]["page"] = location;
            let plan = validate(value.clone(), request, true).unwrap();
            assert_eq!(plan.extents[0].owner_hash(), Some(expected_owner.as_str()));
            assert_eq!(
                serde_json::to_value(&plan.extents).unwrap(),
                value["extents"]
            );
            assert!(validate(value.clone(), request, false).is_err());
            let batch = json!([{"errno":0,"plan":value}]);
            assert!(validate_plan_batch(batch.clone(), [request].into_iter(), true).is_ok());
            assert!(validate_plan_batch(batch, [request].into_iter(), false).is_err());
        }
    }

    #[test]
    fn page_locations_reject_bad_geometry_and_wire_shape() {
        for malformed in [
            Value::Null,
            json!({"offset":0}),
            json!({"pack":null}),
            json!({"pack":null,"offset":0,"extra":false}),
            json!({"pack":null,"offset":PAGE}),
            json!({"pack":null,"offset":-1}),
            json!({"pack":null,"offset":"0"}),
            json!({"pack":"B".repeat(64),"offset":0}),
            json!({"pack":"b".repeat(63),"offset":0}),
            json!({"pack":"b".repeat(64),"offset":1}),
            json!({"pack":"b".repeat(64),"offset":CHUNK}),
        ] {
            let mut value = valid();
            value["extents"][0]["page"] = malformed;
            assert!(validate(value, io(), true).is_err());
        }
        let mut value = valid();
        value["extents"][0]["page"] = json!({"pack":null,"offset":0});
        let mut missing_base = value.clone();
        missing_base["extents"][0]["base"] = Value::Null;
        assert!(validate(missing_base, io(), true).is_err());
        value["extents"][0]["overlay"] = json!("b".repeat(64));
        assert!(validate(value, io(), true).is_err());
        let crossing = RawFileIo {
            offset: PAGE as u64 - 2,
            ..io()
        };
        let value = json!({"size":4,"extents":[{"offset":PAGE-2,"size":4,"extent_size":CHUNK,
            "base":"a".repeat(64),"overlay":null,"page":{"pack":null,"offset":0}}]});
        assert!(validate(value, crossing, true).is_err());
    }

    #[test]
    fn packed_page_uses_physical_owner_and_missing_page_retries_whole_range() {
        use std::{
            io::{BufRead, BufReader, Write},
            net::{TcpListener, TcpStream},
            thread,
        };

        fn request(
            listener: &TcpListener,
            path: &str,
        ) -> (TcpStream, BTreeMap<String, String>, Vec<u8>) {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(error) => panic!("expected peer page request: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, format!("POST {path} HTTP/1.1\r\n"));
            let mut headers = BTreeMap::new();
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                let (key, value) = line.split_once(':').unwrap();
                headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
            }
            assert_eq!(headers["authorization"], "Bearer peer-page-test");
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            reader.read_exact(&mut body).unwrap();
            (stream, headers, body)
        }

        fn response(mut stream: TcpStream, status: &str, mime: &str, body: &[u8]) {
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            stream.write_all(body).unwrap();
        }

        let authority = TcpListener::bind("127.0.0.1:0").unwrap();
        let standalone_owner = TcpListener::bind("127.0.0.1:0").unwrap();
        let packed_owner = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(Config {
            endpoints: [&authority, &standalone_owner, &packed_owner]
                .into_iter()
                .map(|listener| format!("http://{}", listener.local_addr().unwrap()))
                .collect(),
            token: "peer-page-test".into(),
            timeout: Duration::from_secs(4),
            max_inflight: 1,
            raw_http_io: true,
            peer_reads: true,
            peer_page_reads: true,
            ..Config::default()
        })
        .unwrap();
        let digest_for_owner = |owner| {
            (0..256)
                .map(|n| format!("{n:064x}"))
                .find(|hash| client.chunk_owner_in(hash, 1) == Some(owner))
                .unwrap()
        };
        let base = digest_for_owner(1);
        let pack = digest_for_owner(2);
        let packed = json!({"offset":CHUNK-2,"size":2,"extent_size":CHUNK,
            "base":base,"overlay":null,"page":{"pack":pack,"offset":PAGE}});
        let standalone = json!({"offset":0,"size":2,"extent_size":PAGE,
            "base":base,"overlay":null,"page":{"pack":null,"offset":0}});
        let reply = json!({"ok":true,"result":{"size":4,"extents":[packed, standalone]}});
        let a = thread::spawn(move || {
            let (socket, headers, body) = request(&authority, "/api/v1/rpc");
            assert_eq!(headers["content-type"], "application/json");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"op":"read_plan","args":{"ino":7,"fh":12,"offset":CHUNK-2,"size":4,"pages":true}})
            );
            response(
                socket,
                "200 OK",
                "application/json",
                &serde_json::to_vec(&reply).unwrap(),
            );
            let (socket, headers, body) = request(&authority, "/api/v1/data");
            assert_eq!(headers["x-dtfs-io"], "read");
            assert_eq!(headers["x-dtfs-inode"], "7");
            assert_eq!(headers["x-dtfs-handle"], "12");
            assert_eq!(headers["x-dtfs-offset"], (CHUNK - 2).to_string());
            assert_eq!(headers["x-dtfs-size"], "4");
            assert!(body.is_empty());
            response(socket, "200 OK", "application/octet-stream", b"full");
            authority
        });
        let p = thread::spawn(move || {
            let (socket, _, body) = request(&packed_owner, "/api/v1/peer-read");
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), packed);
            response(socket, "200 OK", "application/octet-stream", b"xx");
            packed_owner
        });
        let s = thread::spawn(move || {
            let (socket, _, body) = request(&standalone_owner, "/api/v1/peer-read");
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), standalone);
            response(
                socket,
                "404 Not Found",
                "application/json",
                br#"{"ok":false,"error":{"code":2,"message":"missing"}}"#,
            );
            standalone_owner
        });
        assert_eq!(
            client.read_at(7, Some(12), (CHUNK - 2) as u64, 4).unwrap(),
            b"full"
        );
        for worker in [a, p, s] {
            let listener = worker.join().unwrap();
            assert!(listener
                .accept()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock));
        }
    }

    #[test]
    fn plan_geometry_rejects_missing_fields_gaps_and_excess() {
        assert!(validate(valid(), io(), false).is_ok());
        for mutation in 0..5 {
            let mut v = valid();
            match mutation {
                0 => {
                    v["extents"][0].as_object_mut().unwrap().remove("overlay");
                }
                1 => v["extents"][1]["offset"] = json!(1),
                2 => v["extents"][0]["size"] = json!(1),
                3 => v["extents"][1]["extent_size"] = json!(1),
                _ => v["extents"][0]["base"] = json!("z".repeat(64)),
            };
            assert!(validate(v, io(), false).is_err());
        }
        assert!(validate(json!({"size":0,"extents":[]}), io(), false).is_ok());
        let mut eof = io();
        eof.offset = u64::MAX;
        assert!(validate(json!({"size":0,"extents":[]}), eof, false).is_ok());
    }
    #[test]
    fn owner_only_uses_secondary_and_is_stable() {
        let c = Client::new(Config {
            endpoints: vec![
                "http://authority".into(),
                "http://peer-a".into(),
                "http://peer-b".into(),
            ],
            raw_http_io: true,
            peer_reads: true,
            ..Config::default()
        })
        .unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for n in 0..64 {
            let h = format!("{n:064x}");
            let i = c.chunk_owner_in(&h, 1).unwrap();
            assert!(i > 0);
            assert_eq!(Some(i), c.chunk_owner_in(&h, 1));
            seen.insert(i);
        }
        assert_eq!(seen.len(), 2);
    }
    #[test]
    fn peer_config_rejects_legacy_single_and_normalized_duplicates() {
        for config in [
            Config {
                peer_reads: true,
                ..Config::default()
            },
            Config {
                peer_reads: true,
                raw_http_io: true,
                ..Config::default()
            },
            Config {
                peer_reads: true,
                raw_http_io: true,
                endpoints: vec!["http://same".into(), "http://same:80/".into()],
                ..Config::default()
            },
        ] {
            assert!(matches!(
                Client::new(config),
                Err(Error {
                    code: libc::EINVAL,
                    ..
                })
            ));
        }
    }
    #[test]
    fn full_eight_mib_plan_accepts_nine_bounded_extents_and_rejects_ten() {
        let io = RawFileIo {
            ino: 1,
            handle: None,
            offset: 1,
            size: MAX_PLAN,
        };
        let mut extents =
            vec![json!({"offset":1,"size":CHUNK-1,"extent_size":CHUNK,"base":null,"overlay":null})];
        for _ in 0..7 {
            extents.push(
                json!({"offset":0,"size":CHUNK,"extent_size":CHUNK,"base":null,"overlay":null}),
            );
        }
        extents.push(json!({"offset":0,"size":1,"extent_size":1,"base":null,"overlay":null}));
        assert!(validate(
            json!({"size":MAX_PLAN,"extents":extents.clone()}),
            io,
            false
        )
        .is_ok());
        extents.push(extents[8].clone());
        assert!(validate(json!({"size":MAX_PLAN,"extents":extents}), io, false).is_err());
        let overflow = RawFileIo {
            offset: u64::MAX,
            ..io
        };
        assert!(validate(
            json!({"size":1,"extents":[{"offset":CHUNK-1,"size":1,"extent_size":CHUNK,"base":null,"overlay":null}]}),
            overflow,
            false,
        ).is_err());
    }

    // P2-8: mid-body read failure on a peer extent must classify as retryable
    // transport (`EHOSTUNREACH`/`ETIMEDOUT` via `body_read_error`), not `EIO`.
    #[test]
    fn truncated_peer_extent_body_maps_to_transport_not_eio() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            // Announce 8 bytes of octet-stream, send 2 bytes, then close.
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 8\r\nConnection: close\r\n\r\nab",
            );
            let _ = stream.flush();
        });
        let client = Client::new(Config {
            endpoints: vec![
                "http://127.0.0.1:1".into(),
                format!("http://{peer_addr}"),
            ],
            raw_http_io: true,
            peer_reads: true,
            timeout: Duration::from_secs(2),
            ..Config::default()
        })
        .unwrap();
        let extent = Extent {
            offset: 0,
            size: 8,
            extent_size: 8,
            base: Some("a".repeat(64)),
            overlay: None,
            page: None,
        };
        let mut out = vec![0u8; 8];
        let err = client
            .peer_extent_request(
                &extent,
                &mut out,
                Instant::now() + Duration::from_secs(2),
                1,
            )
            .unwrap_err();
        assert_eq!(err.code, libc::EHOSTUNREACH, "{}", err.message);
        assert_ne!(err.code, libc::EIO);
        server.join().unwrap();
    }
}
