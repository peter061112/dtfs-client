//! Single-directory namespace scale benchmark (B10/B14 evidence lane).
//!
//! The B10 gate window showed the FUSE client decelerating quadratically while
//! creating a million entries in one directory. The finding was that the
//! daemon re-listed the whole parent (`List` pagination over `collect_listing`)
//! whenever the metadata TTL expired: once to resolve one name and again to
//! seed a snapshot after a create. At 1M entries each refresh is O(N) network
//! work, and the concurrent create/lookup herd multiplied it.
//!
//! This benchmark drives the same functions the FUSE callbacks drive —
//! `perform_lookup` (`lookup_plan`/`lookup_apply`), `perform_create`,
//! `perform_unlink`, `materialize_dir` — through a real `FuseClient` against an
//! in-process tonic store that models an N-entry directory with the frozen
//! offset-cursor `List` RPC. The kernel callbacks themselves need a live
//! mount, which this lane is not allowed to create; everything below the
//! callback (cache/decision logic and the wire) is production code.
//!
//! Two policies run on the identical workload:
//! * `Legacy` reproduces the pre-fix daemon: a lookup without a fresh snapshot
//!   resolves the name by listing the whole parent, and a create seeds a
//!   missing snapshot with a full listing.
//! * `Current` is the fixed daemon: targeted `Lookup` RPCs with bounded
//!   negative caching and incremental snapshot maintenance; the whole
//!   directory is listed only by readdir/prefetch.
//!
//! Snapshot expiry is modelled deterministically as "every `refresh` ops"
//! instead of a wall-clock TTL, so the run is reproducible (the B10 window ran
//! ~200 creates/s with a 1 s TTL, i.e. a refresh every ~200 ops).
//!
//! Run the full table:
//!   cargo test -p dtfs-fuse --lib meta_scale_bench -- --ignored --nocapture
//! The always-on test (`namespace_scale_smoke_never_lists_per_name`) runs in
//! the normal `cargo test -p dtfs-fuse` lane and guards the invariant cheaply.

use super::*;
use crate::tests::test_mount;
use dtfs_client::pb;
use std::net::TcpListener;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

fn bench_stat(ino: u64, kind: u32) -> pb::Stat {
    pb::Stat {
        ino,
        size: 0,
        mode: if kind == 2 { 0o755 } else { 0o644 },
        uid: 0,
        gid: 0,
        nlink: 1,
        kind,
        rdev: 0,
        atime_ns: 1,
        mtime_ns: 2,
        ctime_ns: 3,
        generation: 1,
        xattr_hint: 0,
    }
}

#[derive(Default)]
struct MockDir {
    entries: BTreeMap<Vec<u8>, pb::Stat>,
    /// Name order over `entries`, rebuilt lazily after a mutation. Pages start
    /// by slicing this index: the current server walks its ordered children
    /// from a bounded cursor (one page costs O(page), not O(offset)), and the
    /// benchmark's client-side numbers must not be swamped by a mock that
    /// re-walks `offset` entries per page.
    order: Option<Vec<Vec<u8>>>,
}

#[derive(Default)]
#[allow(dead_code)] // counters are instrumentation; not every one is asserted
struct MockState {
    dirs: HashMap<u64, MockDir>,
    by_ino: HashMap<u64, pb::Stat>,
    next_ino: u64,
    next_fh: u64,
    /// `List` RPC count / entries served / entries walked to honour `offset`
    /// (an offset-cursor server re-scans its ordered directory per page).
    list_calls: u64,
    list_entries: u64,
    list_scanned: u64,
    lookup_calls: u64,
    lookup_misses: u64,
    create_calls: u64,
    unlink_calls: u64,
    close_calls: u64,
}

impl MockState {
    fn new() -> Self {
        let mut state = Self {
            next_ino: 100,
            next_fh: 1_000_000,
            ..Self::default()
        };
        state.by_ino.insert(1, bench_stat(1, 2));
        state.dirs.insert(
            1,
            MockDir {
                entries: BTreeMap::new(),
                order: Some(Vec::new()),
            },
        );
        state
    }

    /// Pre-populate one directory (bulk load; not part of any measured leg).
    /// The name index is built here so the first measured `List` page does not
    /// pay the mock's own O(N) index build.
    fn seed(&mut self, parent: u64, prefix: &str, count: u64) {
        let dir = self.dirs.get_mut(&parent).expect("parent directory");
        for index in 0..count {
            let name = format!("{prefix}{index:09}").into_bytes();
            let ino = self.next_ino;
            self.next_ino += 1;
            let stat = bench_stat(ino, 1);
            self.by_ino.insert(ino, stat.clone());
            dir.entries.insert(name, stat);
        }
        dir.order = Some(dir.entries.keys().cloned().collect());
    }

    fn create(&mut self, parent: u64, name: &[u8]) -> std::result::Result<pb::Stat, i32> {
        self.create_calls += 1;
        let Some(dir) = self.dirs.get_mut(&parent) else {
            return Err(libc::ENOENT);
        };
        if let Some(existing) = dir.entries.get(name) {
            // Plain O_CREAT open of an existing file.
            return Ok(existing.clone());
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        let stat = bench_stat(ino, 1);
        dir.entries.insert(name.to_vec(), stat.clone());
        dir.order = None;
        self.by_ino.insert(ino, stat.clone());
        Ok(stat)
    }

    fn unlink(&mut self, parent: u64, name: &[u8]) -> std::result::Result<(), i32> {
        self.unlink_calls += 1;
        let Some(dir) = self.dirs.get_mut(&parent) else {
            return Err(libc::ENOENT);
        };
        match dir.entries.remove(name) {
            Some(stat) => {
                dir.order = None;
                self.by_ino.remove(&stat.ino);
                Ok(())
            }
            None => Err(libc::ENOENT),
        }
    }

    fn lookup(&mut self, parent: u64, name: &[u8]) -> std::result::Result<pb::Stat, i32> {
        self.lookup_calls += 1;
        let found = self
            .dirs
            .get(&parent)
            .and_then(|dir| dir.entries.get(name))
            .cloned();
        match found {
            Some(stat) => Ok(stat),
            None => {
                self.lookup_misses += 1;
                Err(libc::ENOENT)
            }
        }
    }

    /// Offset-cursor `List`: entries in stable name order from `offset`,
    /// bounded by `max_bytes` (a single entry always fits). Page starts slice
    /// the name index (O(page), the fixed server's cursor shape).
    fn list(&mut self, ino: u64, offset: u64, max_bytes: u32) -> std::result::Result<Vec<pb::DirEntry>, i32> {
        self.list_calls += 1;
        let Some(dir) = self.dirs.get_mut(&ino) else {
            return Err(libc::ENOTDIR);
        };
        if dir.order.is_none() {
            dir.order = Some(dir.entries.keys().cloned().collect());
        }
        let skip = (offset as usize).min(dir.entries.len());
        self.list_scanned += skip as u64;
        let MockDir { entries, order } = dir;
        let order = order.as_deref().unwrap_or_default();
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for name in order.iter().skip(skip) {
            let cost = name.len() + 48;
            if !out.is_empty() && bytes + cost > max_bytes as usize {
                break;
            }
            bytes += cost;
            out.push(pb::DirEntry {
                name: name.clone(),
                stat: entries.get(name).cloned(),
            });
        }
        self.list_entries += out.len() as u64;
        Ok(out)
    }
}

fn ok<T>(payload: T) -> Response<T> {
    Response::new(payload)
}

#[derive(Clone)]
struct Mock {
    state: Arc<Mutex<MockState>>,
}

#[tonic::async_trait]
impl pb::fuse_server::Fuse for Mock {
    type MountPrefetchStream = std::pin::Pin<
        Box<
            dyn tokio_stream::Stream<
                    Item = std::result::Result<pb::MountPrefetchItem, Status>,
                > + Send
                + 'static,
        >,
    >;

    async fn mount_prefetch(
        &self,
        _: Request<pb::MountPrefetchRequest>,
    ) -> std::result::Result<Response<Self::MountPrefetchStream>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn admin_rpc(
        &self,
        _: Request<pb::AdminRpcRequest>,
    ) -> std::result::Result<Response<pb::AdminRpcReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn who_am_i(
        &self,
        _: Request<pb::WhoAmIRequest>,
    ) -> std::result::Result<Response<pb::WhoAmIReply>, Status> {
        Ok(ok(pb::WhoAmIReply {
            errno: 0,
            message: String::new(),
            uid: 0,
            gid: 0,
            username: "root".into(),
        }))
    }

    async fn stat(
        &self,
        request: Request<pb::StatRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        let ino = request.into_inner().ino;
        let found = self.state.lock().unwrap().by_ino.get(&ino).cloned();
        Ok(ok(match found {
            Some(stat) => pb::StatReply {
                errno: 0,
                message: String::new(),
                stat: Some(stat),
            },
            None => pb::StatReply {
                errno: libc::ENOENT,
                message: "no such inode".into(),
                stat: None,
            },
        }))
    }

    async fn lookup(
        &self,
        request: Request<pb::LookupRequest>,
    ) -> std::result::Result<Response<pb::LookupReply>, Status> {
        let request = request.into_inner();
        let answer = self
            .state
            .lock()
            .unwrap()
            .lookup(request.parent, &request.name);
        Ok(ok(match answer {
            Ok(stat) => pb::LookupReply {
                errno: 0,
                message: String::new(),
                stat: Some(stat),
            },
            Err(errno) => pb::LookupReply {
                errno,
                message: "no such entry".into(),
                stat: None,
            },
        }))
    }

    async fn list(
        &self,
        request: Request<pb::ListRequest>,
    ) -> std::result::Result<Response<pb::ListReply>, Status> {
        let request = request.into_inner();
        let answer = self
            .state
            .lock()
            .unwrap()
            .list(request.ino, request.offset, request.max_bytes);
        Ok(ok(match answer {
            Ok(entries) => pb::ListReply {
                errno: 0,
                message: String::new(),
                entries,
            },
            Err(errno) => pb::ListReply {
                errno,
                message: "not a directory".into(),
                entries: Vec::new(),
            },
        }))
    }

    async fn create_open(
        &self,
        request: Request<pb::CreateOpenRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        let request = request.into_inner();
        let (stat, fh, errno) = {
            let mut state = self.state.lock().unwrap();
            let exists = state
                .dirs
                .get(&request.parent)
                .is_some_and(|dir| dir.entries.contains_key(&request.name));
            if exists && request.flags & libc::O_EXCL as u32 != 0 {
                (None, 0, libc::EEXIST)
            } else {
                match state.create(request.parent, &request.name) {
                    Ok(stat) => {
                        let fh = state.next_fh;
                        state.next_fh += 1;
                        (Some(stat), fh, 0)
                    }
                    Err(errno) => (None, 0, errno),
                }
            }
        };
        Ok(ok(match stat {
            Some(stat) => pb::CreateOpenReply {
                errno: 0,
                message: String::new(),
                stat: Some(stat),
                fh,
                created: true,
            },
            None => pb::CreateOpenReply {
                errno,
                message: "create failed".into(),
                stat: None,
                fh: 0,
                created: false,
            },
        }))
    }

    async fn unlink(
        &self,
        request: Request<pb::UnlinkRequest>,
    ) -> std::result::Result<Response<pb::UnlinkReply>, Status> {
        let request = request.into_inner();
        let answer = self
            .state
            .lock()
            .unwrap()
            .unlink(request.parent, &request.name);
        Ok(ok(match answer {
            Ok(()) => pb::UnlinkReply {
                errno: 0,
                message: String::new(),
            },
            Err(errno) => pb::UnlinkReply {
                errno,
                message: "no such entry".into(),
            },
        }))
    }

    async fn close(
        &self,
        _: Request<pb::CloseRequest>,
    ) -> std::result::Result<Response<pb::CloseReply>, Status> {
        self.state.lock().unwrap().close_calls += 1;
        Ok(ok(pb::CloseReply {
            errno: 0,
            message: String::new(),
        }))
    }

    async fn metadata_batch(
        &self,
        request: Request<pb::MetadataBatchRequest>,
    ) -> std::result::Result<Response<pb::MetadataBatchReply>, Status> {
        let request = request.into_inner();
        let mut results = Vec::with_capacity(request.ops.len());
        {
            let mut state = self.state.lock().unwrap();
            for op in request.ops {
                results.push(match op.op {
                    Some(pb::metadata_op::Op::CreateOpen(create)) => {
                        let exists = state
                            .dirs
                            .get(&create.parent)
                            .is_some_and(|dir| dir.entries.contains_key(&create.name));
                        if exists && create.flags & libc::O_EXCL as u32 != 0 {
                            pb::MetadataOpResult {
                                errno: libc::EEXIST,
                                message: "exists".into(),
                                stat: None,
                                fh: 0,
                                created: false,
                            }
                        } else {
                            match state.create(create.parent, &create.name) {
                                Ok(stat) => {
                                    let fh = state.next_fh;
                                    state.next_fh += 1;
                                    pb::MetadataOpResult {
                                        errno: 0,
                                        message: String::new(),
                                        stat: Some(stat),
                                        fh,
                                        created: !exists,
                                    }
                                }
                                Err(errno) => pb::MetadataOpResult {
                                    errno,
                                    message: "create failed".into(),
                                    stat: None,
                                    fh: 0,
                                    created: false,
                                },
                            }
                        }
                    }
                    Some(pb::metadata_op::Op::Unlink(req)) => {
                        match state.unlink(req.parent, &req.name) {
                            Ok(()) => pb::MetadataOpResult {
                                errno: 0,
                                message: String::new(),
                                stat: None,
                                fh: 0,
                                created: false,
                            },
                            Err(errno) => pb::MetadataOpResult {
                                errno,
                                message: "no such entry".into(),
                                stat: None,
                                fh: 0,
                                created: false,
                            },
                        }
                    }
                    Some(pb::metadata_op::Op::Close(_)) => {
                        state.close_calls += 1;
                        pb::MetadataOpResult {
                            errno: 0,
                            message: String::new(),
                            stat: None,
                            fh: 0,
                            created: false,
                        }
                    }
                    // Not used by this benchmark; ENOSYS makes the client
                    // replay the op through the single-RPC path.
                    _ => pb::MetadataOpResult {
                        errno: libc::ENOSYS,
                        message: "bench: unsupported batch op".into(),
                        stat: None,
                        fh: 0,
                        created: false,
                    },
                });
            }
        }
        Ok(ok(pb::MetadataBatchReply {
            errno: 0,
            message: String::new(),
            results,
        }))
    }

    async fn open(
        &self,
        _: Request<pb::OpenRequest>,
    ) -> std::result::Result<Response<pb::OpenReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn rename(
        &self,
        _: Request<pb::RenameRequest>,
    ) -> std::result::Result<Response<pb::RenameReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn mkdir(
        &self,
        _: Request<pb::MkdirRequest>,
    ) -> std::result::Result<Response<pb::MkdirReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn mknod(
        &self,
        _: Request<pb::MknodRequest>,
    ) -> std::result::Result<Response<pb::MknodReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn symlink(
        &self,
        _: Request<pb::SymlinkRequest>,
    ) -> std::result::Result<Response<pb::SymlinkReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn readlink(
        &self,
        _: Request<pb::ReadlinkRequest>,
    ) -> std::result::Result<Response<pb::ReadlinkReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn truncate(
        &self,
        _: Request<pb::TruncateRequest>,
    ) -> std::result::Result<Response<pb::TruncateReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn set_attr(
        &self,
        _: Request<pb::SetAttrRequest>,
    ) -> std::result::Result<Response<pb::SetAttrReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn link(
        &self,
        _: Request<pb::LinkRequest>,
    ) -> std::result::Result<Response<pb::LinkReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn flush(
        &self,
        _: Request<pb::FlushRequest>,
    ) -> std::result::Result<Response<pb::FlushReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn fsync(
        &self,
        _: Request<pb::FsyncRequest>,
    ) -> std::result::Result<Response<pb::FsyncReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn fallocate(
        &self,
        _: Request<pb::FallocateRequest>,
    ) -> std::result::Result<Response<pb::FallocateReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn lseek(
        &self,
        _: Request<pb::LseekRequest>,
    ) -> std::result::Result<Response<pb::LseekReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn access(
        &self,
        _: Request<pb::AccessRequest>,
    ) -> std::result::Result<Response<pb::AccessReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn stat_fs(
        &self,
        _: Request<pb::StatFsRequest>,
    ) -> std::result::Result<Response<pb::StatFsReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn get_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn set_xattr(
        &self,
        _: Request<pb::XattrSetRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn list_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrListReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn remove_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn get_acl(
        &self,
        _: Request<pb::AclRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn set_acl(
        &self,
        _: Request<pb::AclSetRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn claim(
        &self,
        _: Request<pb::ClaimRequest>,
    ) -> std::result::Result<Response<pb::ClaimReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn claim_release(
        &self,
        _: Request<pb::ClaimReleaseRequest>,
    ) -> std::result::Result<Response<pb::ClaimReleaseReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn snapshot_create(
        &self,
        _: Request<pb::SnapshotCreateRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn snapshot_list(
        &self,
        _: Request<pb::SnapshotListRequest>,
    ) -> std::result::Result<Response<pb::SnapshotListReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn snapshot_delete(
        &self,
        _: Request<pb::SnapshotDeleteRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn clone(
        &self,
        _: Request<pb::CloneRequest>,
    ) -> std::result::Result<Response<pb::CloneReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn status(
        &self,
        _: Request<pb::StatusRequest>,
    ) -> std::result::Result<Response<pb::StatusReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn tmpfile(
        &self,
        _: Request<pb::TmpfileRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn clone_file(
        &self,
        _: Request<pb::CloneFileRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        Err(Status::unimplemented("bench"))
    }

    async fn list_cookie(
        &self,
        _: Request<pb::ListCookieRequest>,
    ) -> std::result::Result<Response<pb::ListCookieReply>, Status> {
        Err(Status::unimplemented("bench"))
    }
}

struct Fixture {
    client: Arc<FuseClient>,
    state: Arc<Mutex<MockState>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(MockState::new()));
        let mock = Mock {
            state: state.clone(),
        };
        let service =
            pb::fuse_server::FuseServer::with_interceptor(mock, |request: Request<()>| Ok(request));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = Server::builder()
                    .add_service(service)
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });
        });
        let client = Arc::new(
            FuseClient::connect(
                &format!("127.0.0.1:{port}"),
                "bench".into(),
                2,
                16,
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        Self {
            client,
            state,
            shutdown: Some(shutdown_tx),
            server: Some(server),
        }
    }

    fn counters(&self) -> (u64, u64, u64, u64) {
        let state = self.state.lock().unwrap();
        (
            state.list_calls,
            state.list_entries,
            state.list_scanned,
            state.lookup_calls,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    /// Pre-fix daemon: resolve a name by listing its parent when the snapshot
    /// is not fresh, and seed a missing snapshot after a create.
    Legacy,
    /// Fixed daemon: targeted Lookup RPCs, incremental snapshots.
    Current,
}

/// One benchmark harness shard: a real `Dtfs` construction (so the caches,
/// pools and batcher are exactly the production ones) with the namespace
/// helpers bound to a mock-backed client.
struct Harness {
    fixture: Fixture,
    core: Arc<Mutex<Core>>,
    meta: Arc<FuseClient>,
    batcher: Arc<MetaBatcher>,
    /// Model the kernel dropping inodes after close (bench convenience) or
    /// the real create-only workload where positive dentries stay cached and
    /// no FORGET is ever sent.
    forget: bool,
    /// Kept alive for the harness lifetime: the daemon owns the pools and the
    /// drop path drains them.
    _fs: Dtfs,
}

impl Harness {
    fn new(seeded: u64, profile: CacheProfile) -> Self {
        Self::with_budget(seeded, profile, 1_000_000, true)
    }

    fn with_budget(
        seeded: u64,
        profile: CacheProfile,
        max_entries: usize,
        forget: bool,
    ) -> Self {
        let fixture = Fixture::start();
        fixture.state.lock().unwrap().seed(ROOT, "seed-", seeded);
        let meta = fixture.client.clone();
        let data = Client::new(dtfs_client::Config {
            raw_http_io: true,
            ..dtfs_client::Config::default()
        })
        .unwrap();
        let fs = Dtfs::with_profile(meta.clone(), data, "/", max_entries, profile).unwrap();
        let core = fs.core.clone();
        let batcher = fs.meta_batcher.clone();
        Self {
            fixture,
            core,
            meta,
            batcher,
            forget,
            _fs: fs,
        }
    }

    fn ttl(&self) -> Duration {
        core_lock(&self.core).reply_ttl()
    }

    fn remote_root(&self) -> u64 {
        core_lock(&self.core).remote_root
    }

    /// Model metadata-TTL expiry deterministically.
    fn expire_snapshot(&self) {
        let remote = self.remote_root();
        core_lock(&self.core).dir_cache_remove(remote);
    }

    fn lookup(&self, policy: Policy, name: &[u8]) -> Result<()> {
        match policy {
            Policy::Current => {
                perform_lookup(&self.core, &self.meta, None, None, ROOT, name)?;
            }
            Policy::Legacy => {
                let remote = self.remote_root();
                let ttl = self.ttl();
                let cached = core_lock(&self.core).cached_dir(remote);
                let found = match cached {
                    Some(cache) => cache
                        .index
                        .lock()
                        .ok()
                        .and_then(|index| index.get(name).cloned()),
                    None => {
                        let listed = self.meta.list_all(remote, LIST_MAX_ENTRIES)?;
                        let mut core = core_lock(&self.core);
                        core.dir_cache_put(remote, &listed, ttl);
                        listed
                            .iter()
                            .find(|entry| entry.name.as_bytes() == name)
                            .map(|entry| entry.stat.clone())
                    }
                };
                let mut stat = found.ok_or_else(|| Error::new(libc::ENOENT, "no such entry"))?;
                let ino = stat.ino;
                let mut core = core_lock(&self.core);
                core.apply_local_size(&mut stat, ino);
                core.remember(&stat, Some(ROOT))?;
                core.note_name(remote, name, stat.ino);
            }
        }
        Ok(())
    }

    fn create(&self, policy: Policy, name: &[u8]) -> Result<CreatedOpen> {
        let created = perform_create(
            &self.core,
            &self.meta,
            &self.batcher,
            ROOT,
            name,
            0o644,
            0,
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
            0,
            0,
            Instant::now(),
            0,
        )?;
        if policy == Policy::Legacy {
            // Pre-fix daemon: a create with no cached parent listing seeded
            // one with a full List pagination.
            let remote = self.remote_root();
            let ttl = self.ttl();
            let missing = core_lock(&self.core).cached_dir(remote).is_none();
            if missing {
                if let Ok(listed) = self.meta.list_all(remote, LIST_MAX_ENTRIES) {
                    core_lock(&self.core).dir_cache_put(remote, &listed, ttl);
                }
            }
        }
        Ok(created)
    }

    /// The writeback-profile `release` path, verbatim: register the handle
    /// with the writeback queue (which closes it once the inode drains) and
    /// untrack it. A kernel-faithful run leaves the daemon's inode entry (and
    /// the kernel's positive dentry) in place: only a kernel FORGET may
    /// remove it.
    fn release(&self, created: &CreatedOpen) {
        if let Some(queue) = &self._fs.writeback_queue {
            queue.close_after_drain(created.attr.ino, created.fh);
        } else {
            let _ = self.meta.close(created.fh);
        }
        core_lock(&self.core).untrack_handle(created.attr.ino, created.fh);
        if self.forget {
            core_lock(&self.core).forget_node(created.attr.ino, 1);
        }
    }

    /// Handles waiting in the writeback queue's close registry.
    fn pending_closes(&self) -> usize {
        self._fs
            .writeback_queue
            .as_ref()
            .map(|queue| queue.stats().pending_closes)
            .unwrap_or(0)
    }

    /// Raw gRPC request counters as `(list, lookup, create, close)`.
    fn requests(&self) -> (u64, u64, u64, u64) {
        let state = self.fixture.state.lock().unwrap();
        (
            state.list_calls,
            state.lookup_calls,
            state.create_calls,
            state.close_calls,
        )
    }

    fn inode_entries(&self) -> usize {
        core_lock(&self.core).nodes.len()
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        perform_unlink(
            &self.core,
            &self.meta,
            &self.batcher,
            ROOT,
            name,
            false,
            pressure_timeout(),
        )
    }

    fn readdir(&self) -> Result<Arc<Vec<Entry>>> {
        materialize_dir(&self.core, &self.meta, ROOT, pressure_timeout())
    }
}

struct LegResult {
    ops: u64,
    elapsed: Duration,
    list_calls: u64,
    list_entries: u64,
    list_scanned: u64,
    lookups: u64,
}

impl LegResult {
    fn per_100k(&self) -> f64 {
        self.elapsed.as_secs_f64() * 100_000.0 / self.ops.max(1) as f64
    }

    fn per_op_us(&self) -> f64 {
        self.elapsed.as_secs_f64() * 1e6 / self.ops.max(1) as f64
    }
}

/// Creates `count` fresh names in the root directory, one lookup + create +
/// close per name (the kernel's `touch` shape), with the metadata snapshot
/// expired every `refresh` operations (0 = never). Returns the leg deltas.
fn create_leg(harness: &Harness, policy: Policy, start: u64, count: u64, refresh: u64) -> LegResult {
    let (lists0, entries0, scanned0, lookups0) = harness.fixture.counters();
    let started = Instant::now();
    for index in 0..count {
        if refresh != 0 && index % refresh == 0 {
            harness.expire_snapshot();
        }
        let name = format!("f{:09}", start + index);
        let missing = harness.lookup(policy, name.as_bytes());
        assert_eq!(
            missing.unwrap_err().code,
            libc::ENOENT,
            "fresh name must miss before create"
        );
        let created = harness
            .create(policy, name.as_bytes())
            .unwrap_or_else(|error| panic!("create {name} failed: {error}"));
        harness.release(&created);
    }
    let elapsed = started.elapsed();
    let (lists1, entries1, scanned1, lookups1) = harness.fixture.counters();
    LegResult {
        ops: count,
        elapsed,
        list_calls: lists1 - lists0,
        list_entries: entries1 - entries0,
        list_scanned: scanned1 - scanned0,
        lookups: lookups1 - lookups0,
    }
}

fn unlink_leg(harness: &Harness, names: &[String]) -> LegResult {
    let (lists0, entries0, scanned0, lookups0) = harness.fixture.counters();
    let started = Instant::now();
    for name in names {
        harness
            .unlink(name.as_bytes())
            .unwrap_or_else(|error| panic!("unlink {name} failed: {error}"));
    }
    let elapsed = started.elapsed();
    let (lists1, entries1, scanned1, lookups1) = harness.fixture.counters();
    LegResult {
        ops: names.len() as u64,
        elapsed,
        list_calls: lists1 - lists0,
        list_entries: entries1 - entries0,
        list_scanned: scanned1 - scanned0,
        lookups: lookups1 - lookups0,
    }
}

/// The full A/B table. `#[ignore]`d because it starts a tonic server and
/// moves ~0.5M metadata RPCs; run explicitly with `--ignored --nocapture`.
#[test]
#[ignore = "scale benchmark: cargo test -p dtfs-fuse --lib meta_scale_bench -- --ignored --nocapture"]
fn meta_scale_bench_single_directory() {
    const CREATES_PER_RUN: u64 = 10_000;
    const REFRESH_EVERY: u64 = 250; // B10: ~200 creates/s under a 1 s TTL
    let sizes = [25_000u64, 50_000u64, 100_000u64];
    let profile = CacheProfile::IsolatedWriteback {
        metadata_ttl: Duration::from_secs(1),
    };

    println!(
        "\n== dtfs-fuse single-directory namespace scale bench ==\n\
         policy | final N | creates | refresh/ops | wall s/100k | us/op | listings | listed entries | offset scans | lookup rpcs"
    );
    let mut legacy_entries = Vec::new();
    let mut current_entries = Vec::new();
    for &size in &sizes {
        for policy in [Policy::Legacy, Policy::Current] {
            let seeded = size - CREATES_PER_RUN;
            let harness = Harness::new(seeded, profile);
            let leg = create_leg(
                &harness,
                policy,
                seeded,
                CREATES_PER_RUN,
                REFRESH_EVERY,
            );
            println!(
                "{policy:?} | {size:>7} | {CREATES_PER_RUN:>7} | {REFRESH_EVERY:>4} | {:>10.3} | {:>7.1} | {:>8} | {:>14} | {:>12} | {:>10}",
                leg.per_100k(),
                leg.per_op_us(),
                leg.list_calls,
                leg.list_entries,
                leg.list_scanned,
                leg.lookups,
            );
            match policy {
                Policy::Legacy => legacy_entries.push(leg.list_entries),
                Policy::Current => {
                    // The fix: a create/lookup burst never paginates the
                    // parent directory, at any size.
                    assert_eq!(
                        leg.list_entries, 0,
                        "current policy must not list the parent for single-name ops"
                    );
                    current_entries.push(leg.list_entries);
                }
            }

            // The same names unlink at O(1) per op under both policies.
            let names: Vec<String> = (0..CREATES_PER_RUN)
                .map(|index| format!("f{:09}", seeded + index))
                .collect();
            let unlinked = unlink_leg(&harness, &names);
            assert_eq!(unlinked.list_entries, 0, "unlink must never list");

            // One readdir materializes the whole directory (the only path
            // that may list it); linear in N.
            let readdir_started = Instant::now();
            let entries = harness.readdir().expect("readdir");
            let readdir_elapsed = readdir_started.elapsed();
            assert_eq!(entries.len() as u64, size - unlinked.ops + 0);
            println!(
                "{policy:?} | {size:>7} | readdir {size:>7} entries | {:>10.3} s | {:>8.0} entries/s | unlink us/op {:>6.1} | listings {}",
                readdir_elapsed.as_secs_f64(),
                size as f64 / readdir_elapsed.as_secs_f64().max(1e-9),
                unlinked.per_op_us(),
                unlinked.list_entries,
            );
        }
    }
    // Deterministic shape evidence: the legacy policy's listing work for a
    // fixed number of creates grows linearly with the directory size (4x the
    // entries at 4x N), i.e. per-op cost grows with N; the fixed policy is
    // flat at zero.
    assert!(
        legacy_entries[2] >= legacy_entries[0].saturating_mul(3),
        "legacy listing work must scale with N: {legacy_entries:?}"
    );
    assert!(current_entries.iter().all(|&entries| entries == 0));
}

/// Always-on guard (runs in the normal lane): single-name operations never
/// paginate the parent, negative answers are cached, and readdir still
/// materializes the complete listing.
#[test]
fn namespace_scale_smoke_never_lists_per_name() {
    const SEEDED: u64 = 5_000;
    const CREATES: u64 = 2_000;
    let profile = CacheProfile::IsolatedWriteback {
        metadata_ttl: Duration::from_secs(1),
    };
    let harness = Harness::new(SEEDED, profile);

    // Legacy emulation sanity: it does list the parent once the snapshot is
    // stale, so the invariant checks below have teeth.
    let legacy_name = format!("f{:09}", 0u64);
    let legacy = create_leg(&harness, Policy::Legacy, 0, 1, 1);
    assert!(legacy.list_entries >= SEEDED, "legacy must list the parent");
    harness.expire_snapshot();
    harness.unlink(legacy_name.as_bytes()).expect("legacy cleanup");

    // Current: lookup + create + close of 2,000 fresh names, snapshot expired
    // every 250 ops — zero listings.
    let current = create_leg(&harness, Policy::Current, 100_000, CREATES, 250);
    assert_eq!(
        current.list_entries, 0,
        "create/lookup must not list the parent ({} listed entries)",
        current.list_entries
    );
    assert_eq!(current.list_calls, 0);

    // Positive lookups of created names: targeted RPCs, no listings.
    let before = harness.fixture.counters().0;
    for index in 0..CREATES {
        let name = format!("f{:09}", 100_000 + index);
        harness
            .lookup(Policy::Current, name.as_bytes())
            .expect("created name resolves");
    }
    assert_eq!(
        harness.fixture.counters().0,
        before,
        "positive lookups must not list"
    );

    // Negative lookups: the first miss costs one Lookup RPC, the repeat is
    // answered from the bounded negative cache.
    let absent = b"definitely-absent";
    harness.lookup(Policy::Current, absent).unwrap_err();
    let lookups_before = harness.fixture.counters().3;
    for _ in 0..8 {
        harness.lookup(Policy::Current, absent).unwrap_err();
    }
    assert_eq!(
        harness.fixture.counters().3,
        lookups_before,
        "a fresh negative answer must be served locally"
    );

    // The snapshot is still absent, yet readdir materializes the whole
    // directory exactly once (SEEDED + CREATES entries).
    let readdir = harness.readdir().expect("readdir");
    assert_eq!(readdir.len() as u64, SEEDED + CREATES);
    let (lists_after, _, _, _) = harness.fixture.counters();
    assert!(lists_after > 0, "readdir is the listing path");

    // Unlink every created name: O(1) per op, no listings.
    let names: Vec<String> = (0..CREATES)
        .map(|index| format!("f{:09}", 100_000 + index))
        .collect();
    let unlinked = unlink_leg(&harness, &names);
    assert_eq!(unlinked.list_entries, 0);
}

/// Steady-state readdir is O(1) per open: a fresh snapshot answers `opendir`
/// with one `Arc` clone of the shared readdir view (no per-open
/// re-materialization, no re-sort). A local mutation invalidates the view once
/// and the next open rebuilds it name-sorted.
#[test]
fn snapshot_view_is_shared_until_a_mutation() {
    let harness = Harness::new(
        64,
        CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        },
    );
    let first = harness.readdir().expect("cold readdir");
    let second = harness.readdir().expect("warm readdir");
    assert!(
        Arc::ptr_eq(&first, &second),
        "a fresh snapshot must answer opendir with the shared view, not a copy"
    );
    let remote = harness.remote_root();
    core_lock(&harness.core).dir_cache_insert(remote, b"new-entry", &bench_file_stat(999));
    let third = harness.readdir().expect("readdir after mutation");
    assert!(
        !Arc::ptr_eq(&first, &third),
        "a mutation must invalidate the cached view"
    );
    assert!(third.iter().any(|entry| entry.name == "new-entry"));
    let names: Vec<&str> = third.iter().map(|entry| entry.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "a rebuilt view is name-sorted");
}

/// The pre-fix per-name commit gates grew with the namespace (one lock per
/// ever-created name) and every FORGET scanned the whole table. The gates are
/// now reference counted: 100k gate round-trips leave the table empty, and a
/// FORGET of an unrelated inode costs nothing.
#[test]
fn name_gate_table_stays_proportional_to_in_flight_commits() {
    let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
        metadata_ttl: Duration::from_secs(1),
    });
    let mut core = core_lock(&core);
    core.nodes.insert(
        7,
        Node {
            remote: 7,
            lookup: 1,
            missing_capability: None,
        },
    );
    let started = Instant::now();
    for index in 0..100_000u64 {
        let name = format!("f{index:09}");
        let gate = core.name_lock(7, name.as_bytes());
        core.release_name_lock(7, name.as_bytes());
        drop(gate);
    }
    let elapsed = started.elapsed();
    assert!(core.pending_names.is_empty(), "released gates must not linger");
    // FORGET neither scans nor drops gates; an unrelated in-flight gate
    // survives an inode FORGET (its commit still owns it).
    let in_flight = core.name_lock(7, b"in-flight");
    core.forget_node(7, 1);
    assert!(core.pending_names.contains_key(&(7, b"in-flight".to_vec())));
    core.release_name_lock(7, b"in-flight");
    drop(in_flight);
    assert!(core.pending_names.is_empty());
    println!("name gate round-trips: 100k in {elapsed:?}");
}

// ---------------------------------------------------------------------------
// Stall watchdog: a kernel-faithful create leg that must keep advancing.
//
// The B10 window stalled at ~531,700 metadata requests after ~93 minutes with
// the mount args of the standard gate window (no --max-entries, so the CLI
// default inode budget 262,144 applies). This leg models that window:
//   * no per-op FORGET (the kernel keeps its positive dentries; the daemon's
//     inode table only shrinks on real kernel FORGETs),
//   * the CLI-default inode budget unless overridden,
//   * a watchdog that fails fast (with a counter dump) if progress stops.
// ---------------------------------------------------------------------------

use std::sync::atomic::AtomicU64 as BenchAtomicU64;

struct Watchdog {
    progress: Arc<BenchAtomicU64>,
    stop: Arc<AtomicBool>,
    stalled: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn start(stall_after: Duration) -> Self {
        let progress = Arc::new(BenchAtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stalled = Arc::new(AtomicBool::new(false));
        let thread = {
            let progress = progress.clone();
            let stop = stop.clone();
            let stalled = stalled.clone();
            std::thread::Builder::new()
                .name("bench-watchdog".into())
                .spawn(move || {
                    let mut last = 0u64;
                    let mut idle = Duration::ZERO;
                    while !stop.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(500));
                        let now = progress.load(Ordering::Acquire);
                        if now == last {
                            idle += Duration::from_millis(500);
                            if idle >= stall_after {
                                stalled.store(true, Ordering::Release);
                                return;
                            }
                        } else {
                            last = now;
                            idle = Duration::ZERO;
                        }
                    }
                })
                .expect("watchdog thread")
        };
        Self {
            progress,
            stop,
            stalled,
            thread: Some(thread),
        }
    }

    fn tick(&self) {
        self.progress.fetch_add(1, Ordering::Release);
    }

    fn stalled(&self) -> bool {
        self.stalled.load(Ordering::Acquire)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn bench_env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

/// Kernel-faithful single-directory create leg. Returns per-50k segments and
/// the failure census; panics (with a counter dump) if the watchdog fires.
fn create_leg_watchdog(
    harness: &Harness,
    count: u64,
    stall_after: Duration,
    label: &str,
) -> (Vec<(u64, Duration)>, u64, Option<(i32, String)>) {
    const SEGMENT: u64 = 50_000;
    let watchdog = Watchdog::start(stall_after);
    let mut segments = Vec::new();
    let mut succeeded = 0u64;
    let mut first_error: Option<(i32, String)> = None;
    let started = Instant::now();
    for index in 0..count {
        let name = format!("f{:09}", index);
        let lookup = perform_lookup(&harness.core, &harness.meta, None, None, ROOT, name.as_bytes());
        if let Err(error) = &lookup {
            assert_eq!(error.code, libc::ENOENT, "fresh name must miss: {error}");
        }
        let created = perform_create(
            &harness.core,
            &harness.meta,
            &harness.batcher,
            ROOT,
            name.as_bytes(),
            0o644,
            0,
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
            0,
            0,
            Instant::now(),
            0,
        );
        match created {
            Ok(created) => {
                harness.release(&created);
                succeeded += 1;
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some((error.code, error.message.clone()));
                }
            }
        }
        watchdog.tick();
        if watchdog.stalled() {
            let (lists, lookups, creates, closes) = harness.requests();
            panic!(
                "{label}: create progress stalled at op {index}/{count} \
                 (succeeded={succeeded}, first_error={first_error:?}); server saw \
                 list={lists} lookup={lookups} create={creates} close={closes}; \
                 daemon inode entries={}",
                harness.inode_entries()
            );
        }
        if (index + 1) % SEGMENT == 0 || index + 1 == count {
            // Cumulative elapsed: the report derives per-segment deltas.
            segments.push((index + 1, started.elapsed()));
        }
    }
    let elapsed = started.elapsed();
    let (lists, lookups, creates, closes) = harness.requests();
    println!(
        "{label}: {count} ops in {:.1}s ({:.0} ops/s) | succeeded={succeeded} \
         failed={} first_error={first_error:?} | server list={lists} \
         lookup={lookups} create={creates} close={closes} | daemon inode entries={}",
        elapsed.as_secs_f64(),
        count as f64 / elapsed.as_secs_f64().max(1e-9),
        count - succeeded,
        harness.inode_entries(),
    );
    let mut previous = Duration::ZERO;
    for (ops, at) in &segments {
        println!(
            "  {label} segment {ops:>7} ops | segment {:>7.2}s | cumulative {:>7.2}s",
            at.as_secs_f64() - previous.as_secs_f64(),
            at.as_secs_f64(),
        );
        previous = *at;
    }
    (segments, succeeded, first_error)
}

/// Run the watchdog leg at the requested scale and assert the create path
/// keeps issuing metadata requests the whole way. Run in release mode:
///   cargo test --release -p dtfs-fuse --lib meta_scale_bench_stall_watchdog \
///     -- --ignored --nocapture
/// Knobs: DTFS_BENCH_N (default 600,000), DTFS_BENCH_BUDGET (default: the CLI
/// default 262,144), DTFS_BENCH_STALL_S (default 60).
#[test]
#[ignore = "scale stall watchdog: run with --release and --ignored --nocapture"]
fn meta_scale_bench_stall_watchdog() {
    let count = bench_env_u64("DTFS_BENCH_N", 600_000);
    let budget = bench_env_u64("DTFS_BENCH_BUDGET", 262_144) as usize;
    let stall_s = bench_env_u64("DTFS_BENCH_STALL_S", 60);
    let profile = CacheProfile::IsolatedWriteback {
        metadata_ttl: Duration::from_secs(1),
    };

    // Phase 1: the gate window's geometry — CLI-default inode budget, no
    // FORGET. Crossing the budget must not stop the request stream.
    let harness = Harness::with_budget(0, profile, budget, false);
    let (segments, succeeded, first_error) =
        create_leg_watchdog(&harness, count, Duration::from_secs(stall_s), "default-budget");
    let (lists, lookups, creates, _closes) = harness.requests();
    assert_eq!(lists, 0, "the create path must never list the parent");
    // Every op is attempted against the server whether or not the local
    // inode budget admits it: the request stream must be linear in ops.
    assert_eq!(
        lookups, count,
        "one targeted Lookup per create (server-visible request count)"
    );
    assert_eq!(
        creates, count,
        "every create reaches the server (batched create_open + closeless failures)"
    );
    // The inode budget bounds the daemon's table, not the request stream.
    let expected_success = (budget as u64).min(count);
    assert!(
        succeeded >= expected_success.saturating_sub(16),
        "successes {succeeded} below the inode budget {budget}"
    );
    if count > budget as u64 {
        let (code, _) = first_error.expect("past the budget creates must fail somewhere");
        assert_eq!(code, libc::ENOMEM, "the inode budget wall is ENOMEM");
    } else {
        assert!(first_error.is_none(), "under budget every create succeeds");
    }
    // Per-50k wall time must not grow with progress (no local O(N) path).
    let first = segments
        .first()
        .map(|(_, at)| at.as_secs_f64())
        .unwrap_or(1.0)
        .max(0.001);
    let mut previous = 0.0f64;
    for (ops, at) in &segments {
        let seconds = at.as_secs_f64() - previous;
        previous = at.as_secs_f64();
        assert!(
            seconds <= first * 4.0 + 2.0,
            "segment ending at {ops} took {seconds:.2}s vs first segment {first:.2}s — \
             per-op cost grew with N"
        );
    }

    // Phase 2: a raised inode budget (the mount option a one-million-entry
    // directory needs) must sail past the window's ~531,700-request point.
    if count > 262_144 {
        let harness = Harness::with_budget(0, profile, count.max(1_000_000) as usize, false);
        let (_, succeeded, first_error) =
            create_leg_watchdog(&harness, count, Duration::from_secs(stall_s), "raised-budget");
        assert!(first_error.is_none(), "raised budget must not fail: {first_error:?}");
        assert_eq!(succeeded, count, "raised budget creates every entry");
        let (lists, lookups, creates, _) = harness.requests();
        assert_eq!(lists, 0);
        assert_eq!(lookups, count);
        assert_eq!(creates, count);
    }
}

/// Concurrent create leg: W threads performing the kernel's open/close shape
/// through the daemon's real release path (writeback-queue handle close). A
/// sample thread records throughput, the queue's pending-close backlog and
/// the server-side request counters every `sample_every`; the watchdog fails
/// the run (with the series) if no op completes for `stall_after`.
#[allow(clippy::too_many_arguments)]
fn create_leg_concurrent(
    harness: Arc<Harness>,
    threads: usize,
    total: u64,
    stall_after: Duration,
    sample_every: Duration,
    wall_budget: Option<Duration>,
    label: &str,
) -> Vec<(Duration, u64, u64, u64, u64, u64)> {
    let watchdog = Watchdog::start(stall_after);
    let progress = Arc::new(BenchAtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let per_thread = total / threads as u64;
    let started = Instant::now();
    let deadline = wall_budget.map(|budget| started + budget);
    let budget_hit = Arc::new(AtomicBool::new(false));

    let sample = {
        let harness = harness.clone();
        let progress = progress.clone();
        let done = done.clone();
        std::thread::Builder::new()
            .name("bench-sampler".into())
            .spawn(move || {
                let mut series = Vec::new();
                while !done.load(Ordering::Acquire) {
                    std::thread::sleep(sample_every);
                    let (lists, lookups, creates, closes) = harness.requests();
                    series.push((
                        started.elapsed(),
                        progress.load(Ordering::Acquire),
                        harness.pending_closes() as u64,
                        lists + lookups + creates + closes,
                        creates,
                        lookups,
                    ));
                }
                series
            })
            .expect("sampler thread")
    };

    let mut workers = Vec::new();
    for worker in 0..threads {
        let harness = harness.clone();
        let progress = progress.clone();
        let budget_hit = budget_hit.clone();
        let watchdog_progress = watchdog_progress_handle(&watchdog);
        workers.push(
            std::thread::Builder::new()
                .name(format!("bench-create-{worker}"))
                .spawn(move || {
                    let base = worker as u64 * per_thread;
                    for index in 0..per_thread {
                        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                            budget_hit.store(true, Ordering::Release);
                            break;
                        }
                        let name = format!("c{worker:02}-{index:09}");
                        let _ = perform_lookup(
                            &harness.core,
                            &harness.meta,
                            None,
                            None,
                            ROOT,
                            name.as_bytes(),
                        );
                        if let Ok(created) = perform_create(
                            &harness.core,
                            &harness.meta,
                            &harness.batcher,
                            ROOT,
                            name.as_bytes(),
                            0o644,
                            0,
                            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                            0,
                            0,
                            Instant::now(),
                            0,
                        ) {
                            harness.release(&created);
                        }
                        progress.fetch_add(1, Ordering::Release);
                        watchdog_progress.fetch_add(1, Ordering::Release);
                        let _ = base;
                    }
                })
                .expect("create worker"),
        );
    }
    for worker in workers {
        let _ = worker.join();
    }
    done.store(true, Ordering::Release);
    let series = sample.join().unwrap_or_default();
    let elapsed = started.elapsed();
    let ops = progress.load(Ordering::Acquire);
    let (lists, lookups, creates, closes) = harness.requests();
    println!(
        "{label}: {ops} ops over {threads} threads in {:.1}s ({:.0} ops/s) | \
         server list={lists} lookup={lookups} create={creates} close={closes} | \
         pending closes={} | daemon inode entries={}",
        elapsed.as_secs_f64(),
        ops as f64 / elapsed.as_secs_f64().max(1e-9),
        harness.pending_closes(),
        harness.inode_entries(),
    );
    for (at, ops, pending, requests, creates, lookups) in &series {
        println!(
            "  {label} t={:>6.1}s ops={ops:>7} pending_closes={pending:>7} \
             requests={requests:>8} creates={creates:>8} lookups={lookups:>8}",
            at.as_secs_f64(),
        );
    }
    if watchdog.stalled() {
        panic!("{label}: create progress stalled; series above");
    }
    if budget_hit.load(Ordering::Acquire) {
        panic!(
            "{label}: wall-clock budget exhausted with {ops}/{total} ops done — \
             throughput collapsed; series above"
        );
    }
    series
}

/// The watchdog counts its own progress; return a handle for worker threads.
fn watchdog_progress_handle(watchdog: &Watchdog) -> Arc<BenchAtomicU64> {
    watchdog.progress.clone()
}

/// Reproduce the B10 window's concurrent create/close storm. The window's
/// ~531,700 requests / 93 minutes (~95/s average) is the signature of the
/// writeback queue's close registry: every closed file registers a handle,
/// the single sender dispatched one close per full registry scan, and the
/// scan held the queue lock long enough to delay every FUSE `release` — with
/// the dispatcher blocked, no create reached the server.
///
/// Run in release mode:
///   cargo test --release -p dtfs-fuse --lib meta_scale_bench_close_pressure \
///     -- --ignored --nocapture
/// Knobs: DTFS_BENCH_THREADS (8), DTFS_BENCH_N (200,000), DTFS_BENCH_STALL_S (45).
#[test]
#[ignore = "close-path pressure: run with --release and --ignored --nocapture"]
fn meta_scale_bench_close_pressure() {
    let threads = bench_env_u64("DTFS_BENCH_THREADS", 8).max(1) as usize;
    let total = bench_env_u64("DTFS_BENCH_N", 200_000);
    let stall_s = bench_env_u64("DTFS_BENCH_STALL_S", 45);
    let profile = CacheProfile::IsolatedWriteback {
        metadata_ttl: Duration::from_secs(1),
    };
    let harness = Arc::new(Harness::with_budget(0, profile, 1_000_000, false));
    let wall_s = bench_env_u64("DTFS_BENCH_WALL_S", 0);
    let series = create_leg_concurrent(
        harness.clone(),
        threads,
        total,
        Duration::from_secs(stall_s),
        Duration::from_secs(2),
        (wall_s > 0).then(|| Duration::from_secs(wall_s)),
        "close-pressure",
    );
    // Every created file's handle was registered with the queue; after the
    // leg finishes the sender must have closed them all (the final sample is
    // taken before the sender's last pass, so allow one sampling interval).
    let (_, _, creates, _) = harness.requests();
    assert_eq!(creates, total, "every create must reach the server");
    assert!(
        series.last().map(|sample| sample.2).unwrap_or(0) <= total / 2,
        "close backlog must stay far below the created count: {:?}",
        series.last()
    );
    let last_report = Instant::now();
    while harness.pending_closes() > 0 {
        if last_report.elapsed() > Duration::from_secs(30) {
            panic!(
                "close backlog did not drain: {} pending",
                harness.pending_closes()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Sink that only records closes: isolates the queue's close bookkeeping from
/// any transport cost.
struct NullCloseSink {
    closes: Arc<BenchAtomicU64>,
}

impl WritebackSink for NullCloseSink {
    fn write(&self, _ino: u64, _fh: u64, _offset: u64, _flags: i32, data: &[u8]) -> Result<usize> {
        Ok(data.len())
    }

    fn close(&self, _fh: u64) -> Result<()> {
        self.closes.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

/// Deterministic reproduction of the B10 stall's core defect: the close
/// registry drains in O(pending) work per close because every dispatch pass
/// scanned the whole `close_after` map. Registering N released handles and
/// draining them is O(N) with the candidate queue and O(N^2) with the scan —
/// the million-file window reached the quadratic end.
///
/// Run with --release: cargo test --release -p dtfs-fuse --lib \
///   meta_scale_bench_close_registry_scan_cost -- --ignored --nocapture
/// DTFS_BENCH_N (default 200,000), DTFS_BENCH_WALL_S (default 120).
#[test]
#[ignore = "close registry scan cost: run with --release and --ignored --nocapture"]
fn meta_scale_bench_close_registry_scan_cost() {
    let count = bench_env_u64("DTFS_BENCH_N", 200_000);
    let wall_s = bench_env_u64("DTFS_BENCH_WALL_S", 120);
    let closes = Arc::new(BenchAtomicU64::new(0));
    let queue = WritebackQueue::new(
        Box::new(NullCloseSink {
            closes: closes.clone(),
        }),
        WritebackConfig::default(),
    )
    .expect("queue");
    // One released handle per live file, spread over half as many inodes
    // (open/close then re-open before the first handle closed is rare but
    // exercises the multi-handle path too).
    //
    // The sender is held while the registry fills: an unpaused sender keeps
    // the registry at a handful of entries (registration is slower than a
    // small-registry dispatch) and would hide the per-dispatch scan cost.
    // Holding it models the real backlog ("sender far behind the create
    // stream") and makes the drain work directly comparable.
    let registered = count;
    let paused = queue.pause_sends(None).expect("pause writeback sends");
    for index in 0..count {
        queue.close_after_drain(index / 2 + 100, index + 1_000);
    }
    let started = Instant::now();
    drop(paused);
    let mut last = 0u64;
    let mut samples: Vec<(f64, u64)> = Vec::new();
    while queue.stats().pending_closes > 0 {
        let done = closes.load(Ordering::Acquire);
        if done != last {
            last = done;
            samples.push((started.elapsed().as_secs_f64(), done));
        }
        if started.elapsed() >= Duration::from_secs(wall_s) {
            panic!(
                "close drain did not finish within {wall_s}s: {done}/{registered} closed; \
                 (t, closed) samples: {:?}",
                &samples[..samples.len().min(40)]
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let elapsed = started.elapsed();
    println!(
        "drained {registered} released handles in {elapsed:?} ({:.0} closes/s); \
         final closed={}",
        registered as f64 / elapsed.as_secs_f64().max(1e-9),
        closes.load(Ordering::Acquire),
    );
    assert_eq!(closes.load(Ordering::Acquire), registered);
}

// ---------------------------------------------------------------------------
// Paged getdents over a one-million-entry single directory (A11-C4 / B14).
//
// `meta_readdir_entries_s` measured 0.0045x ext4 on a 1M-entry directory (kernel
// stack; the Rust stack shows the same class through B14's 202 s walk). This
// bench drives the production readdir path end to end and prints the cost
// breakdown the fixes target:
//   * `List` RPC paging + reply conversion (`FuseClient::list_all`),
//   * snapshot install (`dir_cache_put_expires`: the name index build),
//   * a warm `opendir` answered from a fresh snapshot (`dir_entries_snapshot`),
//   * the kernel's `getdents64` walk (one `readdir` callback per reply buffer,
//     through the same `readdir_fill` the FUSE callback uses),
//   * an `opendir` after a local mutation (snapshot view rebuild).
//
// Kernel-faithful reply accounting: one `struct dirent64` per name
// (`d_ino`+`d_off`+`d_reclen`+`d_type`+name+NUL, 8-byte aligned); an entry
// that does not fit is re-offered from the same cookie on the next call.
//
// Run (pinned image, offline):
//   cargo test --release -p dtfs-fuse --lib meta_scale_bench_readdir \
//     -- --ignored --nocapture
// DTFS_BENCH_N (default 1,000,000).
// ---------------------------------------------------------------------------

/// One `struct dirent64` in a `getdents64` reply buffer.
fn dirent64_cost(name_len: usize) -> usize {
    // d_ino(8) + d_off(8) + d_reclen(2) + d_type(1) + d_name[] + NUL.
    (19 + name_len + 1 + 7) & !7
}

/// Walk one open directory exactly like the kernel's `getdents64` loop:
/// resume at the returned cookie, stop when the reply buffer cannot hold the
/// next entry. Asserts the positional cookies are dense (`next == seen + 1`
/// for every admitted entry), i.e. no duplicates and no gaps. Returns
/// `(calls, entries, wall)`.
fn walk_getdents(core: &Arc<Mutex<Core>>, fh: u64, buffer: usize) -> (u64, u64, Duration) {
    let mut offset = 0usize;
    let mut calls = 0u64;
    let mut seen = 0u64;
    let started = Instant::now();
    loop {
        let mut used = 0usize;
        let mut added = 0u64;
        readdir_fill(core, ROOT, fh, offset, |_, next, _, name| {
            assert_eq!(next, (seen + 1) as i64, "positional cookie must be dense");
            let cost = dirent64_cost(name.len());
            if added > 0 && used + cost > buffer {
                return true;
            }
            used += cost;
            added += 1;
            seen += 1;
            offset = usize::try_from(next).unwrap_or(usize::MAX);
            false
        })
        .expect("readdir fill");
        calls += 1;
        if added == 0 {
            return (calls, seen, started.elapsed());
        }
    }
}

fn bench_file_stat(ino: u64) -> FileStat {
    FileStat {
        ino,
        kind: "file".into(),
        size: 0,
        mode: 0o644,
        uid: 0,
        gid: 0,
        nlink: 1,
        atime_ns: 1,
        mtime_ns: 2,
        ctime_ns: 3,
        blocks: None,
        rdev: 0,
        xattr_hint: 0,
    }
}

#[test]
#[ignore = "readdir scale benchmark: cargo test --release -p dtfs-fuse --lib meta_scale_bench_readdir -- --ignored --nocapture"]
fn meta_scale_bench_readdir_million() {
    let n = bench_env_u64("DTFS_BENCH_N", 1_000_000);
    let profile = CacheProfile::IsolatedWriteback {
        metadata_ttl: Duration::from_secs(2),
    };
    println!("\n== dtfs readdir single-directory bench (N={n}) ==");
    let started = Instant::now();
    let harness = Harness::with_budget(n, profile, 2_000_000, true);
    println!("seed: {:?}", started.elapsed());
    let remote = harness.remote_root();

    // 1) List RPC paging + reply conversion, no snapshot install.
    let lists0 = harness.fixture.counters().0;
    let started = Instant::now();
    let listed = harness
        .meta
        .list_all(remote, LIST_MAX_ENTRIES)
        .expect("list_all");
    let list_elapsed = started.elapsed();
    let pages = harness.fixture.counters().0 - lists0;
    assert_eq!(listed.len() as u64, n);
    println!(
        "list_all            : {:>9.3} s | {:>9.0} entries/s | {pages:>4} pages | {:>7.1} us/page",
        list_elapsed.as_secs_f64(),
        n as f64 / list_elapsed.as_secs_f64().max(1e-9),
        list_elapsed.as_secs_f64() * 1e6 / pages.max(1) as f64,
    );

    // 2) Snapshot install: the DirCache name-index build from that listing.
    // Installed with a long explicit deadline so the warm-opendir leg below
    // cannot race the (<= 2 s) product TTL during a debug run.
    let started = Instant::now();
    core_lock(&harness.core).dir_cache_put_expires(
        remote,
        &listed,
        Instant::now() + Duration::from_secs(600),
    );
    let put_elapsed = started.elapsed();
    println!(
        "snapshot install    : {:>9.3} s | {:>9.0} entries/s",
        put_elapsed.as_secs_f64(),
        n as f64 / put_elapsed.as_secs_f64().max(1e-9),
    );
    drop(listed);

    // 3) Warm opendir from the fresh snapshot, twice: the install above put
    // the ordered listing into the snapshot, so both opens are one `Arc`
    // clone of the shared view (no rebuild, no sort).
    for pass in 1..=2 {
        let started = Instant::now();
        let entries = materialize_dir(&harness.core, &harness.meta, ROOT, pressure_timeout())
            .expect("warm materialize");
        let fh = core_lock(&harness.core)
            .allocate_dir(entries)
            .expect("allocate warm");
        let elapsed = started.elapsed();
        println!(
            "warm opendir #{pass}     : {:>12?} | shared view, no rebuild",
            elapsed
        );
        core_lock(&harness.core).release_dir(fh);
    }

    // 4) Cold opendir end to end: expire the snapshot, then list + install +
    // allocate exactly as the `opendir` callback does.
    harness.expire_snapshot();
    let started = Instant::now();
    let entries = materialize_dir(&harness.core, &harness.meta, ROOT, pressure_timeout())
        .expect("cold materialize");
    let fh = core_lock(&harness.core)
        .allocate_dir(entries)
        .expect("allocate cold");
    let cold_elapsed = started.elapsed();
    println!(
        "cold opendir        : {:>9.3} s | {:>9.0} entries/s",
        cold_elapsed.as_secs_f64(),
        n as f64 / cold_elapsed.as_secs_f64().max(1e-9),
    );

    // 5) The kernel's getdents64 walk at two reply-buffer classes.
    for buffer in [4 * 1024usize, 32 * 1024] {
        let (calls, seen, elapsed) = walk_getdents(&harness.core, fh, buffer);
        assert_eq!(seen, n + 2, "walk must cover '.' + '..' + every entry");
        println!(
            "getdents {buffer:>6} B  : {:>9.3} s | {calls:>6} calls | {:>8.1} us/call | {:>7.1} ns/entry",
            elapsed.as_secs_f64(),
            elapsed.as_secs_f64() * 1e6 / calls.max(1) as f64,
            elapsed.as_secs_f64() * 1e9 / seen.max(1) as f64,
        );
    }
    core_lock(&harness.core).release_dir(fh);

    // 6) A local mutation then opendir: the snapshot's ordered readdir view
    // must be refreshed (today: rebuilt from the name index).
    core_lock(&harness.core).dir_cache_insert(remote, b"bench-new-file", &bench_file_stat(999_999_999));
    let started = Instant::now();
    let entries = materialize_dir(&harness.core, &harness.meta, ROOT, pressure_timeout())
        .expect("materialize after mutation");
    let fh = core_lock(&harness.core)
        .allocate_dir(entries)
        .expect("allocate after mutation");
    let mutated_elapsed = started.elapsed();
    println!(
        "opendir after create: {:>9.3} s | {:>9.0} entries/s",
        mutated_elapsed.as_secs_f64(),
        (n + 1) as f64 / mutated_elapsed.as_secs_f64().max(1e-9),
    );
    core_lock(&harness.core).release_dir(fh);
}
