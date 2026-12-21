//! A small single-writer, write-through S3 workspace. No private server ABI.
use dtfs_clientd::bos_pool::{sha256_hex, worker::Objects};
use dtfs_proto_types::{direct::is_valid_digest, now_ns, Error, Result, CHUNK};
use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, TimeOrNow,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io::Read,
    os::unix::ffi::OsStrExt,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TTL: Duration = Duration::ZERO;
const BLOCK: u64 = CHUNK as u64;
const MAX_ENTRIES: usize = 8192;
const MAX_REFS: usize = 32768;
const DIRECT_IO: u32 = 1; // FOPEN_DIRECT_IO: forward every write error to its caller.

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    parent: u64,
    name: String, // hex of the original Unix bytes
    dir: bool,
    uid: u32,
    gid: u32,
    mode: u16,
    mtime: u64,
    ctime: u64,
    size: u64,
    chunks: BTreeMap<u64, String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    version: u32,
    generation: u64,
    transaction: String,
    next: u64,
    nodes: BTreeMap<u64, Node>,
}

fn checked_name(name: &OsStr) -> Result<String> {
    let raw = name.as_bytes();
    if raw.is_empty()
        || raw.len() > 255
        || raw.contains(&0)
        || raw.contains(&b'/')
        || raw == b"."
        || raw == b".."
    {
        return Err(Error::new(libc::EINVAL, "invalid name"));
    }
    Ok(hex::encode(raw))
}

impl Node {
    fn fresh(parent: u64, name: String, dir: bool, uid: u32, gid: u32, mode: u32) -> Self {
        let now = now_ns();
        Self {
            parent,
            name,
            dir,
            uid,
            gid,
            mode: (mode & 0o777) as u16,
            mtime: now,
            ctime: now,
            size: 0,
            chunks: BTreeMap::new(),
        }
    }

    fn attr(&self, ino: u64) -> FileAttr {
        let mtime = UNIX_EPOCH + Duration::from_nanos(self.mtime);
        let ctime = UNIX_EPOCH + Duration::from_nanos(self.ctime);
        FileAttr {
            ino,
            size: self.size,
            blocks: self.size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime,
            crtime: ctime,
            kind: if self.dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            },
            perm: self.mode,
            nlink: if self.dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn block(&self, objects: &Objects, index: u64) -> Result<Vec<u8>> {
        match self.chunks.get(&index) {
            None => Ok(Vec::new()),
            Some(hash) => objects.download_chunk(hash),
        }
    }

    fn resize(&mut self, objects: &Objects, len: u64) -> Result<()> {
        if self.dir {
            return Err(Error::new(libc::EISDIR, "not a file"));
        }
        if len > i64::MAX as u64 {
            return Err(Error::new(libc::EFBIG, "invalid size"));
        }
        if len < self.size {
            self.chunks.retain(|&idx, _| idx < len.div_ceil(BLOCK));
            if len % BLOCK != 0 && self.chunks.contains_key(&(len / BLOCK)) {
                let mut bytes = self.block(objects, len / BLOCK)?;
                bytes.truncate((len % BLOCK) as usize);
                self.chunks
                    .insert(len / BLOCK, objects.upload_chunk(bytes)?);
            }
        }
        self.size = len;
        self.mtime = now_ns();
        Ok(())
    }
}

impl Tree {
    fn node(&self, ino: u64) -> Result<&Node> {
        self.nodes
            .get(&ino)
            .ok_or_else(|| Error::new(libc::ENOENT, "unknown inode"))
    }

    fn directory(&self, ino: u64) -> Result<&Node> {
        let n = self.node(ino)?;
        if !n.dir {
            return Err(Error::new(libc::ENOTDIR, "parent must be directory"));
        }
        Ok(n)
    }

    fn child(&self, parent: u64, name: &OsStr) -> Result<Option<u64>> {
        self.directory(parent)?;
        let encoded = checked_name(name)?;
        Ok(self
            .nodes
            .iter()
            .find(|(_, n)| n.parent == parent && n.name == encoded)
            .map(|(&ino, _)| ino))
    }

    fn validate_tree(&self) -> Result<()> {
        let invalid = || Error::new(libc::EIO, "invalid S3 workspace manifest");
        if self.version != 1
            || self.generation == 0
            || self.transaction.len() != 32
            || self.nodes.len() > MAX_ENTRIES
            || self.next > i64::MAX as u64 - 2
            || self.nodes.values().map(|n| n.chunks.len()).sum::<usize>() > MAX_REFS
        {
            return Err(invalid());
        }
        let root = self.directory(1)?;
        if root.parent != 1 || !root.name.is_empty() {
            return Err(invalid());
        }
        let mut names = BTreeSet::new();
        let mut rooted = BTreeSet::from([1]);
        for (&ino, n) in &self.nodes {
            if ino == 0
                || ino >= self.next
                || n.mode > 0o777
                || n.size > i64::MAX as u64
                || n.dir && n.size != 0
                || n.chunks
                    .iter()
                    .any(|(&i, h)| i >= n.size.div_ceil(BLOCK) || !is_valid_digest(h))
                || !names.insert((n.parent, &n.name))
            {
                return Err(invalid());
            }
            if ino != 1 {
                let raw = hex::decode(&n.name).map_err(|_| invalid())?;
                if checked_name(OsStr::from_bytes(&raw))? != n.name {
                    return Err(invalid());
                }
            }
            self.directory(n.parent)?;
            let mut path = BTreeSet::new();
            let mut id = ino;
            while !rooted.contains(&id) {
                if !path.insert(id) {
                    return Err(invalid());
                }
                id = self.node(id)?.parent;
            }
            rooted.extend(path);
        }
        Ok(())
    }

    fn touch_parent(&mut self, ino: u64) {
        if let Some(parent) = self.nodes.get_mut(&ino) {
            parent.mtime = now_ns();
            parent.ctime = parent.mtime;
        }
    }
}

struct Worker {
    objects: Objects,
    tree: Tree,
    open_files: BTreeMap<u64, u64>,
}

impl Worker {
    fn initialize(config: &Path) -> Result<Self> {
        let root = Node::fresh(
            1,
            String::new(),
            true,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
            0o700,
        );
        let tree = Tree {
            version: 1,
            generation: 0,
            transaction: String::new(),
            next: 2,
            nodes: BTreeMap::from([(1, root)]),
        };
        let mut worker = Self {
            objects: Objects::connect(config)?,
            tree,
            open_files: BTreeMap::new(),
        };
        worker.commit_tree(worker.tree.clone())?;
        Ok(worker)
    }

    fn restore(config: &Path) -> Result<Self> {
        let mut objects = Objects::connect(config)?;
        let bytes = objects.load_manifest()?;
        if bytes.len() <= 64 || sha256_hex(&bytes[64..]).as_bytes() != &bytes[..64] {
            return Err(Error::new(libc::EIO, "bad workspace checksum"));
        }
        let tree: Tree = serde_json::from_slice(&bytes[64..])
            .map_err(|_| Error::new(libc::EIO, "bad workspace encoding"))?;
        tree.validate_tree()?;
        Ok(Self {
            objects,
            tree,
            open_files: BTreeMap::new(),
        })
    }

    fn commit_tree(&mut self, mut next: Tree) -> Result<()> {
        self.objects.writable()?;
        if next.nodes.len() > MAX_ENTRIES
            || next.nodes.values().map(|n| n.chunks.len()).sum::<usize>() > MAX_REFS
        {
            return Err(Error::new(
                libc::ENOSPC,
                "workspace has reached its entry or chunk budget",
            ));
        }
        next.generation = next
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "generation exhausted"))?;
        let mut nonce = [0; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        next.transaction = hex::encode(nonce);
        next.validate_tree()?;
        let mut bytes = vec![0; 64];
        serde_json::to_writer(&mut bytes, &next)?;
        let checksum = sha256_hex(&bytes[64..]);
        bytes[..64].copy_from_slice(checksum.as_bytes());
        self.objects.publish(bytes)?;
        self.tree = next;
        Ok(())
    }

    fn add_node(
        &mut self,
        parent: u64,
        name: &OsStr,
        dir: bool,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Result<FileAttr> {
        if self.tree.child(parent, name)?.is_some() {
            return Err(Error::new(libc::EEXIST, "name exists"));
        }
        let mut next = self.tree.clone();
        let ino = next.next;
        next.next += 1;
        let n = Node::fresh(parent, checked_name(name)?, dir, uid, gid, mode);
        let attr = n.attr(ino);
        next.nodes.insert(ino, n);
        next.touch_parent(parent);
        self.commit_tree(next)?;
        Ok(attr)
    }

    fn removable(&self, ino: u64, dir: bool) -> Result<()> {
        if self.tree.node(ino)?.dir != dir {
            return Err(Error::new(
                if dir { libc::ENOTDIR } else { libc::EISDIR },
                "wrong file type",
            ));
        }
        if self.open_files.contains_key(&ino) {
            return Err(Error::new(libc::EBUSY, "file is open"));
        }
        if dir && self.tree.nodes.values().any(|n| n.parent == ino) {
            return Err(Error::new(libc::ENOTEMPTY, "nonempty directory"));
        }
        Ok(())
    }

    fn find_inode(&self, parent: u64, name: &OsStr) -> Result<u64> {
        self.tree
            .child(parent, name)?
            .ok_or_else(|| Error::new(libc::ENOENT, "name missing"))
    }

    fn remove_node(&mut self, parent: u64, name: &OsStr, dir: bool) -> Result<()> {
        let ino = self.find_inode(parent, name)?;
        self.removable(ino, dir)?;
        let mut next = self.tree.clone();
        next.nodes.remove(&ino);
        next.touch_parent(parent);
        self.commit_tree(next)
    }

    fn move_node(
        &mut self,
        parent: u64,
        name: &OsStr,
        dest: u64,
        newname: &OsStr,
        flags: u32,
    ) -> Result<()> {
        if flags & !libc::RENAME_NOREPLACE != 0 {
            return Err(Error::new(libc::EINVAL, "unsupported rename flags"));
        }
        let ino = self.find_inode(parent, name)?;
        let existing = self.tree.child(dest, newname)?;
        let mut next = self.tree.clone();
        if let Some(target) = existing {
            if flags != 0 {
                return Err(Error::new(libc::EEXIST, "name exists"));
            }
            if target == ino {
                return Ok(());
            }
            self.removable(target, self.tree.node(ino)?.dir)?;
            next.nodes.remove(&target);
        }
        let mut ancestor = dest;
        while ancestor != 1 {
            if ancestor == ino {
                return Err(Error::new(libc::EINVAL, "rename cycle"));
            }
            ancestor = self.tree.node(ancestor)?.parent;
        }
        let n = next.nodes.get_mut(&ino).unwrap();
        n.parent = dest;
        n.name = checked_name(newname)?;
        n.ctime = now_ns();
        next.touch_parent(parent);
        next.touch_parent(dest);
        self.commit_tree(next)
    }

    fn read_at(&self, ino: u64, offset: i64, size: u32) -> Result<Vec<u8>> {
        if offset < 0 || size as usize > CHUNK {
            return Err(Error::new(libc::EINVAL, "invalid read range"));
        }
        let n = self.tree.node(ino)?;
        if n.dir {
            return Err(Error::new(libc::EISDIR, "not a file"));
        }
        let mut pos = offset as u64;
        let end = (pos + u64::from(size)).min(n.size);
        let mut result = Vec::with_capacity(size as usize);
        while pos < end {
            let start = (pos % BLOCK) as usize;
            let take = ((end - pos) as usize).min(CHUNK - start);
            let mut bytes = n.block(&self.objects, pos / BLOCK)?;
            bytes.resize(start + take, 0);
            result.extend_from_slice(&bytes[start..]);
            pos += take as u64;
        }
        Ok(result)
    }

    fn write_at(&mut self, ino: u64, offset: i64, data: &[u8]) -> Result<()> {
        if offset < 0 || data.len() > CHUNK || offset.checked_add(data.len() as i64).is_none() {
            return Err(Error::new(libc::EINVAL, "invalid write range"));
        }
        if self.tree.node(ino)?.dir {
            return Err(Error::new(libc::EISDIR, "not a file"));
        }
        let mut next = self.tree.clone();
        let n = next.nodes.get_mut(&ino).unwrap();
        if data.is_empty() {
            return Ok(());
        }
        let mut done = 0;
        while done < data.len() {
            let pos = offset as u64 + done as u64;
            let start = (pos % BLOCK) as usize;
            let take = (data.len() - done).min(CHUNK - start);
            let mut bytes = if take == CHUNK {
                vec![]
            } else {
                n.block(&self.objects, pos / BLOCK)?
            };
            bytes.resize(bytes.len().max(start + take), 0);
            bytes[start..start + take].copy_from_slice(&data[done..done + take]);
            let hash = self.objects.upload_chunk(bytes)?;
            n.chunks.insert(pos / BLOCK, hash);
            done += take;
        }
        n.size = n.size.max(offset as u64 + done as u64);
        n.mtime = now_ns();
        n.ctime = n.mtime;
        self.commit_tree(next)
    }
}

fn complete(result: Result<()>, reply: ReplyEmpty) {
    match result {
        Ok(()) => reply.ok(),
        Err(e) => reply.error(e.code),
    }
}

impl Filesystem for Worker {
    fn init(
        &mut self,
        _: &Request<'_>,
        cfg: &mut fuser::KernelConfig,
    ) -> std::result::Result<(), i32> {
        cfg.set_max_write(CHUNK as u32).map_err(|_| libc::EINVAL)?;
        Ok(())
    }
    fn getattr(&mut self, _: &Request<'_>, ino: u64, reply: ReplyAttr) {
        match self.tree.node(ino) {
            Ok(n) => reply.attr(&TTL, &n.attr(ino)),
            Err(e) => reply.error(e.code),
        }
    }
    fn lookup(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        match self.find_inode(parent, name) {
            Ok(ino) => reply.entry(&TTL, &self.tree.nodes[&ino].attr(ino), 0),
            Err(e) => reply.error(e.code),
        }
    }
    fn mkdir(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        mask: u32,
        reply: ReplyEntry,
    ) {
        match self.add_node(parent, name, true, req.uid(), req.gid(), mode & !mask) {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(e) => reply.error(e.code),
        }
    }
    fn create(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        mask: u32,
        _: i32,
        reply: ReplyCreate,
    ) {
        match self.add_node(parent, name, false, req.uid(), req.gid(), mode & !mask) {
            Ok(attr) => {
                self.open_files.insert(attr.ino, 1);
                reply.created(&TTL, &attr, 0, attr.ino, DIRECT_IO)
            }
            Err(e) => reply.error(e.code),
        }
    }
    fn open(&mut self, _: &Request<'_>, ino: u64, _: i32, reply: ReplyOpen) {
        match self.tree.node(ino) {
            Ok(n) if n.dir => reply.error(libc::EISDIR),
            Ok(_) => {
                *self.open_files.entry(ino).or_default() += 1;
                reply.opened(ino, DIRECT_IO)
            }
            Err(e) => reply.error(e.code),
        }
    }
    fn release(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        _: i32,
        _: Option<u64>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        if let Some(count) = self.open_files.get_mut(&ino) {
            *count -= 1;
            if *count == 0 {
                self.open_files.remove(&ino);
            }
        }
        reply.ok()
    }
    fn rename(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        dest: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        complete(self.move_node(parent, name, dest, newname, flags), reply)
    }
    fn unlink(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        complete(self.remove_node(parent, name, false), reply)
    }
    fn rmdir(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        complete(self.remove_node(parent, name, true), reply)
    }
    fn read(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        size: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyData,
    ) {
        match self.read_at(ino, offset, size) {
            Ok(bytes) => reply.data(&bytes),
            Err(e) => reply.error(e.code),
        }
    }
    fn write(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        data: &[u8],
        _: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyWrite,
    ) {
        match self.write_at(ino, offset, data) {
            Ok(()) => reply.written(data.len() as u32),
            Err(e) => reply.error(e.code),
        }
    }
    fn readdir(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let parent = match self.tree.directory(ino) {
            Ok(n) => n.parent,
            Err(e) => return reply.error(e.code),
        };
        if offset < 0 {
            return reply.error(libc::EINVAL);
        }
        if (offset < 1 && reply.add(ino, 1, FileType::Directory, "."))
            || (offset < 2 && reply.add(parent, 2, FileType::Directory, ".."))
        {
            return reply.ok();
        }
        // Stable cookies survive deletion and never require a snapshot per open directory.
        for (&child, n) in &self.tree.nodes {
            let cookie = child as i64 + 2;
            if child != 1 && n.parent == ino && cookie > offset {
                let Ok(name) = hex::decode(&n.name) else {
                    return reply.error(libc::EIO);
                };
                if reply.add(child, cookie, n.attr(child).kind, OsStr::from_bytes(&name)) {
                    break;
                }
            }
        }
        reply.ok()
    }
    fn setattr(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _: Option<SystemTime>,
        _: Option<u64>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<u32>,
        reply: ReplyAttr,
    ) {
        let mut next = self.tree.clone();
        let Some(n) = next.nodes.get_mut(&ino) else {
            return reply.error(libc::ENOENT);
        };
        if let Some(len) = size {
            if let Err(e) = n.resize(&self.objects, len) {
                return reply.error(e.code);
            }
        }
        if let Some(m) = mode {
            n.mode = (m & 0o777) as u16;
        }
        if let Some(u) = uid {
            n.uid = u;
        }
        if let Some(g) = gid {
            n.gid = g;
        }
        if let Some(t) = mtime {
            n.mtime = match t {
                TimeOrNow::Now => now_ns(),
                TimeOrNow::SpecificTime(t) => t
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
                    .min(u64::MAX as u128) as u64,
            };
        }
        n.ctime = now_ns();
        let attr = n.attr(ino);
        match self.commit_tree(next) {
            Ok(()) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e.code),
        }
    }
    fn fsync(&mut self, _: &Request<'_>, _: u64, _: u64, _: bool, reply: ReplyEmpty) {
        complete(self.objects.writable(), reply)
    }
    fn fsyncdir(&mut self, _: &Request<'_>, _: u64, _: u64, _: bool, reply: ReplyEmpty) {
        complete(self.objects.writable(), reply)
    }
    fn flush(&mut self, _: &Request<'_>, _: u64, _: u64, _: u64, reply: ReplyEmpty) {
        complete(self.objects.writable(), reply)
    }
}

fn worker_main(args: &[String]) -> Result<()> {
    let usage = "dtfs-worker init CONFIG | check CONFIG | mount CONFIG DIRECTORY";
    if matches!(args,[a] if a=="--help") {
        println!("{usage}");
        return Ok(());
    }
    match args {
        [action, cfg] if action == "init" => {
            let w = Worker::initialize(Path::new(cfg))?;
            println!("initialized generation={}", w.tree.generation);
        }
        [action, cfg] if action == "check" => {
            let w = Worker::restore(Path::new(cfg))?;
            let mut chunks = 0;
            for n in w.tree.nodes.values() {
                for (&index, digest) in &n.chunks {
                    let bytes = w.objects.download_chunk(digest)?;
                    if index * BLOCK + bytes.len() as u64 > n.size {
                        return Err(Error::new(libc::EIO, "chunk beyond EOF"));
                    }
                    chunks += 1;
                }
            }
            println!(
                "verified generation={} entries={} chunks={}",
                w.tree.generation,
                w.tree.nodes.len(),
                chunks
            );
        }
        [action, cfg, path] if action == "mount" => {
            if !Path::new(path).is_dir() || std::fs::read_dir(path)?.next().is_some() {
                return Err(Error::new(libc::ENOTEMPTY, "use an empty mount directory"));
            }
            let w = Worker::restore(Path::new(cfg))?;
            eprintln!("dtfs-worker generation={}", w.tree.generation);
            fuser::mount2(
                w,
                path,
                &[
                    MountOption::FSName("dtfs-worker".into()),
                    MountOption::DefaultPermissions,
                    MountOption::NoDev,
                    MountOption::NoSuid,
                    MountOption::NoAtime,
                ],
            )?;
        }
        _ => return Err(Error::new(libc::EINVAL, usage)),
    }
    Ok(())
}

fn main() {
    if let Err(e) = worker_main(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("dtfs-worker: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn workspace_cold_restart_and_conflict() {
        // Exercise the operations forwarded by the FUSE adapter without a
        // privileged mount. Real kernel callbacks are covered by mount tests.
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#init
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#lookup
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#getattr
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#mkdir
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#create
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#open
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#release
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#rename
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#unlink
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#rmdir
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#read
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#write
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#readdir
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#setattr
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#fsync
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#fsyncdir
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#flush
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#complete
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#main
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#fresh
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#attr
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#checked_name
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#block
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#resize
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#node
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#directory
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#child
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#touch_parent
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#validate_tree
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#removable
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#write_at
        // fast-covers: crates/fuse/src/bin/dtfs-worker.rs#read_at
        use std::{
            fs::{self, OpenOptions},
            io::{BufRead, BufReader, Write},
            net::{TcpListener, TcpStream},
            os::unix::fs::OpenOptionsExt,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut objects = BTreeMap::<String, Vec<u8>>::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut input = BufReader::new(&mut stream);
                let mut h = String::new();
                if input.read_line(&mut h).unwrap() == 0 {
                    break;
                }
                while !h.ends_with("\r\n\r\n") {
                    assert_ne!(input.read_line(&mut h).unwrap(), 0);
                }
                let key = h.split_whitespace().nth(1).unwrap().to_string();
                let headers = h
                    .lines()
                    .filter_map(|l| l.split_once(": "))
                    .map(|(k, v)| (k.to_ascii_lowercase(), v))
                    .collect::<BTreeMap<_, _>>();
                let etag = |data: &Vec<u8>| format!("\"{}\"", sha256_hex(data));
                let mut response = vec![];
                let code = if h.starts_with("GET ") {
                    if let Some(bytes) = objects.get(&key) {
                        response = bytes.clone();
                        200
                    } else {
                        404
                    }
                } else {
                    let mut data = vec![0; headers["content-length"].parse().unwrap()];
                    input.read_exact(&mut data).unwrap();
                    if key.contains("/chunks/") && data == b"reject" {
                        403
                    } else if (headers.contains_key("if-none-match") && objects.contains_key(&key))
                        || headers
                            .get("if-match")
                            .is_some_and(|&v| objects.get(&key).map(etag).as_deref() != Some(v))
                    {
                        412
                    } else {
                        objects.insert(key.clone(), data);
                        200
                    }
                };
                let tag = objects.get(&key).map(etag).unwrap_or_default();
                write!(stream,"HTTP/1.1 {code} Response\r\nConnection: close\r\nETag: {tag}\r\nContent-Length: {}\r\n\r\n",response.len()).unwrap();
                stream.write_all(&response).unwrap();
            }
        });
        let tmp = std::env::temp_dir().join(format!("worker-{}-{}", std::process::id(), now_ns()));
        fs::create_dir(&tmp).unwrap();
        let path = tmp.join("config");
        let keys = tmp.join("keys");
        for (file, json) in [
            (
                &keys,
                serde_json::json!({"access_key":"fixture","secret_key":"fixture"}),
            ),
            (
                &path,
                serde_json::json!({"endpoint":format!("http://{addr}"),"allow_http":true,
                "bucket":"sample","region":"region","credentials_file":keys,"prefix":"p","timeout_secs":2}),
            ),
        ] {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(file)
                .unwrap();
            write!(f, "{json}").unwrap();
        }
        let mut active = Worker::initialize(&path).unwrap();
        assert!(Worker::initialize(&path).is_err());
        let mut stale = Worker::restore(&path).unwrap();
        let dir = active
            .add_node(1, OsStr::new("dir"), true, 3, 4, 0o700)
            .unwrap()
            .ino;
        let file = active
            .add_node(dir, OsStr::new("file"), false, 3, 4, 0o640)
            .unwrap()
            .ino;
        active.write_at(file, BLOCK as i64 - 1, b"abcd").unwrap();
        active
            .move_node(dir, OsStr::new("file"), 1, OsStr::new("moved"), 0)
            .unwrap();
        let generation = active.tree.generation;
        // First block uploaded, second block rejected. HEAD must stay unchanged.
        assert_eq!(
            active
                .write_at(file, BLOCK as i64 - 1, b"xreject")
                .unwrap_err()
                .code,
            libc::EACCES
        );
        assert_eq!(active.tree.generation, generation);
        drop(active);
        assert_eq!(
            stale
                .add_node(1, OsStr::new("lost"), true, 3, 4, 0o700)
                .unwrap_err()
                .code,
            libc::ESTALE
        );
        assert!(stale.objects.writable().is_err());
        let mut cold = Worker::restore(&path).unwrap();
        assert_eq!(cold.tree.generation, generation);
        assert_eq!(cold.find_inode(1, OsStr::new("moved")).unwrap(), file);
        let attr = cold.tree.node(file).unwrap().attr(file);
        assert_eq!((attr.perm, attr.uid, attr.gid), (0o640, 3, 4));
        assert_eq!(cold.read_at(file, BLOCK as i64 - 2, 8).unwrap(), b"\0abcd");
        let mut next = cold.tree.clone();
        let n = next.nodes.get_mut(&file).unwrap();
        n.resize(&cold.objects, BLOCK + 1).unwrap();
        n.resize(&cold.objects, BLOCK + 3).unwrap();
        cold.commit_tree(next).unwrap();
        assert_eq!(cold.read_at(file, BLOCK as i64 - 1, 4).unwrap(), b"ab\0\0");
        worker_main(&["check".into(), path.to_str().unwrap().into()]).unwrap();
        cold.open_files.insert(file, 1);
        assert_eq!(
            cold.remove_node(1, OsStr::new("moved"), false)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        cold.open_files.clear();
        cold.remove_node(1, OsStr::new("moved"), false).unwrap();
        cold.remove_node(1, OsStr::new("dir"), true).unwrap();
        assert_eq!(Worker::restore(&path).unwrap().tree.nodes.len(), 1);
        drop(TcpStream::connect(addr).unwrap());
        server.join().unwrap();
        fs::remove_dir_all(tmp).unwrap();
    }
}
