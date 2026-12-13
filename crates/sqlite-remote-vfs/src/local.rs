//! Local copy of the database: a file natively, IndexedDB in a browser. It serves reads without a network round trip.
//!
//! The server is authoritative. Blocks are written to the local copy only after the server has acknowledged the
//! commit, so a missing, stale or damaged copy causes extra fetches but never data loss.
//!
//! The local copy may have gaps. Each block it holds has the content of the copy's version. A missing block is
//! fetched from the server and then written to the copy. Two rules keep the copy consistent:
//!
//! - **Reads and writes go through one queue.** A read never overtakes an earlier write. A block evicted from memory
//!   right after a commit is therefore read back with its committed content.
//! - **A failed write clears the copy.** Otherwise a later write could set the head to a newer version while the
//!   blocks of the failed write still have old content. If clearing fails too, the copy is never read again.

use crate::transport::AcrossThreads;

/// Metadata record of a local copy: its scope, the database, page size, page count and the version of the blocks it
/// holds. It is written atomically together with its blocks, so it always matches them.
///
/// A copy is used only for the open database with the same scope, name, data_id and page size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    /// The scope the copy was written under, see [`Scope`].
    pub scope: String,
    /// Name of the database.
    pub db_id: String,
    /// The database's `data_id` from the server, empty from a server that sends none.
    pub data_id: Vec<u8>,
    pub page_size: u32,
    pub page_count: u64,
    pub version: u64,
}

/// Where a client keeps the caches of its databases: under the cache scope the server sent at login, or with a server
/// that sends none, under the client's subject. A scope from the server stays the same when a new key takes over the
/// databases, so their caches stay usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Scope {
    name: String,
    from_server: bool,
}

impl Scope {
    pub fn new(cache_scope: Option<&[u8]>, subject: String) -> Self {
        use base64::Engine as _;
        match cache_scope {
            Some(scope) => Scope {
                name: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(scope),
                from_server: true,
            },
            None => Scope {
                name: subject,
                from_server: false,
            },
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Name of the cache of database `db_id` in a browser: an IndexedDB database
    /// `sqlite-remote-vfs-cache/<scope>/<name>`, or with a server that sends no scope
    /// `sqlite-remote-vfs-cache-<subject>/<name>`, as before.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub fn cache_name(&self, db_id: &str) -> String {
        if self.from_server {
            format!("{BROWSER_CACHE_PREFIX}/{}/{db_id}", self.name)
        } else {
            format!("{BROWSER_CACHE_PREFIX}-{}/{db_id}", self.name)
        }
    }
}

/// Start of the names of the caches in a browser.
const BROWSER_CACHE_PREFIX: &str = "sqlite-remote-vfs-cache";

/// Start of the names of the caches in a browser under a namespace the caller chose. It does not begin with
/// `sqlite-remote-vfs-cache`, so that these caches are never taken for one named after a scope or a subject: the
/// VFS deletes those named after a subject once the server sends a scope.
const NAMESPACE_CACHE_PREFIX: &str = "sqlite-remote-vfs-copy";

/// Name of the cache of database `db_id` in a browser under `namespace`: an IndexedDB database
/// `sqlite-remote-vfs-copy/<namespace>/<db_id>`. With an empty `db_id`, the start of the names of all caches under the
/// namespace.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn namespace_cache_name(namespace: &str, db_id: &str) -> String {
    format!("{NAMESPACE_CACHE_PREFIX}/{namespace}/{db_id}")
}

/// Storage backend of a local copy. Errors are not fatal: the caller disables the copy and uses the server.
pub(crate) trait LocalStore: AcrossThreads {
    /// Returns the head, or `None` if there is no copy or it is not trusted, e.g. after an interrupted write.
    fn head(&mut self) -> Result<Option<Head>, String>;

    /// Returns the blocks from `first` on, at most `count`, up to the first missing block. An empty result means that
    /// block `first` is missing.
    fn read(&mut self, first: u64, count: u64) -> Result<Vec<Vec<u8>>, String>;

    /// Writes blocks and the new head. A crash during the write leaves the copy in its previous state or marked as
    /// untrusted. It never leaves a mix of old and new blocks under a head that looks valid.
    fn write(&mut self, head: &Head, blocks: &[(u64, &[u8])]) -> Result<(), String>;

    /// Removes the given blocks and sets the new head. All other blocks stay.
    ///
    /// Used to catch up a stale copy: the server's change log lists the blocks modified since the copy's version, and
    /// all other blocks are unchanged in the new version. A crash behaves as for [`LocalStore::write`].
    fn forget(&mut self, head: &Head, blocks: &[u64]) -> Result<(), String>;

    /// Deletes the local copy.
    fn clear(&mut self) -> Result<(), String>;

    /// Switches to the copy named `name` (see [`Scope::cache_name`]), for a store that keeps one copy per database. A
    /// store with a single copy ignores it.
    fn select(&mut self, _name: &str) -> Result<(), String> {
        Ok(())
    }

    /// Waits until all writes are stored. In a browser the connection worker confirms writes before it stores them.
    #[cfg(target_arch = "wasm32")]
    fn flush(&mut self) -> Result<(), String>;
}

/// Largest number of bytes read from a local copy at once. In a browser the blocks pass through the bridge buffer of
/// 2 MiB; a read that does not fit it would be cut off and treated as a gap.
const MAX_READ_BYTES: u64 = 1 << 20;

/// Number of blocks of `page_size` bytes read from a local copy at once.
pub(crate) fn blocks_per_read(page_size: usize) -> u64 {
    (MAX_READ_BYTES / page_size.max(1) as u64).max(1)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use background::Background;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use file::FileStore;

/// State of the local copy during a session.
pub(crate) enum LocalCopy {
    /// No local copy, or it was disabled after an error.
    None,
    /// Before the first write. While the database is opened, the copy is read directly to decide whether it is
    /// usable.
    Ready(Box<dyn LocalStore>),
    /// After the first write, natively. Writes go to a background thread without blocking. Reads are queued behind
    /// them.
    #[cfg(not(target_arch = "wasm32"))]
    Writing(Background),
}

impl LocalCopy {
    pub fn is_none(&self) -> bool {
        matches!(self, LocalCopy::None)
    }

    /// Catches up the local copy: removes the given blocks and sets the head to the new version. Only possible before
    /// the first write, i.e. while the database is opened.
    pub fn catch_up(&mut self, head: &Head, blocks: &[u64]) -> Result<(), String> {
        match self {
            LocalCopy::Ready(store) => store.forget(head, blocks),
            _ => Err("a local copy can only be caught up before the first write".into()),
        }
    }

    /// Returns the blocks from `first` on, at most `count`, up to the first missing block. Reads are queued behind
    /// pending writes, so the result reflects every block written before.
    pub fn read(&mut self, first: u64, count: u64) -> Result<Vec<Vec<u8>>, String> {
        match self {
            LocalCopy::None => Ok(Vec::new()),
            LocalCopy::Ready(store) => store.read(first, count),
            #[cfg(not(target_arch = "wasm32"))]
            LocalCopy::Writing(writer) => writer.read(first, count),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod background {
    use std::sync::mpsc::{Sender, channel};
    use std::thread::JoinHandle;

    use super::{Head, LocalStore};

    /// A request to the background thread. Reads use the same channel as writes so that they cannot overtake them. A
    /// block read right after a commit must have its committed content.
    enum Job {
        Write(Head, Vec<(u64, Vec<u8>)>),
        Read(u64, u64, Sender<Result<Vec<Vec<u8>>, String>>),
    }

    /// Writes the local copy on a background thread.
    ///
    /// The server has already acknowledged every block written here, so commits do not wait for the disk. A disk
    /// write takes milliseconds, which would otherwise be added to every commit.
    pub(crate) struct Background {
        work: Option<Sender<Job>>,
        thread: Option<JoinHandle<u64>>,
        /// Number of failed writes. Shared with the thread, because it reports failures after the commit that
        /// caused them has returned.
        pub failures: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl Background {
        pub fn start(mut store: Box<dyn LocalStore>) -> Background {
            let (work, jobs) = channel::<Job>();
            let failures = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let counter = std::sync::Arc::clone(&failures);
            let thread = std::thread::Builder::new()
                .name("sqlite-remote-vfs-copy".into())
                .spawn(move || {
                    let mut written = 0;
                    // Set if clearing the copy after a failed write also failed. Reads then fail, because the copy
                    // could hold blocks older than its head claims.
                    let mut given_up = false;
                    for job in jobs {
                        match job {
                            Job::Write(head, blocks) => {
                                if given_up {
                                    continue;
                                }
                                let borrowed: Vec<(u64, &[u8])> =
                                    blocks.iter().map(|(index, data)| (*index, data.as_slice())).collect();
                                match store.write(&head, &borrowed) {
                                    Ok(()) => written += 1,
                                    Err(_) => {
                                        // The server has every block, so nothing is lost. Clear the copy; the
                                        // next open loads from the server.
                                        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        given_up = store.clear().is_err();
                                    }
                                }
                            }
                            Job::Read(first, count, reply) => {
                                let answer = if given_up {
                                    Err("local copy disabled after a failed write".to_string())
                                } else {
                                    store.read(first, count)
                                };
                                let _ = reply.send(answer);
                            }
                        }
                    }
                    written
                })
                .ok();
            Background {
                work: Some(work),
                thread,
                failures,
            }
        }

        /// Queues blocks for writing. Returns false if the thread has stopped. The caller then disables the copy.
        pub fn write(&mut self, head: Head, blocks: Vec<(u64, Vec<u8>)>) -> bool {
            match &self.work {
                Some(work) => work.send(Job::Write(head, blocks)).is_ok(),
                None => false,
            }
        }

        /// Reads after all previously queued writes have completed. This ensures that a block evicted right after a
        /// commit is read back with its committed content.
        pub fn read(&mut self, first: u64, count: u64) -> Result<Vec<Vec<u8>>, String> {
            let gone = || "local copy thread has stopped".to_string();
            let work = self.work.as_ref().ok_or_else(gone)?;
            let (reply, answer) = channel();
            work.send(Job::Read(first, count, reply)).map_err(|_| gone())?;
            answer.recv().map_err(|_| gone())?
        }
    }

    impl Drop for Background {
        /// Waits for queued writes to finish, so that the copy is up to date after the database is closed.
        fn drop(&mut self) {
            self.work = None;
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod file {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};

    use super::{Head, LocalStore};
    use crate::pages::{MAX_PAGE_COUNT, MAX_PAGE_SIZE};

    const MAGIC: &[u8; 8] = b"rvfslcl3";
    /// Size of the header at the start of the file. Blocks start at this offset.
    const HEADER_BYTES: u64 = 4096;
    const CLEAN: u8 = 0;
    const WRITING: u8 = 1;

    /// Local copy in a single file: the header, block `i` at offset `HEADER_BYTES + i * page_size`, and after the last
    /// block a bitmap with one bit per block that marks which blocks are present. Without the bitmap, a block that
    /// was never written would read as zeroes and look like valid data.
    pub(crate) struct FileStore {
        path: PathBuf,
        file: Option<File>,
    }

    /// Bitmap of the blocks present in the copy, one bit per block.
    struct Present(Vec<u8>);

    impl Present {
        fn empty(page_count: u64) -> Present {
            Present(vec![0u8; page_count.div_ceil(8) as usize])
        }

        fn has(&self, index: u64) -> bool {
            let byte = (index / 8) as usize;
            byte < self.0.len() && self.0[byte] & (1 << (index % 8)) != 0
        }

        fn set(&mut self, index: u64) {
            let byte = (index / 8) as usize;
            if byte < self.0.len() {
                self.0[byte] |= 1 << (index % 8);
            }
        }

        fn clear(&mut self, index: u64) {
            let byte = (index / 8) as usize;
            if byte < self.0.len() {
                self.0[byte] &= !(1 << (index % 8));
            }
        }

        /// Returns the bitmap for a different page count. Bits for blocks beyond the new end are cleared.
        fn resized(&self, page_count: u64) -> Present {
            let mut next = Present::empty(page_count);
            let keep = next.0.len().min(self.0.len());
            next.0[..keep].copy_from_slice(&self.0[..keep]);
            // The last byte kept may still hold bits for blocks beyond the new end.
            for index in page_count..page_count.next_multiple_of(8) {
                next.clear(index);
            }
            next
        }
    }

    impl FileStore {
        pub fn new(path: impl AsRef<Path>) -> FileStore {
            FileStore {
                path: path.as_ref().to_path_buf(),
                file: None,
            }
        }

        fn open(&mut self) -> Result<&mut File, String> {
            if self.file.is_none() {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&self.path)
                    .map_err(|err| format!("{}: {err}", self.path.display()))?;
                self.file = Some(file);
            }
            Ok(self.file.as_mut().expect("just opened"))
        }

        fn read_header(&mut self) -> Result<Option<(Head, u8)>, String> {
            let file = self.open()?;
            let length = file.metadata().map_err(text)?.len();
            if length < HEADER_BYTES {
                return Ok(None);
            }
            let mut bytes = vec![0u8; HEADER_BYTES as usize];
            file.seek(SeekFrom::Start(0)).map_err(text)?;
            file.read_exact(&mut bytes).map_err(text)?;
            Ok(decode(&bytes))
        }

        fn write_header(&mut self, head: &Head, state: u8) -> Result<(), String> {
            let bytes = encode(head, state);
            let file = self.open()?;
            file.seek(SeekFrom::Start(0)).map_err(text)?;
            file.write_all(&bytes).map_err(text)?;
            file.sync_data().map_err(text)
        }

        /// Offset of the bitmap, directly after the last block. When the database grows, the bitmap moves and the
        /// blocks stay in place.
        fn bits_at(head: &Head) -> u64 {
            HEADER_BYTES + head.page_count * head.page_size as u64
        }

        fn read_present(&mut self, head: &Head) -> Result<Present, String> {
            let length = head.page_count.div_ceil(8) as usize;
            let at = Self::bits_at(head);
            let file = self.open()?;
            if file.metadata().map_err(text)?.len() < at + length as u64 {
                return Ok(Present::empty(head.page_count));
            }
            let mut bytes = vec![0u8; length];
            file.seek(SeekFrom::Start(at)).map_err(text)?;
            file.read_exact(&mut bytes).map_err(text)?;
            Ok(Present(bytes))
        }
    }

    impl LocalStore for FileStore {
        fn head(&mut self) -> Result<Option<Head>, String> {
            // A header in the writing state means that a write was interrupted. The blocks may be partly old and
            // partly new, so the copy is not used.
            Ok(self
                .read_header()?
                .filter(|(_, state)| *state == CLEAN)
                .map(|(head, _)| head))
        }

        fn read(&mut self, first: u64, count: u64) -> Result<Vec<Vec<u8>>, String> {
            let Some((head, CLEAN)) = self.read_header()? else {
                return Ok(Vec::new());
            };
            let present = self.read_present(&head)?;
            let run = (first..(first + count).min(head.page_count))
                .take_while(|index| present.has(*index))
                .count();
            if run == 0 {
                return Ok(Vec::new());
            }
            let page_size = head.page_size as usize;
            let mut blocks = Vec::with_capacity(run);
            let file = self.open()?;
            file.seek(SeekFrom::Start(HEADER_BYTES + first * page_size as u64))
                .map_err(text)?;
            for _ in 0..run {
                let mut block = vec![0u8; page_size];
                file.read_exact(&mut block).map_err(text)?;
                blocks.push(block);
            }
            Ok(blocks)
        }

        fn write(&mut self, head: &Head, blocks: &[(u64, &[u8])]) -> Result<(), String> {
            // Mark the header as writing before changing any block. A crash before the final header write leaves
            // the copy marked as untrusted.
            let before = self.read_header()?.map(|(head, _)| head);
            let mut present = match &before {
                Some(before) => self.read_present(before)?.resized(head.page_count),
                None => Present::empty(head.page_count),
            };
            let stale = before.unwrap_or_else(|| Head {
                version: 0,
                ..head.clone()
            });
            self.write_header(&stale, WRITING)?;

            let page_size = head.page_size as u64;
            let file = self.open()?;
            for (index, data) in blocks {
                if *index >= head.page_count {
                    continue; // beyond the end of the database after this commit
                }
                file.seek(SeekFrom::Start(HEADER_BYTES + index * page_size))
                    .map_err(text)?;
                file.write_all(data).map_err(text)?;
                present.set(*index);
            }
            let at = Self::bits_at(head);
            file.seek(SeekFrom::Start(at)).map_err(text)?;
            file.write_all(&present.0).map_err(text)?;
            file.set_len(at + present.0.len() as u64).map_err(text)?;
            file.sync_data().map_err(text)?;

            self.write_header(head, CLEAN)
        }

        fn forget(&mut self, head: &Head, blocks: &[u64]) -> Result<(), String> {
            let Some(before) = self.read_header()?.map(|(head, _)| head) else {
                return Err("no local copy to catch up".into());
            };
            let mut present = self.read_present(&before)?.resized(head.page_count);
            for index in blocks {
                present.clear(*index);
            }
            // Same order as in `write`: mark the header as writing first, so that a crash leaves the copy untrusted.
            self.write_header(&before, WRITING)?;
            let at = Self::bits_at(head);
            let file = self.open()?;
            file.seek(SeekFrom::Start(at)).map_err(text)?;
            file.write_all(&present.0).map_err(text)?;
            file.set_len(at + present.0.len() as u64).map_err(text)?;
            file.sync_data().map_err(text)?;
            self.write_header(head, CLEAN)
        }

        fn clear(&mut self) -> Result<(), String> {
            self.file = None;
            match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(format!("{}: {err}", self.path.display())),
            }
        }
    }

    fn encode(head: &Head, state: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_BYTES as usize];
        bytes[0..8].copy_from_slice(MAGIC);
        bytes[8] = state;
        bytes[12..16].copy_from_slice(&head.page_size.to_le_bytes());
        bytes[16..24].copy_from_slice(&head.page_count.to_le_bytes());
        bytes[24..32].copy_from_slice(&head.version.to_le_bytes());
        let mut start = 38;
        for (at, field) in [
            (32, head.scope.as_bytes()),
            (34, head.db_id.as_bytes()),
            (36, head.data_id.as_slice()),
        ] {
            bytes[at..at + 2].copy_from_slice(&(field.len() as u16).to_le_bytes());
            bytes[start..start + field.len()].copy_from_slice(field);
            start += field.len();
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<(Head, u8)> {
        if &bytes[0..8] != MAGIC {
            return None;
        }
        let state = bytes[8];
        let page_size = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
        let page_count = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        // The header has no checksum. These two values size the bitmap and place the blocks, so a damaged header
        // with values SQLite never produces is not trusted. The page size is only bounded: the open database's
        // page size, checked when the copy is used, decides whether the copy fits.
        if page_size == 0 || page_size > MAX_PAGE_SIZE || page_count > MAX_PAGE_COUNT {
            return None;
        }
        let version = u64::from_le_bytes(bytes[24..32].try_into().ok()?);
        let length = |at: usize| Some(u16::from_le_bytes(bytes[at..at + 2].try_into().ok()?) as usize);
        let (scope_len, db_id_len, data_id_len) = (length(32)?, length(34)?, length(36)?);
        let start = 38;
        let scope = String::from_utf8(bytes.get(start..start + scope_len)?.to_vec()).ok()?;
        let start = start + scope_len;
        let db_id = String::from_utf8(bytes.get(start..start + db_id_len)?.to_vec()).ok()?;
        let start = start + db_id_len;
        let data_id = bytes.get(start..start + data_id_len)?.to_vec();
        Some((
            Head {
                scope,
                db_id,
                data_id,
                page_size,
                page_count,
                version,
            },
            state,
        ))
    }

    fn text(err: std::io::Error) -> String {
        err.to_string()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn head(version: u64, page_count: u64) -> Head {
        Head {
            scope: "alice".into(),
            db_id: "db".into(),
            data_id: vec![0xdd; 16],
            page_size: 8,
            page_count,
            version,
        }
    }

    fn store(name: &str) -> (FileStore, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("sqlite-remote-vfs-local-{name}-{}.copy", std::process::id()));
        let _ = std::fs::remove_file(&path);
        (FileStore::new(&path), path)
    }

    #[test]
    fn new_store_is_empty() {
        let (mut store, path) = store("fresh");
        assert_eq!(store.head().unwrap(), None);
        assert!(store.read(0, 1).unwrap().is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn written_blocks_read_back() {
        let (mut store, path) = store("roundtrip");
        let first = vec![1u8; 8];
        let second = vec![2u8; 8];
        store
            .write(&head(1, 2), &[(0, &first), (1, &second)])
            .expect("write the copy");

        assert_eq!(store.head().unwrap(), Some(head(1, 2)));
        assert_eq!(store.read(0, 2).unwrap(), vec![first, second]);
        assert!(store.read(2, 1).unwrap().is_empty(), "beyond the end of the file");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unwritten_block_is_missing_not_zero() {
        let (mut store, path) = store("gap");
        // Write blocks 0 and 2 of a three-block database. Block 1 is missing.
        store
            .write(&head(1, 3), &[(0, &[1u8; 8]), (2, &[3u8; 8])])
            .expect("write the copy");

        assert_eq!(
            store.read(0, 3).unwrap(),
            vec![vec![1u8; 8]],
            "the read stops at the missing block"
        );
        assert!(
            store.read(1, 1).unwrap().is_empty(),
            "the missing block returns nothing"
        );
        assert_eq!(store.read(2, 1).unwrap(), vec![vec![3u8; 8]], "the block after the gap");

        // After block 1 is written, all three blocks are read.
        store.write(&head(1, 3), &[(1, &[2u8; 8])]).unwrap();
        assert_eq!(
            store.read(0, 3).unwrap(),
            vec![vec![1u8; 8], vec![2u8; 8], vec![3u8; 8]]
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn newer_version_replaces_block() {
        let (mut store, path) = store("replace");
        store.write(&head(1, 1), &[(0, &[1u8; 8])]).unwrap();
        store.write(&head(2, 1), &[(0, &[9u8; 8])]).unwrap();

        assert_eq!(store.head().unwrap().unwrap().version, 2);
        assert_eq!(store.read(0, 1).unwrap(), vec![vec![9u8; 8]]);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn shrinking_drops_blocks_past_end() {
        let (mut store, path) = store("truncate");
        store.write(&head(1, 2), &[(0, &[1u8; 8]), (1, &[2u8; 8])]).unwrap();
        store.write(&head(2, 1), &[(0, &[3u8; 8])]).unwrap();

        assert!(store.read(1, 1).unwrap().is_empty());
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            4096 + 8 + 1,
            "the file is the header, one block and one bitmap byte"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn growing_keeps_existing_blocks() {
        let (mut store, path) = store("grow");
        store.write(&head(1, 1), &[(0, &[1u8; 8])]).unwrap();
        // With one block, the bitmap is at the offset where block 1 is written now.
        store.write(&head(2, 2), &[(1, &[2u8; 8])]).unwrap();

        assert_eq!(store.read(0, 2).unwrap(), vec![vec![1u8; 8], vec![2u8; 8]]);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn copy_interrupted_mid_write_is_untrusted() {
        let (mut store, path) = store("interrupted");
        store.write(&head(1, 1), &[(0, &[1u8; 8])]).unwrap();

        // Simulate a crash during a write: set the header state to writing.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[8] = 1; // the writing state, see `encode`
        std::fs::write(&path, &bytes).unwrap();

        let mut store = FileStore::new(&path);
        assert_eq!(
            store.head().unwrap(),
            None,
            "a head in the writing state is not trusted"
        );
        assert!(store.read(0, 1).unwrap().is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn damaged_header_is_untrusted() {
        let (mut store, path) = store("damaged");
        store.write(&head(1, 1), &[(0, &[1u8; 8])]).unwrap();
        let written = std::fs::read(&path).unwrap();

        // A page count beyond SQLite's limit would size the bitmap, see `decode`.
        let mut bytes = written.clone();
        bytes[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(FileStore::new(&path).head().unwrap(), None, "page count");

        // A page size of zero, or one SQLite never produces.
        for page_size in [0u32, 1 << 17] {
            let mut bytes = written.clone();
            bytes[12..16].copy_from_slice(&page_size.to_le_bytes());
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(FileStore::new(&path).head().unwrap(), None, "page size {page_size}");
        }

        std::fs::write(&path, &written).unwrap();
        assert_eq!(
            FileStore::new(&path).head().unwrap(),
            Some(head(1, 1)),
            "the undamaged header"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn caches_lie_under_the_servers_scope_or_the_subject() {
        let scope = Scope::new(Some(&[0xfb, 0xff]), "subject".into());
        assert_eq!(scope.name(), "-_8");
        assert_eq!(scope.cache_name("db"), "sqlite-remote-vfs-cache/-_8/db");
        let scope = Scope::new(None, "subject".into());
        assert_eq!(scope.name(), "subject");
        assert_eq!(
            scope.cache_name("db"),
            "sqlite-remote-vfs-cache-subject/db",
            "as before"
        );
    }

    #[test]
    fn caches_under_a_namespace_have_names_of_their_own() {
        assert_eq!(namespace_cache_name("home", "db"), "sqlite-remote-vfs-copy/home/db");
        assert_eq!(namespace_cache_name("home", ""), "sqlite-remote-vfs-copy/home/");
        assert!(!namespace_cache_name("home", "db").starts_with(BROWSER_CACHE_PREFIX));
        for scope in [
            Scope::new(Some(&[0xfb, 0xff]), "s".into()),
            Scope::new(None, "s".into()),
        ] {
            assert!(!scope.cache_name("db").starts_with(NAMESPACE_CACHE_PREFIX));
        }
    }

    #[test]
    fn foreign_file_is_not_a_copy() {
        let (mut store, path) = store("foreign");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        assert_eq!(store.head().unwrap(), None);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn clear_deletes_file() {
        let (mut store, path) = store("clear");
        store.write(&head(1, 1), &[(0, &[1u8; 8])]).unwrap();
        store.clear().unwrap();

        assert!(!path.exists());
        assert_eq!(store.head().unwrap(), None);
        store.clear().expect("clearing an already deleted copy succeeds");
    }

    #[test]
    fn read_waits_for_queued_writes() {
        // A block evicted from memory right after a commit must be read back with its committed content. Writes are
        // not awaited, so only the queue order guarantees this.
        let (store, path) = store("ordered");
        let mut writer = Background::start(Box::new(store));
        for version in 1..20u64 {
            writer.write(head(version, 1), vec![(0, vec![version as u8; 8])]);
        }
        assert_eq!(
            writer.read(0, 1).expect("read the copy"),
            vec![vec![19u8; 8]],
            "the read returns the last queued write"
        );
        drop(writer);
        let _ = std::fs::remove_file(path);
    }
}
