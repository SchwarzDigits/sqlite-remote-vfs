//! A database on the server: the lease, the version and the local copy. The blocks in memory are in [`Pages`], which
//! loads missing blocks through [`Fetch`].

use std::time::Duration;

use sqlite_remote_protocol::v1::{self as pb, client_frame, server_frame};

use crate::Stats;
use crate::client::{Client, ClientError};
use crate::local::{Head, LocalCopy, LocalStore, Scope};
use crate::pages::{MAX_PAGE_COUNT, Pages, Source, valid_page_size};
use crate::platform::Moment;

const COMMIT_ID_BYTES: usize = 16;
// Bytes reserved in a Commit frame for the fields around the blocks, and per block for its index, tag and length.
const COMMIT_FRAME_OVERHEAD: usize = 256;
const COMMIT_BLOCK_OVERHEAD: usize = 16;
const RECONNECT_PAUSE: Duration = Duration::from_millis(200);
/// Longest `data_id` the client accepts from the server, as the protocol allows. It is stored in the local copy's head.
const MAX_DATA_ID_BYTES: usize = 64;
/// Maximum number of block ranges in the single fetch request that catches up a local copy. It bounds the size of
/// that request. The server rejects requests with more ranges.
const MAX_CATCH_UP_RANGES: usize = 4096;

/// Reason why a database can no longer be used. It has to be closed and opened again, except after `Uncertain` on a
/// server, which [`Database::heal`] can undo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    /// Another instance has taken over the lease, or locally the lock.
    Fenced,
    /// The connection could not be restored in time, so the state on the server is unknown to this client. Locally:
    /// the connection worker did not answer in time.
    Uncertain(String),
    /// After reconnecting, the server is at a version this client does not expect, e.g. after a restore.
    Diverged(String),
    /// The server rejected a commit, or a fetch failed. Locally: IndexedDB failed.
    Refused(String),
    /// The server rejected the access token when the client reconnected. SQLite gets `SQLITE_AUTH` for a commit.
    Denied(String),
    /// The server refused a commit because it would exceed the bound of the client's key. Locally: the browser's
    /// storage quota is exhausted. SQLite gets `SQLITE_FULL`.
    Full(String),
    /// With [`Config::refuse_plaintext`](crate::Config::refuse_plaintext): page 1 carried an unencrypted SQLite
    /// header. Only that read or write is refused, with `SQLITE_PERM`; the database itself is not broken.
    Plaintext,
}

pub(crate) struct Database {
    pages: Pages,
    remote: Remote,
}

/// Server side of an open database.
struct Remote {
    db_id: String,
    /// The scope the local copy lies under, see [`Scope`]. Set when the database is loaded.
    scope: String,
    /// The database's `data_id` from the server, empty from a server that sends none. A local copy with another one
    /// belongs to another database.
    data_id: Vec<u8>,
    version: u64,
    lease_id: Vec<u8>,
    lease_epoch: u64,
    last_commit_id: Vec<u8>,
    /// commit_id of a commit whose outcome is unknown because the connection broke before it was acknowledged.
    pending_commit: Option<Vec<u8>>,
    /// Optional local copy. It is disabled for the rest of the session after its first error. Such errors are not
    /// reported to SQLite, because the server has all blocks.
    local: LocalCopy,
    broken: Option<Broken>,
    /// The client's login on which the database was opened or last resumed. See `Client::logins`.
    login: u64,
}

/// Loads missing blocks from the local copy or, if they are missing there, from the server.
struct Fetch<'a> {
    remote: &'a mut Remote,
    client: &'a mut Client,
}

/// How a database is opened.
pub(crate) struct OpenOptions {
    pub page_size: u32,
    pub create: bool,
    pub takeover: bool,
    pub blocks_per_fetch: Option<u64>,
    pub cap: Option<u64>,
}

impl Database {
    /// Opens the database on the server and takes its lease. [`Database::load`] then loads it; until then it is not
    /// usable.
    pub fn open(client: &mut Client, db_id: &str, options: OpenOptions) -> Result<Self, ClientError> {
        let answer = client.call(client_frame::Body::Open(pb::Open {
            db_id: db_id.into(),
            page_size: options.page_size,
            create_if_missing: options.create,
            takeover: options.takeover,
            resume: None,
        }))?;
        let server_frame::Body::Opened(opened) = answer else {
            return Err(ClientError::Protocol(format!("expected Opened, got {answer:?}")));
        };
        let opened = checked(opened, None)?;
        let pages = Pages::new(
            opened.page_size as usize,
            opened.page_count,
            options.blocks_per_fetch,
            options.cap,
        );
        let remote = Remote {
            db_id: db_id.into(),
            scope: String::new(),
            data_id: opened.data_id,
            version: opened.version,
            lease_id: opened.lease_id,
            lease_epoch: opened.lease_epoch,
            last_commit_id: opened.last_commit_id,
            pending_commit: None,
            local: LocalCopy::None,
            broken: None,
            login: client.logins(),
        };
        Ok(Database { pages, remote })
    }

    /// Loads the database opened with [`Database::open`]. With `Load::Preload`, loads all blocks: from the local copy
    /// if it is current and complete, otherwise from the server. The local copy is used only if it lies under `scope`
    /// and holds this database's name, data_id and page size; another one is cleared.
    ///
    /// Separate from `open` because the scope is known only once the login is answered, which may come with the
    /// answer to the open.
    pub fn load(
        &mut self,
        client: &mut Client,
        local: Option<Box<dyn LocalStore>>,
        scope: &Scope,
        stats: &mut Stats,
    ) -> Result<(), ClientError> {
        let remote = &mut self.remote;
        remote.scope = scope.name().to_string();
        remote.local = match local {
            Some(store) => LocalCopy::Ready(store),
            None => LocalCopy::None,
        };
        remote.fill(client, &mut self.pages, stats)
    }

    /// Whether the database broke because the server could not be reached, so that [`Database::heal`] may make it
    /// usable again.
    pub fn is_unreachable(&self) -> bool {
        matches!(self.remote.broken, Some(Broken::Uncertain(_)))
    }

    /// Makes a database usable again that broke because the server could not be reached. Reconnects, resumes the
    /// lease, finds out whether the pending commit was applied, and loads the blocks as of the server's current
    /// version, as when opening. The blocks in memory are discarded, including those of a commit that was not
    /// applied.
    ///
    /// SQLite has rolled back and dropped its page cache after the error that broke the database. With a journal on
    /// this VFS, it finds the journal of a failed commit at its next access and rolls that commit back also if the
    /// server had applied it. Its SQLite call then reports a failed commit consistently.
    ///
    /// Fails, and the database stays broken, if the server is still unreachable, the lease was taken over, the token
    /// is rejected, or the server is at a version that neither includes nor excludes exactly the pending commit.
    pub fn heal(&mut self, client: &mut Client, stats: &mut Stats) -> Result<(), Broken> {
        let remote = &mut self.remote;
        let opened = remote
            .resume(client, self.pages.page_size(), stats)
            .map_err(|err| remote.break_on(err))?;
        let applied = opened.version == remote.version + 1
            && remote.pending_commit.as_deref() == Some(opened.last_commit_id.as_slice());
        if opened.version != remote.version && !applied {
            return Err(remote.break_with(Broken::Diverged(format!(
                "server is at version {}, this client at {}",
                opened.version, remote.version
            ))));
        }
        if opened.data_id != remote.data_id {
            return Err(remote.break_with(Broken::Diverged(
                "the server names another database under this name".into(),
            )));
        }
        if applied {
            stats.recovered_commits += 1;
        }
        remote.version = opened.version;
        remote.last_commit_id = opened.last_commit_id;
        remote.pending_commit = None;

        let mut pages = self.pages.emptied(opened.page_count);
        remote
            .fill(client, &mut pages, stats)
            .map_err(|err| remote.break_on(err))?;
        self.pages = pages;
        remote.broken = None;
        stats.healed += 1;
        Ok(())
    }

    pub fn file_size(&self) -> u64 {
        self.pages.file_size()
    }

    /// Reads `buf.len()` bytes at `offset`. Returns false if the read extends past the end of the file. The part past
    /// the end is zero-filled, as SQLite expects.
    ///
    /// Fails if the database is broken: the blocks in memory may hold a commit that failed.
    pub fn read(
        &mut self,
        client: &mut Client,
        buf: &mut [u8],
        offset: u64,
        stats: &mut Stats,
    ) -> Result<bool, Broken> {
        if let Some(broken) = &self.remote.broken {
            return Err(broken.clone());
        }
        let mut fetch = Fetch {
            remote: &mut self.remote,
            client,
        };
        self.pages.read(&mut fetch, buf, offset, stats)
    }

    pub fn write(&mut self, client: &mut Client, data: &[u8], offset: u64, stats: &mut Stats) -> Result<(), Broken> {
        if let Some(broken) = &self.remote.broken {
            return Err(broken.clone());
        }
        let mut fetch = Fetch {
            remote: &mut self.remote,
            client,
        };
        self.pages.write(&mut fetch, data, offset, stats)
    }

    pub fn truncate(&mut self, size: u64) -> Result<(), Broken> {
        if let Some(broken) = &self.remote.broken {
            return Err(broken.clone());
        }
        self.pages.truncate(size);
        Ok(())
    }

    /// Sends all changes since the last commit to the server and blocks until the server has acknowledged them. If the
    /// connection breaks, reconnects for up to `reconnect_timeout`. Any error marks the database as broken.
    pub fn commit(
        &mut self,
        client: &mut Client,
        reconnect_timeout: Duration,
        stats: &mut Stats,
    ) -> Result<(), Broken> {
        let remote = &mut self.remote;
        let pages = &mut self.pages;
        if let Some(broken) = &remote.broken {
            return Err(broken.clone());
        }
        if pages.is_clean() {
            return Ok(());
        }
        if client.was_revoked(&remote.db_id, remote.lease_epoch) {
            return Err(remote.break_with(Broken::Fenced));
        }

        let mut commit_id = [0u8; COMMIT_ID_BYTES];
        getrandom::fill(&mut commit_id).expect("OS randomness");
        let parts = remote.parts(pages, &commit_id, client.limits().max_frame_bytes as usize);
        // Stays set if the commit ends with the server unreachable, so that healing can find out whether it was
        // applied.
        remote.pending_commit = Some(commit_id.to_vec());
        let started = Moment::now();
        let deadline = started.plus(reconnect_timeout);

        let version = loop {
            if !remote.on_current_connection(client) {
                let opened = remote.resume_until(client, pages.page_size(), deadline, stats)?;
                if opened.version != remote.version {
                    return Err(remote.break_with(Broken::Diverged(format!(
                        "server is at version {}, this client at {}",
                        opened.version, remote.version
                    ))));
                }
            }
            match client.commit(parts.clone()) {
                Ok(version) => break version,
                Err(err) if err.is_fenced() => return Err(remote.break_with(Broken::Fenced)),
                Err(err) if err.is_transient() => {
                    // The server could not complete the commit, e.g. because its database was unreachable. It may
                    // have taken effect. Sending it again is safe: the server acknowledges a repeated commit id
                    // without applying it twice.
                    if Moment::now() >= deadline {
                        return Err(
                            remote.break_with(Broken::Uncertain(format!("the server failed the commit: {err}")))
                        );
                    }
                    crate::platform::pause(RECONNECT_PAUSE);
                    stats.resent_commits += 1;
                }
                Err(err) if err.is_quota_exceeded() => {
                    return Err(remote.break_with(Broken::Full(err.to_string())));
                }
                Err(ClientError::Server(e)) => {
                    return Err(remote.break_with(Broken::Refused(format!(
                        "{}: {}",
                        e.code().as_str_name(),
                        e.detail
                    ))));
                }
                Err(_) => {
                    // The connection broke, so the commit may or may not have been applied. Reconnect and compare
                    // the server's version and last commit id.
                    let opened = remote.resume_until(client, pages.page_size(), deadline, stats)?;
                    if opened.version == remote.version + 1 && opened.last_commit_id == commit_id {
                        stats.recovered_commits += 1;
                        break opened.version;
                    }
                    if opened.version != remote.version {
                        return Err(remote.break_with(Broken::Diverged(format!(
                            "server is at version {}, this client at {}",
                            opened.version, remote.version
                        ))));
                    }
                    // Not applied: send it again.
                    stats.resent_commits += 1;
                }
            }
        };

        let elapsed = started.elapsed();
        let dirty = pages.dirty().len();
        stats.commits += 1;
        stats.commit_frames += parts.len() as u64;
        stats.committed_blocks += dirty as u64;
        stats.committed_bytes += (dirty * pages.page_size()) as u64;
        stats.commit_time += elapsed;
        stats.max_commit_time = stats.max_commit_time.max(elapsed);

        remote.version = version;
        remote.last_commit_id = commit_id.to_vec();
        remote.pending_commit = None;
        // The commit is durable on the server. Now write the blocks to the local copy.
        let written = pages.committed();
        remote.write_copy(pages, &written, stats);
        // The committed blocks are no longer dirty and can be evicted.
        pages.make_room(0, stats);
        stats.held_blocks = pages.held();
        Ok(())
    }

    /// Why the database no longer accepts writes, if it does not.
    pub fn broken(&self) -> Option<&Broken> {
        self.remote.broken.as_ref()
    }

    /// Takes the local copy out of the database, so that the next database opened on this VFS can use it. In a browser
    /// the local copy is a handle to the connection worker, which exists once per VFS.
    #[cfg(target_arch = "wasm32")]
    pub fn take_local(&mut self) -> Option<Box<dyn LocalStore>> {
        match std::mem::replace(&mut self.remote.local, LocalCopy::None) {
            LocalCopy::Ready(store) => Some(store),
            LocalCopy::None => None,
        }
    }

    /// Releases the lease. Best effort: if this fails, the lease expires on the server.
    ///
    /// A broken database cannot release its lease, and the server would keep it open on this connection and refuse to
    /// open it again there. The connection is dropped instead; the next request reconnects.
    pub fn close(&self, client: &mut Client) {
        if self.remote.broken.is_some() {
            client.disconnect();
            return;
        }
        if !self.remote.on_current_connection(client) {
            return;
        }
        let _ = client.call(client_frame::Body::CloseDb(pb::CloseDb {
            db_id: self.remote.db_id.clone(),
            lease_epoch: self.remote.lease_epoch,
        }));
    }
}

impl Source for Fetch<'_> {
    fn fill(&mut self, pages: &mut Pages, first: u64, count: u64, stats: &mut Stats) -> Result<(), Broken> {
        let remote = &mut *self.remote;
        if let Some(broken) = &remote.broken {
            return Err(broken.clone());
        }
        // Try the local copy first. Its reads are queued behind pending writes, so it returns the state of the last
        // commit. It may end before the window does, at a gap: the window can start behind the block SQLite asked
        // for, so the rest, that block among it, comes from the server.
        let taken = remote.take_from_copy(pages, first, count, stats);
        if taken == count {
            return Ok(());
        }
        let (first, count) = (first + taken, count - taken);
        if !remote.on_current_connection(self.client) {
            // Reads reconnect once, without a deadline. If that fails, the read fails.
            remote
                .resume(self.client, pages.page_size(), stats)
                .map_err(|err| match err {
                    err if err.is_access_denied() => remote.break_with(Broken::Denied(err.to_string())),
                    err => remote.break_with(Broken::Uncertain(err.to_string())),
                })?;
        }
        remote
            .load(self.client, pages, first, count, stats)
            .map_err(|err| match err {
                err if err.is_fenced() => remote.break_with(Broken::Fenced),
                err => Broken::Refused(err.to_string()),
            })?;
        // Write the fetched blocks to the local copy.
        let fetched: Vec<u64> = (first..first + count).collect();
        remote.write_copy(pages, &fetched, stats);
        Ok(())
    }
}

impl Remote {
    /// Loads the blocks after opening: with `Load::Preload` all of them, from the local copy if it is current and
    /// complete, otherwise from the server. With `Load::OnDemand`, only checks the local copy.
    fn fill(&mut self, client: &mut Client, pages: &mut Pages, stats: &mut Stats) -> Result<(), ClientError> {
        let from_copy = self.take_copy(client, pages, stats)?;
        if !pages.on_demand() && pages.page_count() > 0 && !from_copy {
            let count = pages.page_count();
            self.load(client, pages, 0, count, stats)?;
            // Write all blocks to the local copy, so that it starts at the same version.
            self.write_copy(pages, &pages.indexes(), stats);
        }
        // A preloaded database can exceed the memory limit right away.
        pages.make_room(0, stats);
        stats.held_blocks = pages.held();
        Ok(())
    }

    /// Checks whether the local copy can be used. A copy that is behind is caught up if possible, otherwise it is
    /// cleared. With `Load::Preload`, loads the database from the copy. Returns true if all blocks were loaded from
    /// it.
    fn take_copy(&mut self, client: &mut Client, pages: &mut Pages, stats: &mut Stats) -> Result<bool, ClientError> {
        let LocalCopy::Ready(local) = &mut self.local else {
            return Ok(false);
        };
        let head = match local.head() {
            Ok(head) => head,
            Err(reason) => {
                stats.local_failures += 1;
                let _ = reason;
                self.local = LocalCopy::None;
                return Ok(false);
            }
        };
        let usable = head.filter(|head| {
            head.scope == self.scope
                && head.db_id == self.db_id
                && head.data_id == self.data_id
                && head.page_size as usize == pages.page_size()
        });
        let Some(head) = usable else {
            // No local copy, or one of another scope, database, data_id or page size. Clear it and use the server.
            self.forget_copy(stats);
            return Ok(false);
        };

        if head.version > self.version {
            // The local copy is ahead of the server, so the server has lost commits, e.g. after a restore from a
            // backup. Refuse to open: recovering those commits needs an explicit recovery step.
            return Err(ClientError::Protocol(format!(
                "local copy of {} is at version {}, the server at version {}: the server has lost commits",
                self.db_id, head.version, self.version
            )));
        }
        if head.version < self.version && !self.catch_copy_up(client, pages, &head, stats)? {
            // Catching up is not possible or too expensive. Clear the local copy and load from the server.
            self.forget_copy(stats);
            return Ok(false);
        }

        // The local copy is current. With `Load::OnDemand`, blocks are read from it on first access instead of
        // now.
        if pages.on_demand() {
            return Ok(false);
        }
        // Read in chunks: in a browser, blocks are transferred through the fixed-size bridge buffer.
        let at_once = crate::local::blocks_per_read(pages.page_size());
        let mut first = 0;
        while first < pages.page_count() {
            let count = at_once.min(pages.page_count() - first);
            let read = match self.local.read(first, count) {
                Ok(read) => read,
                Err(_) => {
                    stats.local_failures += 1;
                    self.local = LocalCopy::None;
                    return Ok(false);
                }
            };
            if read.len() as u64 != count {
                // The local copy has a gap. Keep it and load the database from the server. The fetched blocks are
                // then written to the copy, which fills the gap.
                stats.local_misses += 1;
                return Ok(false);
            }
            stats.local_blocks_read += count;
            for (offset, data) in read.into_iter().enumerate() {
                pages.keep(first + offset as u64, data);
            }
            first += count;
        }
        stats.local_reads += 1;
        Ok(true)
    }

    /// Brings a local copy that is a few commits behind up to the current version.
    ///
    /// Gets the blocks modified since the copy's version from the server's change log and removes them from the
    /// copy. All other blocks are unchanged in the current version and stay. Returns false if catching up is not
    /// possible or not worthwhile. The caller then clears the copy.
    fn catch_copy_up(
        &mut self,
        client: &mut Client,
        pages: &mut Pages,
        behind: &Head,
        stats: &mut Stats,
    ) -> Result<bool, ClientError> {
        let changes = client.changes(&self.db_id, behind.version)?;
        if !changes.complete || changes.to_version != self.version {
            // The change log does not cover the versions from the copy's version to the current one.
            return Ok(false);
        }
        let page_count = pages.page_count();
        let runs: Vec<(u64, u64)> = runs(&changes.blocks)
            .into_iter()
            .filter_map(|(first, count)| {
                let count = count.min(page_count.saturating_sub(first));
                (count > 0).then_some((first, count))
            })
            .collect();
        // If more than a third of the database changed, or there are too many ranges, loading it whole is cheaper.
        if changes.blocks.len() as u64 > page_count / 3 || runs.len() > MAX_CATCH_UP_RANGES {
            return Ok(false);
        }

        let head = self.copy_head(pages);
        if self.local.catch_up(&head, &changes.blocks).is_err() {
            stats.local_failures += 1;
            self.local = LocalCopy::None;
            return Ok(false);
        }
        stats.caught_up += 1;
        stats.forgotten_blocks += changes.blocks.len() as u64;

        // With `Load::OnDemand`, the removed blocks are fetched when accessed. With `Load::Preload`, fetch them now,
        // in a single request with one range per run instead of one round trip per run.
        if !pages.on_demand() && !runs.is_empty() {
            let started = Moment::now();
            let blocks = client.fetch_ranges(&self.db_id, self.version, &runs, pages.page_size())?;
            stats.fetches += 1;
            stats.fetched_blocks += blocks.len() as u64;
            stats.fetch_time += started.elapsed();
            let filled: Vec<u64> = blocks.iter().map(|(index, _)| *index).collect();
            for (index, data) in blocks {
                pages.keep(index, data);
            }
            self.write_copy(pages, &filled, stats);
        }
        Ok(true)
    }

    /// Head for writes to the local copy. It describes the state after the last commit.
    fn copy_head(&self, pages: &Pages) -> Head {
        Head {
            scope: self.scope.clone(),
            db_id: self.db_id.clone(),
            data_id: self.data_id.clone(),
            page_size: pages.page_size() as u32,
            page_count: pages.stable_page_count(),
            version: self.version,
        }
    }

    /// Loads the blocks from `first` on that the local copy holds, at most `count` and up to the first missing block.
    /// Returns the number of blocks loaded, so that block `first + n` is the first one not loaded.
    fn take_from_copy(&mut self, pages: &mut Pages, first: u64, count: u64, stats: &mut Stats) -> u64 {
        if self.local.is_none() {
            return 0;
        }
        let per_read = crate::local::blocks_per_read(pages.page_size());
        let mut taken = 0;
        while taken < count {
            let wanted = (count - taken).min(per_read);
            stats.local_reads += 1;
            let mut read = match self.local.read(first + taken, wanted) {
                Ok(read) => read,
                Err(_) => {
                    stats.local_failures += 1;
                    self.local = LocalCopy::None;
                    return taken;
                }
            };
            read.truncate(wanted as usize);
            if read.is_empty() || read.iter().any(|block| block.len() != pages.page_size()) {
                stats.local_misses += 1;
                return taken;
            }
            let got = read.len() as u64;
            stats.local_blocks_read += got;
            for (offset, data) in read.into_iter().enumerate() {
                pages.keep(first + taken + offset as u64, data);
            }
            taken += got;
            if got < wanted {
                // A gap in the copy.
                break;
            }
        }
        taken
    }

    /// Clears the local copy but keeps the store for later writes. Disables the local copy if clearing fails.
    fn forget_copy(&mut self, stats: &mut Stats) {
        if let LocalCopy::Ready(local) = &mut self.local
            && local.clear().is_err()
        {
            stats.local_failures += 1;
            self.local = LocalCopy::None;
        }
    }

    /// Writes blocks to the local copy under the head of the last commit. Errors disable the local copy and are not
    /// returned, because the server has all blocks.
    fn write_copy(&mut self, pages: &Pages, indexes: &[u64], stats: &mut Stats) {
        if self.local.is_none() || indexes.is_empty() {
            return;
        }
        // Use the page count of the last commit. `page_count` may include an uncommitted transaction, but these
        // blocks belong to the committed version.
        let head = self.copy_head(pages);
        let blocks: Vec<(u64, Vec<u8>)> = indexes
            .iter()
            .filter_map(|index| pages.block(*index).map(|data| (*index, data.to_vec())))
            .collect();
        let count = blocks.len() as u64;

        // Natively, the local copy is written on a background thread from the first write on. The server has
        // acknowledged these blocks, so the commit does not wait for the disk.
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let LocalCopy::Ready(_) = &self.local {
                let LocalCopy::Ready(store) = std::mem::replace(&mut self.local, LocalCopy::None) else {
                    unreachable!("just checked")
                };
                self.local = LocalCopy::Writing(crate::local::Background::start(store));
            }
            if let LocalCopy::Writing(writer) = &mut self.local {
                stats.local_failures = writer.failures.load(std::sync::atomic::Ordering::Relaxed);
                if writer.write(head, blocks) {
                    stats.local_writes += 1;
                    stats.local_blocks_written += count;
                } else {
                    self.local = LocalCopy::None;
                }
            }
        }
        // In a browser, the connection worker takes the blocks and writes them to IndexedDB asynchronously. The call
        // does not block, so no background thread is needed.
        #[cfg(target_arch = "wasm32")]
        if let LocalCopy::Ready(store) = &mut self.local {
            let borrowed: Vec<(u64, &[u8])> = blocks.iter().map(|(index, data)| (*index, data.as_slice())).collect();
            match store.write(&head, &borrowed) {
                Ok(()) => {
                    stats.local_writes += 1;
                    stats.local_blocks_written += count;
                }
                Err(_) => {
                    stats.local_failures += 1;
                    self.local = LocalCopy::None;
                }
            }
        }
    }

    fn parts(&self, pages: &Pages, commit_id: &[u8], max_frame_bytes: usize) -> Vec<pb::Commit> {
        let per_part = (max_frame_bytes.saturating_sub(COMMIT_FRAME_OVERHEAD)
            / (pages.page_size() + COMMIT_BLOCK_OVERHEAD))
            .max(1);
        let blocks: Vec<pb::Block> = pages
            .dirty()
            .into_iter()
            .map(|(index, data)| pb::Block {
                index,
                data: data.to_vec(),
            })
            .collect();
        let chunks: Vec<Vec<pb::Block>> = if blocks.is_empty() {
            // Only the size changed: one part without blocks.
            vec![Vec::new()]
        } else {
            blocks.chunks(per_part).map(<[pb::Block]>::to_vec).collect()
        };
        let count = chunks.len();
        chunks
            .into_iter()
            .enumerate()
            .map(|(part, blocks)| pb::Commit {
                db_id: self.db_id.clone(),
                commit_id: commit_id.to_vec(),
                lease_epoch: self.lease_epoch,
                base_version: self.version,
                page_count: pages.page_count(),
                blocks,
                more: part + 1 < count,
                part: part as u32,
            })
            .collect()
    }

    /// Fetches `count` blocks from `first` on and stores those not yet in memory. Blocks in memory may be newer than
    /// the server's.
    fn load(
        &mut self,
        client: &mut Client,
        pages: &mut Pages,
        first: u64,
        count: u64,
        stats: &mut Stats,
    ) -> Result<(), ClientError> {
        let started = Moment::now();
        let blocks = client.fetch(
            pb::Fetch {
                db_id: self.db_id.clone(),
                version: self.version,
                first_block: first,
                count,
                ranges: Vec::new(),
            },
            pages.page_size(),
        )?;
        stats.fetches += 1;
        stats.fetched_blocks += count;
        stats.fetch_time += started.elapsed();
        for (offset, data) in blocks.into_iter().enumerate() {
            pages.keep(first + offset as u64, data);
        }
        Ok(())
    }

    /// Reconnects and resumes the lease, retrying until `deadline`.
    fn resume_until(
        &mut self,
        client: &mut Client,
        page_size: usize,
        deadline: Moment,
        stats: &mut Stats,
    ) -> Result<pb::Opened, Broken> {
        loop {
            match self.resume(client, page_size, stats) {
                Ok(opened) => return Ok(opened),
                Err(err) if err.is_fenced() => return Err(self.break_with(Broken::Fenced)),
                // Not transient: the client has already asked the token source again.
                Err(err) if err.is_access_denied() => return Err(self.break_with(Broken::Denied(err.to_string()))),
                Err(err) if Moment::now() >= deadline => {
                    return Err(self.break_with(Broken::Uncertain(format!("no connection to the server: {err}"))));
                }
                Err(_) => crate::platform::pause(RECONNECT_PAUSE),
            }
        }
    }

    /// Whether the database is open on the client's current connection. After a new login, also one made for
    /// another request, it must be resumed there.
    fn on_current_connection(&self, client: &Client) -> bool {
        client.is_connected() && client.logins() == self.login
    }

    /// Resumes the lease on the current connection, after reconnecting if the connection is broken.
    fn resume(&mut self, client: &mut Client, page_size: usize, stats: &mut Stats) -> Result<pb::Opened, ClientError> {
        if !client.is_connected() {
            client.reconnect()?;
            stats.reconnects += 1;
        }
        let answer = client.call(client_frame::Body::Open(pb::Open {
            db_id: self.db_id.clone(),
            page_size: page_size as u32,
            create_if_missing: false,
            takeover: false,
            resume: Some(pb::Resume {
                lease_id: self.lease_id.clone(),
                lease_epoch: self.lease_epoch,
                known_version: self.version,
                pending_commit_id: Vec::new(),
            }),
        }))?;
        match answer {
            server_frame::Body::Opened(opened) => {
                let opened = checked(opened, Some(page_size as u32))?;
                self.login = client.logins();
                Ok(opened)
            }
            other => Err(ClientError::Protocol(format!("expected Opened, got {other:?}"))),
        }
    }

    /// Breaks the database after a failed attempt to heal it. A lost connection and a transient server error leave
    /// it healable.
    fn break_on(&mut self, err: ClientError) -> Broken {
        let broken = match err {
            err if err.is_fenced() => Broken::Fenced,
            err if err.is_access_denied() => Broken::Denied(err.to_string()),
            err if err.is_transient() => Broken::Uncertain(format!("the server failed the request: {err}")),
            ClientError::Server(e) => Broken::Refused(format!("{}: {}", e.code().as_str_name(), e.detail)),
            err => Broken::Uncertain(format!("no connection to the server: {err}")),
        };
        self.break_with(broken)
    }

    fn break_with(&mut self, broken: Broken) -> Broken {
        self.broken = Some(broken.clone());
        broken
    }
}

/// Checks the values of an `Opened` answer before they size anything. The page size must be one SQLite allows and,
/// for a resumed database, the one in use; the page count must not exceed SQLite's limit. A server that sends other
/// values is not followed: a page size of 0 would divide by zero in [`Pages`], a huge one would allocate blocks of
/// that size, and a huge page count would size the bitmap of the local copy.
fn checked(opened: pb::Opened, in_use: Option<u32>) -> Result<pb::Opened, ClientError> {
    if !valid_page_size(opened.page_size) {
        return Err(ClientError::Protocol(format!(
            "page size {} is not one SQLite allows",
            opened.page_size
        )));
    }
    if let Some(page_size) = in_use
        && opened.page_size != page_size
    {
        return Err(ClientError::Protocol(format!(
            "page size {} differs from the open database's {page_size}",
            opened.page_size
        )));
    }
    if opened.page_count > MAX_PAGE_COUNT {
        return Err(ClientError::Protocol(format!(
            "page count {} exceeds SQLite's limit of {MAX_PAGE_COUNT}",
            opened.page_count
        )));
    }
    if opened.data_id.len() > MAX_DATA_ID_BYTES {
        return Err(ClientError::Protocol(format!(
            "data_id of {} bytes, at most {MAX_DATA_ID_BYTES} are allowed",
            opened.data_id.len()
        )));
    }
    Ok(opened)
}

/// Groups a sorted list of block indexes into runs of consecutive indexes, as `(first, count)`.
fn runs(blocks: &[u64]) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &index in blocks {
        match runs.last_mut() {
            Some((first, count)) if *first + *count == index => *count += 1,
            _ => runs.push((index, 1)),
        }
    }
    runs
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use prost::Message as _;
    use sqlite_remote_protocol::v1::{self as pb, client_frame, server_frame};

    use super::{Broken, Database, OpenOptions};
    use crate::client::{Client, ClientConfig, ClientError};
    use crate::local::{Head, LocalStore, Scope};
    use crate::pages::MAX_PAGE_COUNT;
    use crate::transport::Transport;
    use crate::{Algorithm, Signer, Stats};

    const PAGE: u32 = 4096;

    struct NoKey;

    impl Signer for NoKey {
        fn algorithm(&self) -> Algorithm {
            Algorithm::Ed25519
        }

        fn public_key(&self) -> Vec<u8> {
            vec![7; 32]
        }

        fn sign(&self, _message: &[u8]) -> Vec<u8> {
            vec![0; 64]
        }
    }

    /// A server that answers in memory. `failures` is the number of commits it answers with ERROR_CODE_INTERNAL
    /// before it acknowledges one; `commits` records the commit ids it received.
    struct Scripted {
        answers: VecDeque<Vec<u8>>,
        failures: usize,
        commits: Arc<Mutex<Vec<Vec<u8>>>>,
        /// What the server claims in `Opened`.
        page_size: u32,
        page_count: u64,
        /// Size of the blocks it sends on a fetch.
        block_size: usize,
        /// What the server sends as `cache_scope` in `HelloOk` and as `data_id` in `Opened`.
        cache_scope: Vec<u8>,
        data_id: Vec<u8>,
    }

    impl Scripted {
        fn answer(&mut self, request_id: u64, body: server_frame::Body) {
            let frame = pb::ServerFrame {
                request_id,
                body: Some(body),
            };
            self.answers.push_back(frame.encode_to_vec());
        }
    }

    impl Transport for Scripted {
        fn send(&mut self, frame: Vec<u8>) -> Result<(), String> {
            let frame = pb::ClientFrame::decode(frame.as_slice()).map_err(|err| err.to_string())?;
            let id = frame.request_id;
            match frame.body {
                Some(client_frame::Body::Hello(_)) => self.answer(
                    id,
                    server_frame::Body::Challenge(pb::Challenge {
                        nonce: vec![1; 32],
                        server_id: "ws://scripted".into(),
                        expires_at_ms: u64::MAX,
                    }),
                ),
                Some(client_frame::Body::Proof(_)) => self.answer(
                    id,
                    server_frame::Body::HelloOk(pb::HelloOk {
                        protocol_version: 1,
                        max_frame_bytes: 1 << 20,
                        ping_interval_ms: 10_000,
                        lease_ttl_ms: 300_000,
                        access_token_ttl_ms: 0,
                        cache_scope: self.cache_scope.clone(),
                    }),
                ),
                Some(client_frame::Body::Open(_)) => self.answer(
                    id,
                    server_frame::Body::Opened(pb::Opened {
                        lease_id: vec![2; 16],
                        lease_epoch: 1,
                        version: 0,
                        page_size: self.page_size,
                        page_count: self.page_count,
                        last_commit_id: Vec::new(),
                        data_id: self.data_id.clone(),
                    }),
                ),
                Some(client_frame::Body::Fetch(fetch)) => self.answer(
                    id,
                    server_frame::Body::Pages(pb::Pages {
                        first_block: fetch.first_block,
                        blocks: (0..fetch.count).map(|_| vec![0x5a; self.block_size]).collect(),
                        last: true,
                    }),
                ),
                Some(client_frame::Body::Commit(commit)) if !commit.more => {
                    self.commits.lock().unwrap().push(commit.commit_id.clone());
                    if self.failures > 0 {
                        self.failures -= 1;
                        self.answer(
                            id,
                            server_frame::Body::Error(pb::Error {
                                code: pb::ErrorCode::Internal.into(),
                                detail: "internal error".into(),
                                ..Default::default()
                            }),
                        );
                    } else {
                        self.answer(
                            id,
                            server_frame::Body::CommitAck(pb::CommitAck {
                                commit_id: commit.commit_id,
                                version: commit.base_version + 1,
                            }),
                        );
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn receive(&mut self) -> Result<Vec<u8>, String> {
            self.answers.pop_front().ok_or_else(|| "nothing to receive".into())
        }

        fn reopen(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn reachable(&mut self) -> bool {
            true
        }
    }

    /// Opens a database on a scripted server, writes the first page and commits it.
    /// A client on a scripted server that fails the first `failures` commits and reports the given page size and
    /// page count. Returns the client and the commit ids the server received.
    fn scripted(failures: usize, page_size: u32, page_count: u64) -> (Client, Arc<Mutex<Vec<Vec<u8>>>>) {
        scripted_sending(failures, page_size, page_count, page_size as usize)
    }

    /// As [`scripted`], with a server that sends blocks of `block_size` bytes on a fetch.
    fn scripted_sending(
        failures: usize,
        page_size: u32,
        page_count: u64,
        block_size: usize,
    ) -> (Client, Arc<Mutex<Vec<Vec<u8>>>>) {
        scripted_naming(page_size, page_count, block_size, failures, Vec::new(), Vec::new())
    }

    /// As [`scripted_sending`], with a server that sends `cache_scope` at login and `data_id` when a database is
    /// opened.
    fn scripted_naming(
        page_size: u32,
        page_count: u64,
        block_size: usize,
        failures: usize,
        cache_scope: Vec<u8>,
        data_id: Vec<u8>,
    ) -> (Client, Arc<Mutex<Vec<Vec<u8>>>>) {
        let commits = Arc::new(Mutex::new(Vec::new()));
        let transport = Scripted {
            answers: VecDeque::new(),
            failures,
            commits: Arc::clone(&commits),
            page_size,
            page_count,
            block_size,
            cache_scope,
            data_id,
        };
        let config = ClientConfig {
            url: "ws://scripted".into(),
            signer: Arc::new(NoKey),
            token: None,
            instance_id: [3; 16],
            timeout: Duration::from_secs(1),
            trace_fetches: false,
            #[cfg(not(target_arch = "wasm32"))]
            extra_roots: Vec::new(),
        };
        let client = Client::with_transport(Box::new(transport), config).unwrap();
        (client, commits)
    }

    fn options(blocks_per_fetch: Option<u64>) -> OpenOptions {
        OpenOptions {
            page_size: PAGE,
            create: true,
            takeover: false,
            blocks_per_fetch,
            cap: None,
        }
    }

    /// Opens database "db" of "subject" and loads it from `local` and the server.
    fn open(
        client: &mut Client,
        options: OpenOptions,
        local: Option<Box<dyn LocalStore>>,
        stats: &mut Stats,
    ) -> Result<Database, ClientError> {
        let mut db = Database::open(client, "db", options)?;
        let scope = Scope::new(client.cache_scope(), "subject".into());
        db.load(client, local, &scope, stats)?;
        Ok(db)
    }

    fn commit_against(failures: usize, reconnect_timeout: Duration) -> (Result<(), Broken>, Vec<Vec<u8>>, Stats) {
        let (mut client, commits) = scripted(failures, PAGE, 0);
        let mut stats = Stats::default();
        let mut db = open(&mut client, options(None), None, &mut stats).unwrap();
        db.write(&mut client, &[0xab; PAGE as usize], 0, &mut stats).unwrap();
        let result = db.commit(&mut client, reconnect_timeout, &mut stats);
        let sent = commits.lock().unwrap().clone();
        (result, sent, stats)
    }

    #[test]
    fn commit_the_server_failed_is_sent_again() {
        let (result, sent, stats) = commit_against(2, Duration::from_secs(5));
        result.expect("the third try is acknowledged");
        assert_eq!(sent.len(), 3);
        assert!(sent.iter().all(|id| *id == sent[0]), "the same commit id every time");
        assert_eq!(stats.resent_commits, 2);
    }

    #[test]
    fn commit_the_server_keeps_failing_is_unreachable_not_rejected() {
        let (result, sent, _) = commit_against(usize::MAX, Duration::from_millis(500));
        assert!(
            matches!(result, Err(Broken::Uncertain(_))),
            "a healable failure: {result:?}"
        );
        assert!(sent.len() >= 2, "tried again until the timeout");
    }

    #[test]
    fn opened_with_a_page_size_sqlite_does_not_allow_is_refused() {
        // 0 would divide by zero in the page store, a huge value would allocate blocks of that size.
        for page_size in [0, 100, 3000, 1 << 17, u32::MAX] {
            let (mut client, _) = scripted(0, page_size, 0);
            let err = open(&mut client, options(None), None, &mut Stats::default())
                .err()
                .unwrap_or_else(|| panic!("page size {page_size} must be refused"));
            assert!(matches!(err, ClientError::Protocol(_)), "{err:?}");
        }
    }

    #[test]
    fn opened_with_a_page_count_beyond_sqlites_limit_is_refused() {
        // The page count sizes the bitmap of the local copy.
        for page_count in [MAX_PAGE_COUNT + 1, u64::MAX] {
            let (mut client, _) = scripted(0, PAGE, page_count);
            let err = open(&mut client, options(Some(1)), None, &mut Stats::default())
                .err()
                .unwrap_or_else(|| panic!("page count {page_count} must be refused"));
            assert!(matches!(err, ClientError::Protocol(_)), "{err:?}");
        }
    }

    #[test]
    fn opened_at_sqlites_limits_is_accepted() {
        // On demand, so that the open does not load a database of the largest page count.
        for (page_size, page_count) in [(512, 0), (65536, 0), (PAGE, MAX_PAGE_COUNT)] {
            let (mut client, _) = scripted(0, page_size, page_count);
            open(&mut client, options(Some(1)), None, &mut Stats::default())
                .unwrap_or_else(|err| panic!("page size {page_size}, page count {page_count}: {err:?}"));
        }
    }

    #[test]
    fn blocks_of_another_size_than_the_page_size_are_refused() {
        // A shorter block would panic at the first read in the page store, a longer one would be committed back.
        for block_size in [0, 100, PAGE as usize - 1, PAGE as usize + 1] {
            let (mut client, _) = scripted_sending(0, PAGE, 2, block_size);
            let err = open(&mut client, options(None), None, &mut Stats::default())
                .err()
                .unwrap_or_else(|| panic!("blocks of {block_size} bytes must be refused"));
            assert!(matches!(err, ClientError::Protocol(_)), "{err:?}");
        }
    }

    #[test]
    fn blocks_of_another_size_fail_the_read_on_demand() {
        let (mut client, _) = scripted_sending(0, PAGE, 2, 100);
        let mut stats = Stats::default();
        let mut db = open(&mut client, options(Some(1)), None, &mut stats).unwrap();
        let mut buf = vec![0u8; PAGE as usize];
        let result = db.read(&mut client, &mut buf, 0, &mut stats);
        assert!(matches!(result, Err(Broken::Refused(_))), "{result:?}");
    }

    #[test]
    fn blocks_of_the_page_size_are_read() {
        let (mut client, _) = scripted(0, PAGE, 2);
        let mut stats = Stats::default();
        let mut db = open(&mut client, options(None), None, &mut stats).unwrap();
        let mut buf = vec![0u8; PAGE as usize];
        assert!(db.read(&mut client, &mut buf, PAGE.into(), &mut stats).unwrap());
        assert!(buf.iter().all(|&byte| byte == 0x5a));
    }

    /// The blocks of a [`HeldCopy`], by index.
    type HeldBlocks = Arc<Mutex<BTreeMap<u64, Vec<u8>>>>;

    /// A local copy in memory, current at version 0 of database "db" of "subject". The blocks are shared with the
    /// test, so that it can see what was written back.
    struct HeldCopy {
        head: Head,
        blocks: HeldBlocks,
    }

    impl HeldCopy {
        /// A copy of `page_count` blocks of `page_size` bytes filled with 0xc0, without the blocks in `gaps`.
        fn new(page_size: u32, page_count: u64, gaps: &[u64]) -> (Self, HeldBlocks) {
            let blocks: BTreeMap<u64, Vec<u8>> = (0..page_count)
                .filter(|index| !gaps.contains(index))
                .map(|index| (index, vec![0xc0; page_size as usize]))
                .collect();
            let blocks = Arc::new(Mutex::new(blocks));
            let head = Head {
                scope: "subject".into(),
                db_id: "db".into(),
                data_id: Vec::new(),
                page_size,
                page_count,
                version: 0,
            };
            let copy = HeldCopy {
                head,
                blocks: Arc::clone(&blocks),
            };
            (copy, blocks)
        }
    }

    impl LocalStore for HeldCopy {
        fn head(&mut self) -> Result<Option<Head>, String> {
            Ok(Some(self.head.clone()))
        }

        fn read(&mut self, first: u64, count: u64) -> Result<Vec<Vec<u8>>, String> {
            let blocks = self.blocks.lock().unwrap();
            Ok((first..first + count)
                .map_while(|index| blocks.get(&index).cloned())
                .collect())
        }

        fn write(&mut self, head: &Head, blocks: &[(u64, &[u8])]) -> Result<(), String> {
            self.head = head.clone();
            let mut held = self.blocks.lock().unwrap();
            for (index, data) in blocks {
                held.insert(*index, data.to_vec());
            }
            Ok(())
        }

        fn forget(&mut self, head: &Head, blocks: &[u64]) -> Result<(), String> {
            self.head = head.clone();
            let mut held = self.blocks.lock().unwrap();
            for index in blocks {
                held.remove(index);
            }
            Ok(())
        }

        fn clear(&mut self) -> Result<(), String> {
            self.blocks.lock().unwrap().clear();
            Ok(())
        }
    }

    /// Reads block `index` and returns its first byte, after checking that all its bytes are equal.
    fn byte_of(db: &mut Database, client: &mut Client, page_size: u32, index: u64, stats: &mut Stats) -> u8 {
        let mut buf = vec![0u8; page_size as usize];
        assert!(db.read(client, &mut buf, index * u64::from(page_size), stats).unwrap());
        assert!(buf.iter().all(|&byte| byte == buf[0]), "block {index} is mixed");
        buf[0]
    }

    #[test]
    fn a_block_at_a_gap_of_the_local_copy_comes_from_the_server() {
        // The copy lacks block 10, e.g. because another instance changed it. Block 11 and the 7 after it are read
        // first, so the window for block 10 starts behind it, at block 3, on a run that the copy holds.
        let (copy, held) = HeldCopy::new(PAGE, 20, &[10]);
        let (mut client, _) = scripted(0, PAGE, 20);
        let mut stats = Stats::default();
        let mut opening = options(Some(8));
        opening.create = false;
        let mut db = open(&mut client, opening, Some(Box::new(copy)), &mut stats).unwrap();

        assert_eq!(byte_of(&mut db, &mut client, PAGE, 11, &mut stats), 0xc0);
        assert_eq!(stats.fetches, 0, "block 11 and the blocks after it come from the copy");

        assert_eq!(
            byte_of(&mut db, &mut client, PAGE, 10, &mut stats),
            0x5a,
            "block 10 must come from the server, not be zeros"
        );
        assert_eq!(
            (stats.fetches, stats.fetched_blocks),
            (1, 1),
            "only block 10 is fetched"
        );
        assert_eq!(
            byte_of(&mut db, &mut client, PAGE, 3, &mut stats),
            0xc0,
            "the run before the gap"
        );
        assert_eq!(stats.fetches, 1);
        // Natively the copy is written on a background thread, which finishes its writes when it is dropped.
        drop(db);
        let filled = held.lock().unwrap().get(&10).map(|block| block[0]);
        assert_eq!(filled, Some(0x5a), "the fetched block fills the gap in the copy");
    }

    #[test]
    fn a_window_longer_than_one_read_of_the_local_copy_is_read_whole() {
        // With blocks of 64 KiB the copy is read 16 blocks at a time. Reading the last block first makes a window of
        // 32 blocks that ends at the block asked for.
        let page_size = 65536;
        let (copy, _) = HeldCopy::new(page_size, 40, &[]);
        let (mut client, _) = scripted(0, page_size, 40);
        let mut stats = Stats::default();
        let mut opening = options(Some(32));
        opening.create = false;
        let mut db = open(&mut client, opening, Some(Box::new(copy)), &mut stats).unwrap();

        assert_eq!(
            byte_of(&mut db, &mut client, page_size, 39, &mut stats),
            0xc0,
            "block 39 must come from the copy, not be zeros"
        );
        assert_eq!(stats.fetches, 0, "the copy holds every block");
        assert_eq!(stats.local_blocks_read, 32);
    }

    /// A local copy of database "db" under `scope` with `data_id`, current at version 0, holding all its blocks.
    fn held_under(scope: &str, data_id: &[u8], page_count: u64) -> (HeldCopy, HeldBlocks) {
        let (mut copy, held) = HeldCopy::new(PAGE, page_count, &[]);
        copy.head.scope = scope.into();
        copy.head.data_id = data_id.to_vec();
        (copy, held)
    }

    /// The scope [0x5d; 3] in base64url, as the copy names it.
    const SCOPE: &str = "XV1d";

    #[test]
    fn a_copy_under_the_servers_scope_with_the_databases_data_id_is_used() {
        // As after a new key took over the database: the server sends the scope and data_id the copy was written
        // under, though the subject is another.
        let (copy, _) = held_under(SCOPE, &[0xdd; 16], 4);
        let (mut client, _) = scripted_naming(PAGE, 4, PAGE as usize, 0, vec![0x5d; 3], vec![0xdd; 16]);
        let mut stats = Stats::default();
        let mut opening = options(None);
        opening.create = false;
        let mut db = open(&mut client, opening, Some(Box::new(copy)), &mut stats).unwrap();
        assert_eq!(stats.fetches, 0, "every block comes from the copy");
        assert_eq!(byte_of(&mut db, &mut client, PAGE, 3, &mut stats), 0xc0);
    }

    #[test]
    fn a_copy_of_another_database_is_cleared_not_used() {
        for (scope, data_id, why) in [
            (SCOPE, vec![0xee; 16], "another data_id: the database was created anew"),
            ("subject", vec![0xdd; 16], "another scope"),
            (SCOPE, Vec::new(), "no data_id: written with a server that sends none"),
        ] {
            let (copy, held) = held_under(scope, &data_id, 4);
            let (mut client, _) = scripted_naming(PAGE, 4, PAGE as usize, 0, vec![0x5d; 3], vec![0xdd; 16]);
            let mut stats = Stats::default();
            let mut opening = options(None);
            opening.create = false;
            let mut db = open(&mut client, opening, Some(Box::new(copy)), &mut stats).unwrap();
            assert_eq!(byte_of(&mut db, &mut client, PAGE, 3, &mut stats), 0x5a, "{why}");
            assert!(stats.fetches > 0, "{why}: the blocks come from the server");
            // Natively the copy is written on a background thread, which finishes its writes when it is dropped.
            drop(db);
            let blocks = held.lock().unwrap();
            assert!(
                !blocks.is_empty() && blocks.values().all(|block| block[0] == 0x5a),
                "{why}: the copy was cleared and holds the server's blocks"
            );
        }
    }

    #[test]
    fn a_scope_or_data_id_longer_than_the_protocol_allows_is_refused() {
        // Both become part of the local copy: the scope of its name, the data_id of its head.
        for (cache_scope, data_id) in [(vec![1; 65], Vec::new()), (Vec::new(), vec![1; 65])] {
            let (mut client, _) = scripted_naming(PAGE, 0, PAGE as usize, 0, cache_scope, data_id);
            let err = open(&mut client, options(None), None, &mut Stats::default())
                .err()
                .expect("must be refused");
            assert!(matches!(err, ClientError::Protocol(_)), "{err:?}");
        }
        let (mut client, _) = scripted_naming(PAGE, 0, PAGE as usize, 0, vec![1; 64], vec![1; 64]);
        open(&mut client, options(None), None, &mut Stats::default()).expect("64 bytes each are allowed");
    }

    #[test]
    fn block_list_splits_into_runs() {
        assert_eq!(super::runs(&[]), vec![]);
        assert_eq!(super::runs(&[7]), vec![(7, 1)]);
        assert_eq!(super::runs(&[0, 1, 2]), vec![(0, 3)]);
        assert_eq!(super::runs(&[0, 1, 4, 9, 10]), vec![(0, 2), (4, 1), (9, 2)]);
    }
}
