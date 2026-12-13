//! Local copy in IndexedDB. The connection worker writes the acknowledged blocks to it. Reads are served from it, so
//! reopening a database with an up-to-date local copy fetches nothing from the server.
//!
//! Requires a page server and `SQLITE_REMOTE_TEST_URL` at compile time, see `remote.rs`.

#![cfg(target_arch = "wasm32")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::{Connection, OpenFlags};
use sqlite_remote_vfs::{Cache, Load, Memory, RemoteVfs, Signer};
use sqlite_wasm_rs as _;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const KEY: [u8; 32] = [0x11; 32];
const SERVER: Option<&str> = option_env!("SQLITE_REMOTE_TEST_URL");

fn unique(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let mut random = [0u8; 4];
    getrandom::fill(&mut random).unwrap();
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

async fn register(url: &str, subject: &Arc<dyn Signer>, cache: Cache) -> RemoteVfs {
    let mut config = common::config(url, subject, cache);
    config.takeover = true;
    config.load = Load::Preload;
    RemoteVfs::register_async(&unique("vfs"), config)
        .await
        .expect("register the VFS")
}

fn open(vfs: &RemoteVfs) -> Connection {
    open_named(vfs, "db")
}

fn open_named(vfs: &RemoteVfs, name: &str) -> Connection {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags_and_vfs(name, flags, vfs.encrypted_name().as_str()).expect("open");
    let hex: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
    conn.pragma_update(None, "key", format!("x'{hex}'")).expect("key");
    let _: String = conn
        .query_row("PRAGMA journal_mode = MEMORY", [], |row| row.get(0))
        .expect("journal in memory");
    conn
}

fn count(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM t", [], |row| row.get(0)).unwrap()
}

#[wasm_bindgen_test]
async fn large_blocks_are_preloaded_from_the_local_copy() {
    let Some(url) = SERVER else { return };
    let subject = common::key();
    // With 8192-byte blocks, 256 blocks do not fit the bridge buffer of 2 MiB, so the copy must be read in smaller
    // pieces.
    let configure = || {
        let mut config = common::config(url, &subject, Cache::Browser);
        config.takeover = true;
        config.load = Load::Preload;
        config.page_size = 8192;
        config
    };
    let vfs = RemoteVfs::register_async(&unique("vfs"), configure())
        .await
        .expect("register the VFS");
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)")
        .expect("create");
    conn.execute_batch("BEGIN").expect("begin");
    for id in 1..=3000 {
        conn.execute("INSERT INTO t VALUES (?1, randomblob(1000))", [id])
            .expect("insert");
    }
    conn.execute_batch("COMMIT").expect("commit");
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |row| row.get(0)).unwrap();
    assert!(
        pages > 256,
        "the database must exceed one bridge buffer, has {pages} pages"
    );
    drop(conn);
    drop(vfs);

    let again = RemoteVfs::register_async(&unique("vfs"), configure())
        .await
        .expect("register the VFS");
    let conn = open(&again);
    assert_eq!(count(&conn), 3000);
    let stats = again.stats();
    assert_eq!(stats.fetches, 0, "the local copy holds every block: {stats:?}");
    assert_eq!(stats.local_blocks_read, pages as u64, "{stats:?}");
}

#[wasm_bindgen_test]
async fn current_local_copy_avoids_fetches() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register(url, &subject, Cache::Browser).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("create");
    for id in 1..=30 {
        conn.execute("INSERT INTO t VALUES (?1, ?2)", (id, format!("row {id}")))
            .expect("insert");
    }
    assert_eq!(count(&conn), 30);
    assert!(vfs.stats().local_writes > 0, "local copy must have been written");
    drop(conn);
    drop(vfs);

    // Same database again. The local copy holds every block.
    let again = register(url, &subject, Cache::Browser).await;
    let conn = open(&again);
    assert_eq!(count(&conn), 30, "all rows must be read back");
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");

    let stats = again.stats();
    assert_eq!(stats.fetches, 0, "no fetch expected with an up-to-date local copy");
    assert!(stats.local_blocks_read > 0, "blocks must be read from the local copy");
    assert_eq!(stats.local_failures, 0);
}

#[wasm_bindgen_test]
async fn local_copy_of_other_subject_is_ignored() {
    let Some(url) = SERVER else { return };

    let vfs = register(url, &common::key(), Cache::Browser).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        .expect("create");
    conn.execute_batch("INSERT INTO t VALUES (1), (2), (3)")
        .expect("insert");
    drop(conn);
    drop(vfs);

    // Another subject has its own local copy. None of the first subject's rows may appear.
    let elsewhere = register(url, &common::key(), Cache::Browser).await;
    let conn = open(&elsewhere);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        .expect("create");
    assert_eq!(count(&conn), 0, "new subject must start with an empty table");
}

#[wasm_bindgen_test]
async fn reopen_without_local_copy_fetches_from_server() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register(url, &subject, Cache::None).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        .expect("create");
    conn.execute_batch("INSERT INTO t VALUES (1), (2)").expect("insert");
    drop(conn);
    drop(vfs);

    let again = register(url, &subject, Cache::None).await;
    let conn = open(&again);
    assert_eq!(count(&conn), 2);
    assert!(again.stats().fetches > 0, "blocks must be fetched from the server");
    assert_eq!(again.stats().local_blocks_read, 0);
}

/// Registers a VFS with a local copy, on-demand loading and a memory limit of `blocks` blocks. Nothing is preloaded.
/// Evicted blocks are reloaded from IndexedDB.
async fn register_capped(url: &str, subject: &Arc<dyn Signer>, blocks: u64) -> RemoteVfs {
    let mut config = common::config(url, subject, Cache::Browser);
    config.takeover = true;
    config.load = Load::OnDemand { blocks_per_fetch: 8 };
    config.memory = Memory::Blocks(blocks);
    RemoteVfs::register_async(&unique("vfs"), config)
        .await
        .expect("register the VFS")
}

#[wasm_bindgen_test]
async fn evicted_blocks_reload_from_indexeddb() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    // Memory limit of 16 blocks. The database is many times larger.
    let vfs = register_capped(url, &subject, 16).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB)")
        .expect("create");
    conn.execute_batch("BEGIN").expect("begin");
    for id in 1..=300 {
        conn.execute("INSERT INTO t VALUES (?1, randomblob(400))", [id])
            .expect("insert");
    }
    conn.execute_batch("COMMIT").expect("commit");
    let written = vfs.stats();

    // A full table scan needs far more blocks than fit in memory, so most of them must be reloaded.
    assert_eq!(count(&conn), 300);
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");

    let stats = vfs.stats();
    assert!(stats.evicted_blocks > 0, "blocks must be evicted at this memory limit");
    assert!(
        stats.local_blocks_read > written.local_blocks_read,
        "evicted blocks must be reloaded from IndexedDB"
    );
    assert_eq!(stats.fetches, written.fetches, "no fetch from the server expected");
    assert_eq!(stats.local_failures, 0);
}

#[wasm_bindgen_test]
async fn evicted_block_reloads_as_committed() {
    // The local copy is written after the commit, and the commit does not wait for that write. If a read from the
    // local copy could overtake it, an evicted block would be reloaded with its content from before the commit.
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register_capped(url, &subject, 8).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB)")
        .expect("create");
    conn.execute_batch("BEGIN").expect("begin");
    for id in 1..=200 {
        conn.execute("INSERT INTO t VALUES (?1, randomblob(400))", [id])
            .expect("insert");
    }
    conn.execute_batch("COMMIT").expect("commit");

    for round in 1..=5i64 {
        conn.execute("UPDATE t SET payload = randomblob(?1) WHERE id = 1", [round * 100])
            .expect("change one row");
        // The table scan evicts the blocks that were just committed.
        assert_eq!(count(&conn), 200);
        let length: i64 = conn
            .query_row("SELECT length(payload) FROM t WHERE id = 1", [], |row| row.get(0))
            .expect("read it back");
        assert_eq!(length, round * 100, "reloaded block must have the committed content");
    }
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    assert!(
        vfs.stats().evicted_blocks > 0,
        "blocks must be evicted at this memory limit"
    );
}

#[wasm_bindgen_test]
async fn local_copy_fills_during_on_demand_loading() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register_capped(url, &subject, 64).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("create");
    for id in 1..=60 {
        conn.execute("INSERT INTO t VALUES (?1, ?2)", (id, format!("row {id}")))
            .expect("insert");
    }
    assert_eq!(count(&conn), 60);
    drop(conn);
    drop(vfs);

    // Nothing was preloaded, but the local copy holds every committed block.
    let again = register_capped(url, &subject, 64).await;
    let conn = open(&again);
    assert_eq!(count(&conn), 60);
    let stats = again.stats();
    assert_eq!(stats.fetches, 0, "no fetch expected with a complete local copy");
    assert!(stats.local_blocks_read > 0, "blocks must be read from the local copy");
}

#[wasm_bindgen_test]
async fn stale_local_copy_is_caught_up() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register(url, &subject, Cache::Browser).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB)")
        .expect("create");
    conn.execute_batch("BEGIN").expect("begin");
    for id in 1..=400 {
        conn.execute("INSERT INTO t VALUES (?1, randomblob(400))", [id])
            .expect("insert");
    }
    conn.execute_batch("COMMIT").expect("commit");
    drop(conn);
    drop(vfs);

    // A second VFS commits one row. It uses no local copy, so the copy in IndexedDB stays at the older version.
    let elsewhere = {
        let mut config = common::config(url, &subject, Cache::None);
        config.takeover = true;
        RemoteVfs::register_async(&unique("vfs"), config)
            .await
            .expect("register the VFS")
    };
    let conn = open(&elsewhere);
    conn.execute("INSERT INTO t VALUES (9001, randomblob(400))", [])
        .expect("insert through the second VFS");
    drop(conn);
    drop(elsewhere);

    let again = register(url, &subject, Cache::Browser).await;
    let conn = open(&again);
    assert_eq!(count(&conn), 401, "row from the second VFS must be visible");
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");

    let stats = again.stats();
    assert_eq!(stats.caught_up, 1, "local copy must be caught up once");
    assert!(stats.forgotten_blocks > 0, "catch-up must remove the changed blocks");
    assert!(
        stats.fetched_blocks < stats.local_blocks_read / 4,
        "only changed blocks may be fetched: {} fetched, {} read from the local copy",
        stats.fetched_blocks,
        stats.local_blocks_read
    );
}

async fn register_on_demand(url: &str, subject: &Arc<dyn Signer>) -> RemoteVfs {
    let mut config = common::config(url, subject, Cache::Browser);
    config.takeover = true;
    config.load = Load::OnDemand { blocks_per_fetch: 8 };
    RemoteVfs::register_async(&unique("vfs"), config)
        .await
        .expect("register the VFS")
}

#[wasm_bindgen_test]
async fn gaps_left_by_another_instance_are_fetched_on_demand() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register_on_demand(url, &subject).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB)")
        .expect("create");
    conn.execute_batch("BEGIN").expect("begin");
    for id in 1..=400 {
        conn.execute("INSERT INTO t VALUES (?1, randomblob(400))", [id])
            .expect("insert");
    }
    conn.execute_batch("COMMIT").expect("commit");
    drop(conn);
    drop(vfs);

    // A second VFS without a local copy changes the newest rows, which lie in the last blocks of the file.
    let elsewhere = {
        let mut config = common::config(url, &subject, Cache::None);
        config.takeover = true;
        RemoteVfs::register_async(&unique("vfs"), config)
            .await
            .expect("register the VFS")
    };
    let conn = open(&elsewhere);
    conn.execute("UPDATE t SET payload = randomblob(400) WHERE id > 390", [])
        .expect("change rows through the second VFS");
    drop(conn);
    drop(elsewhere);

    // The catch-up removes the changed blocks from the copy in IndexedDB. Nothing follows the last block, so the
    // window for it starts behind it, on a run that the copy holds, and ends at the gap.
    let again = register_on_demand(url, &subject).await;
    let conn = open(&again);
    let newest: i64 = conn
        .query_row("SELECT length(payload) FROM t WHERE id = 400", [], |row| row.get(0))
        .expect("read the newest row");
    assert_eq!(newest, 400);
    assert_eq!(count(&conn), 400);
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    let stats = again.stats();
    assert_eq!(stats.caught_up, 1, "local copy must be caught up once");
    assert!(stats.fetches > 0, "the changed blocks must be fetched");
}

#[wasm_bindgen_test]
async fn local_copy_is_used_again_after_close_in_same_vfs() {
    let Some(url) = SERVER else { return };
    let subject = common::key();
    let vfs = register(url, &subject, Cache::Browser).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("create");
    for id in 1..=30 {
        conn.execute("INSERT INTO t VALUES (?1, ?2)", (id, format!("row {id}")))
            .expect("insert");
    }
    drop(conn);

    // Opened again through the same VFS: the local copy must still be in use.
    let before = vfs.stats();
    let conn = open(&vfs);
    assert_eq!(count(&conn), 30);
    let stats = vfs.stats();
    assert_eq!(
        stats.fetches, before.fetches,
        "no fetch expected with a current local copy"
    );
    assert!(
        stats.local_blocks_read > before.local_blocks_read,
        "blocks must be read from the local copy"
    );
}

#[wasm_bindgen_test]
async fn deletion_by_the_server_does_not_bring_back_the_local_copy() {
    // The server deletes unused databases on its own. The local copy in IndexedDB stays and must not come back.
    let Some(url) = SERVER else { return };
    let subject = common::key();
    let vfs = register(url, &subject, Cache::Browser).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("create");
    for id in 1..=20 {
        conn.execute("INSERT INTO t VALUES (?1, 'row')", [id]).expect("insert");
    }
    drop(conn);
    drop(vfs);

    // Deleted by an instance without the local copy, as by the server.
    let deleter = register(url, &subject, Cache::None).await;
    deleter.delete_database("db").expect("delete");
    drop(deleter);

    let vfs = register(url, &subject, Cache::Browser).await;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let err = Connection::open_with_flags_and_vfs("db", flags, vfs.encrypted_name().as_str())
        .and_then(|conn| conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get::<_, i64>(0)))
        .expect_err("the database was deleted");
    assert_eq!(err.sqlite_error_code(), Some(rusqlite::ErrorCode::CannotOpen), "{err}");

    let conn = open(&vfs);
    let tables: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
        .unwrap();
    assert_eq!(tables, 0, "the database created anew is empty");
    assert_eq!(
        vfs.stats().local_blocks_read,
        0,
        "nothing is read from the old local copy"
    );
}

#[wasm_bindgen_test]
async fn delete_removes_database_and_indexeddb_copy() {
    let Some(url) = SERVER else { return };
    let subject = common::key();
    let before = common::indexed_databases().await.expect("list IndexedDB databases");
    let vfs = register(url, &subject, Cache::Browser).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("create");
    conn.execute("INSERT INTO t VALUES (1, 'row')", []).expect("insert");
    drop(conn);
    // The connection worker writes the local copy asynchronously. Opening the database once more reads the copy,
    // which waits for the pending writes, so afterwards the copy exists in IndexedDB.
    drop(open(&vfs));
    // Named under the server's cache scope, or with a server that sends none under the subject: the one copy that
    // came with this key.
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    let copies: Vec<_> = names
        .iter()
        .filter(|name| name.starts_with("sqlite-remote-vfs-cache") && name.ends_with("/db"))
        .filter(|name| !before.contains(name))
        .collect();
    assert_eq!(copies.len(), 1, "local copy must exist before the deletion: {names:?}");
    let copy_name = copies[0].clone();

    vfs.delete_database("db").expect("delete database");
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    assert!(!names.contains(&copy_name), "local copy must be deleted: {names:?}");

    // Opened again: the database is empty.
    let conn = open(&vfs);
    let tables: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
        .unwrap();
    assert_eq!(tables, 0, "recreated database must be empty");
}

/// Once the server sends a cache scope, the VFS keeps its copies under it, and deletes the copies named after a
/// subject: sqlite-remote-vfs up to 0.7.3 named them so, and they would never be found again. With a server that
/// sends no scope, the copies stay under the subject.
#[wasm_bindgen_test]
async fn copies_named_after_a_subject_go_once_the_server_sends_a_scope() {
    let Some(url) = SERVER else { return };
    let left = format!(
        "sqlite-remote-vfs-cache-{}/db",
        sqlite_remote_vfs::subject(&*common::key())
    );
    common::create_indexed_database(&left)
        .await
        .expect("create the old copy");
    let subject = common::key();
    let by_subject = format!("sqlite-remote-vfs-cache-{}/db", sqlite_remote_vfs::subject(&*subject));
    let before = common::indexed_databases().await.expect("list IndexedDB databases");
    assert!(before.contains(&left), "{before:?}");

    let vfs = register(url, &subject, Cache::Browser).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        .expect("create");
    drop(conn);
    // Opening once more waits for the copy's pending writes.
    drop(open(&vfs));
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    let scoped = names
        .iter()
        .any(|name| name.starts_with("sqlite-remote-vfs-cache/") && name.ends_with("/db") && !before.contains(name));
    if scoped {
        assert!(!names.contains(&left), "the old copy is deleted: {names:?}");
        assert!(!names.contains(&by_subject), "{names:?}");
    } else {
        assert!(
            names.contains(&by_subject),
            "without a scope, the copy is named after the subject: {names:?}"
        );
        assert!(names.contains(&left), "and the old copy stays: {names:?}");
    }
}

/// Two databases under one key, open at the same time through two VFSes, as an application with two databases has
/// them. Each keeps its own local copy.
#[wasm_bindgen_test]
async fn two_databases_of_one_key_keep_their_own_copies() {
    let Some(url) = SERVER else { return };
    let subject = common::key();
    let databases = [("first", 10), ("second", 20)];

    let first = register(url, &subject, Cache::Browser).await;
    let second = register(url, &subject, Cache::Browser).await;
    for ((name, rows), vfs) in databases.iter().zip([&first, &second]) {
        let conn = open_named(vfs, name);
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
            .expect("create");
        for id in 1..=*rows {
            conn.execute("INSERT INTO t VALUES (?1, ?2)", (id, format!("row {id}")))
                .expect("insert");
        }
    }
    // The connection workers write the local copies asynchronously. Opening each database once more reads its copy,
    // which waits for the pending writes.
    for ((name, _), vfs) in databases.iter().zip([&first, &second]) {
        drop(open_named(vfs, name));
    }
    drop((first, second));

    for (name, rows) in databases {
        let vfs = register(url, &subject, Cache::Browser).await;
        let conn = open_named(&vfs, name);
        assert_eq!(count(&conn), rows, "{name}: all rows must be read back");
        let stats = vfs.stats();
        assert_eq!(
            stats.fetches, 0,
            "{name}: no fetch expected, its local copy must be complete"
        );
        assert!(
            stats.local_blocks_read > 0,
            "{name}: blocks must be read from the local copy"
        );
    }
}

/// Copy name of database `name` under namespace `namespace`.
fn copy_under(namespace: &str, name: &str) -> String {
    format!("sqlite-remote-vfs-copy/{namespace}/{name}")
}

/// Creates database "db" with `rows` rows through a VFS with a cache under `namespace`, and waits until its copy is
/// written.
async fn fill_under(url: &str, subject: &Arc<dyn Signer>, namespace: &str, rows: i64) {
    let vfs = register(url, subject, Cache::BrowserNamespace(namespace.into())).await;
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("create");
    for id in 1..=rows {
        conn.execute("INSERT INTO t VALUES (?1, ?2)", (id, format!("row {id}")))
            .expect("insert");
    }
    drop(conn);
    // Opening once more waits for the copy's pending writes.
    drop(open(&vfs));
}

/// Two devices in one browser, each with its own key and namespace, and a database of the same name. The application
/// deletes one device's copy by namespace and name, with no VFS registered: the other device's copy stays and is
/// still used.
#[wasm_bindgen_test]
async fn a_copy_under_a_namespace_is_deleted_by_its_name_and_the_other_namespace_keeps_its_own() {
    let Some(url) = SERVER else { return };
    let (first, second) = (common::key(), common::key());
    let (here, there) = (unique("device"), unique("device"));
    fill_under(url, &first, &here, 10).await;
    fill_under(url, &second, &there, 20).await;
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    assert!(names.contains(&copy_under(&here, "db")), "{names:?}");
    assert!(names.contains(&copy_under(&there, "db")), "{names:?}");

    let vfs = register(url, &first, Cache::BrowserNamespace(here.clone())).await;
    assert_eq!(count(&open(&vfs)), 10);
    assert_eq!(vfs.stats().fetches, 0, "the copy under the namespace must be used");
    drop(vfs);

    sqlite_remote_vfs::delete_browser_cache(&here, "db")
        .await
        .expect("delete the copy");
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    assert!(
        !names.contains(&copy_under(&here, "db")),
        "the copy must be gone: {names:?}"
    );
    assert!(
        names.contains(&copy_under(&there, "db")),
        "the other copy must stay: {names:?}"
    );
    sqlite_remote_vfs::delete_browser_cache(&here, "db")
        .await
        .expect("deleting a copy that is not there succeeds");

    let vfs = register(url, &first, Cache::BrowserNamespace(here.clone())).await;
    assert_eq!(count(&open(&vfs)), 10, "the database itself stays on the server");
    assert!(
        vfs.stats().fetches > 0,
        "without its copy, the database comes from the server"
    );
    let vfs = register(url, &second, Cache::BrowserNamespace(there.clone())).await;
    assert_eq!(count(&open(&vfs)), 20);
    assert_eq!(vfs.stats().fetches, 0, "the other copy must still be used");
}

/// The copy is deleted while a database reads from it, because its blocks do not fit in memory. The database goes on
/// with the server: the blocks it would have reloaded from the copy come from the server, it can commit, and a later
/// instance under the namespace reads all rows.
#[wasm_bindgen_test]
async fn deleting_the_copy_of_an_open_database_leaves_the_database_working() {
    let Some(url) = SERVER else { return };
    let subject = common::key();
    let namespace = unique("device");
    let mut config = common::config(url, &subject, Cache::BrowserNamespace(namespace.clone()));
    config.takeover = true;
    config.load = Load::OnDemand { blocks_per_fetch: 8 };
    config.memory = Memory::Blocks(16);
    let vfs = RemoteVfs::register_async(&unique("vfs"), config)
        .await
        .expect("register the VFS");
    let conn = open(&vfs);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, payload BLOB)")
        .expect("create");
    conn.execute_batch("BEGIN").expect("begin");
    for id in 1..=300 {
        conn.execute("INSERT INTO t VALUES (?1, randomblob(400))", [id])
            .expect("insert");
    }
    conn.execute_batch("COMMIT").expect("commit");
    assert_eq!(count(&conn), 300);
    let before = vfs.stats();
    assert!(
        before.local_blocks_read > 0,
        "evicted blocks are reloaded from the copy"
    );

    // The connection worker has the copy open. It closes it, so the deletion completes.
    sqlite_remote_vfs::delete_browser_cache(&namespace, "db")
        .await
        .expect("delete the copy of the open database");
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    assert!(
        !names.contains(&copy_under(&namespace, "db")),
        "the copy must be gone: {names:?}"
    );

    // SQLite keeps the pages of the last scan in its own cache. Without them, the scan reads through the VFS again.
    conn.execute_batch("PRAGMA shrink_memory")
        .expect("drop SQLite's page cache");
    assert_eq!(count(&conn), 300);
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    let after = vfs.stats();
    assert!(
        after.fetches > before.fetches,
        "the blocks no longer in the copy come from the server: before {before:?}, after {after:?}"
    );
    conn.execute("INSERT INTO t VALUES (301, randomblob(400))", [])
        .expect("commit after the deletion");
    drop(conn);
    drop(vfs);

    let vfs = register(url, &subject, Cache::BrowserNamespace(namespace)).await;
    let conn = open(&vfs);
    assert_eq!(count(&conn), 301);
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");
}

/// `delete_browser_caches` deletes the copies of all databases under a namespace, and only those.
#[wasm_bindgen_test]
async fn all_copies_of_a_namespace_are_deleted_at_once() {
    let Some(url) = SERVER else { return };
    let subject = common::key();
    let (namespace, other) = (unique("device"), unique("device"));
    let elsewhere = common::key();
    for (subject, namespace, name) in [
        (&subject, &namespace, "first"),
        (&subject, &namespace, "second"),
        (&elsewhere, &other, "first"),
    ] {
        let vfs = register(url, subject, Cache::BrowserNamespace(namespace.clone())).await;
        let conn = open_named(&vfs, name);
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
            .expect("create");
        drop(conn);
        // Opening once more waits for the copy's pending writes.
        drop(open_named(&vfs, name));
    }
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    for name in ["first", "second"] {
        assert!(names.contains(&copy_under(&namespace, name)), "{names:?}");
    }

    sqlite_remote_vfs::delete_browser_caches(&namespace)
        .await
        .expect("delete the copies of the namespace");
    let names = common::indexed_databases().await.expect("list IndexedDB databases");
    let prefix = copy_under(&namespace, "");
    assert!(!names.iter().any(|name| name.starts_with(&prefix)), "{names:?}");
    assert!(
        names.contains(&copy_under(&other, "first")),
        "the other namespace keeps its copy: {names:?}"
    );
}

#[wasm_bindgen_test]
async fn a_namespace_must_not_be_empty_or_contain_a_slash() {
    for namespace in ["", "a/b"] {
        assert!(
            sqlite_remote_vfs::delete_browser_cache(namespace, "db").await.is_err(),
            "{namespace:?}"
        );
        assert!(
            sqlite_remote_vfs::delete_browser_caches(namespace).await.is_err(),
            "{namespace:?}"
        );
        let Some(url) = SERVER else { continue };
        let config = common::config(url, &common::key(), Cache::BrowserNamespace(namespace.into()));
        let Err(refused) = RemoteVfs::register_async(&unique("vfs"), config).await else {
            panic!("a VFS with namespace {namespace:?} must be refused");
        };
        assert!(refused.to_string().contains("invalid namespace"), "{refused}");
    }
}
