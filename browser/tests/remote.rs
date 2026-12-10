//! End-to-end tests in the browser. SQLite runs in this worker and encrypts with SQLite3 Multiple Ciphers. The
//! database file is on the page server. The connection worker holds the WebSocket.
//!
//! Requires a page server and `SQLITE_REMOTE_TEST_URL` at compile time, e.g.
//! `SQLITE_REMOTE_TEST_URL=ws://127.0.0.1:18090/v1/ws ./test.sh`. Without it the tests return immediately and pass,
//! like skipped native tests. The test page is served from 127.0.0.1, so the server must allow that origin.

#![cfg(target_arch = "wasm32")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::{Connection, OpenFlags};
use sqlite_remote_vfs::{Config, Load, RemoteVfs, Signer};
// SQLite compiled to WebAssembly with SQLite3 Multiple Ciphers. Imported so that it is linked.
use sqlite_wasm_rs as _;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

// A commit waits in `Atomics.wait`, which browsers do not allow on the main thread. SQLite therefore runs in a
// dedicated worker.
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

async fn register(url: &str, subject: &Arc<dyn Signer>) -> RemoteVfs {
    let mut config = Config::server(url, subject.clone());
    // An earlier test may still hold the lease if its connection has not closed yet.
    config.takeover = true;
    config.load = Load::Preload;
    // The connection runs in the connection worker. Starting a worker needs the event loop, so registration is async.
    RemoteVfs::register_async(&unique("vfs"), config)
        .await
        .expect("register the VFS")
}

fn open(vfs: &RemoteVfs, db: &str) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags_and_vfs(db, flags, vfs.encrypted_name().as_str())?;
    let hex: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
    conn.pragma_update(None, "key", format!("x'{hex}'"))?;
    let mode: String = conn.query_row("PRAGMA journal_mode = MEMORY", [], |row| row.get(0))?;
    assert_eq!(mode, "memory");
    Ok(conn)
}

fn count(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM t", [], |row| row.get(0)).unwrap()
}

#[wasm_bindgen_test]
async fn database_reopens_from_server() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register(url, &subject).await;
    let conn = open(&vfs, "db").expect("open the database");
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("create");
    for id in 1..=20 {
        conn.execute("INSERT INTO t (id, body) VALUES (?1, ?2)", (id, format!("row {id}")))
            .expect("insert");
    }
    assert_eq!(count(&conn), 20);
    drop(conn);

    // The browser stores nothing of the database. A new VFS reads it from the server.
    let reader = register(url, &subject).await;
    let conn = open(&reader, "db").expect("reopen");
    assert_eq!(count(&conn), 20, "all rows must be read back from the server");
    let body: String = conn
        .query_row("SELECT body FROM t WHERE id = 7", [], |row| row.get(0))
        .expect("read");
    assert_eq!(body, "row 7");
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(integrity, "ok");
}

#[wasm_bindgen_test]
async fn each_insert_is_one_commit() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register(url, &subject).await;
    let conn = open(&vfs, "db").expect("open the database");
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        .expect("create");

    let before = vfs.stats();
    for id in 1..=5 {
        conn.execute("INSERT INTO t VALUES (?1)", [id]).expect("insert");
    }
    let stats = vfs.stats();
    assert_eq!(
        stats.commits,
        before.commits + 5,
        "each autocommit INSERT must be one acknowledged commit"
    );
    assert!(stats.committed_blocks > before.committed_blocks);
    // A commit is counted only after the server acknowledged it, so the count above shows that all five reached the
    // server. The commit time must be measured too. A commit to a server on the same machine can take less than a
    // millisecond, so this needs a clock with sub-millisecond resolution.
    assert!(stats.commit_time > before.commit_time, "commit time must be measured");
}

/// WAL never takes effect, also in exclusive locking mode, where SQLite needs no shared memory for it: the commits
/// would stay in a WAL file in memory, and the header written on the switch would leave a database that no other
/// connection opens. A request for WAL answers the current mode, as SQLite does where WAL is not available.
#[wasm_bindgen_test]
async fn wal_is_refused_also_in_exclusive_locking_mode() {
    let Some(url) = SERVER else { return };
    let subject = common::key();

    let vfs = register(url, &subject).await;
    let conn = open(&vfs, "db").expect("open the database");
    let locking: String = conn
        .query_row("PRAGMA locking_mode = EXCLUSIVE", [], |r| r.get(0))
        .unwrap();
    assert_eq!(locking, "exclusive");
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "memory", "the mode set by open() stays");
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1); INSERT INTO t VALUES (2);")
        .expect("write");
    assert_eq!(vfs.stats().commits, 3, "every transaction is committed to the server");

    // A crash: no close. The next VFS opens what the server has.
    std::mem::forget(conn);
    let reader = register(url, &subject).await;
    let conn = open(&reader, "db").expect("reopen");
    assert_eq!(count(&conn), 2);
}

/// SQLite reads a table's newest rows backwards. Loading on demand, a fetch for a missing block also takes the missing
/// blocks before it when those after it are already there, so reading the newest rows takes a few fetches, not one a
/// page.
#[wasm_bindgen_test]
async fn newest_rows_on_demand_take_few_fetches() {
    let Some(url) = SERVER else { return };
    let subject = common::key();
    let vfs = register(url, &subject).await;
    let conn = open(&vfs, "db").expect("open the database");
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB); BEGIN;")
        .expect("create");
    for id in 1..=400i64 {
        conn.execute("INSERT INTO t (id, body) VALUES (?1, randomblob(3000))", [id])
            .expect("insert");
    }
    conn.execute_batch("COMMIT").expect("commit");
    drop(conn);
    drop(vfs);

    let mut config = Config::server(url, subject.clone());
    config.takeover = true;
    config.load = Load::OnDemand { blocks_per_fetch: 16 };
    let vfs = RemoteVfs::register_async(&unique("vfs"), config)
        .await
        .expect("register the VFS");
    let conn = open(&vfs, "db").expect("reopen the database");
    let before = vfs.stats().fetches;
    let ids: Vec<i64> = conn
        .prepare("SELECT id FROM t ORDER BY id DESC LIMIT 50")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(ids, (351..=400).rev().collect::<Vec<i64>>());
    let fetches = vfs.stats().fetches - before;
    // This build's pages are 8 KB, two blocks each: 50 rows of 3000 bytes are 25 pages, 50 blocks. At 16 blocks a
    // fetch, four fetches and perhaps one for an interior page.
    assert!(fetches <= 6, "{fetches} fetches for the newest 50 rows");
}
