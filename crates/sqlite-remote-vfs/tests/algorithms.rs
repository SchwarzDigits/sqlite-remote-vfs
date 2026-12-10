//! Logins with ML-DSA-87 and with the composite of ML-DSA-87 and ECDSA on P-384, against a running server. They need
//! `SQLITE_REMOTE_TEST_URL` and are skipped without it. Each test uses a random key and therefore its own subject.

mod pq_keys;

use std::sync::Arc;

use pq_keys::{CompositeKey, MlDsaKey};
use rusqlite::{Connection, ErrorCode, OpenFlags};
use sqlite_remote_vfs::{Config, RemoteVfs, Server, Signer, Store};

fn server_url() -> Option<String> {
    let url = std::env::var("SQLITE_REMOTE_TEST_URL").ok();
    if url.is_none() {
        eprintln!("skipped: SQLITE_REMOTE_TEST_URL is not set");
    }
    url
}

fn register(url: &str, signer: &Arc<dyn Signer>) -> Result<RemoteVfs, sqlite_remote_vfs::Error> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).unwrap();
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    RemoteVfs::register(
        &format!("algorithms-{name}"),
        Config::new(Store::Server(Server::new(url, signer.clone()))),
    )
}

fn open(vfs: &RemoteVfs) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags_and_vfs("db", flags, vfs.name())?;
    let _: String = conn.query_row("PRAGMA journal_mode = MEMORY", [], |row| row.get(0))?;
    Ok(conn)
}

/// Writes with `signer`, then reads back through a second registration of the same key: both log in to the same
/// subject.
fn round_trip(signer: Arc<dyn Signer>) {
    let Some(url) = server_url() else { return };
    {
        let vfs = register(&url, &signer).expect("the login succeeds");
        let conn = open(&vfs).unwrap();
        conn.execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('written');")
            .unwrap();
    }
    let vfs = register(&url, &signer).expect("the login succeeds again");
    let conn = open(&vfs).unwrap();
    let value: String = conn.query_row("SELECT v FROM t", [], |row| row.get(0)).unwrap();
    assert_eq!(value, "written");
}

#[test]
fn ml_dsa_87_logs_in() {
    round_trip(MlDsaKey::fresh());
}

#[test]
fn composite_logs_in() {
    round_trip(CompositeKey::fresh());
}

#[test]
fn a_signature_under_another_context_is_refused() {
    let Some(url) = server_url() else { return };
    for signer in [
        MlDsaKey::under(b""),
        CompositeKey::under(b""),
        CompositeKey::under(b"another context"),
    ] {
        // The registration does not wait for the answer to the signature: the first open reports it.
        let vfs = register(&url, &signer).expect("the registration sends the login");
        let err = open(&vfs).expect_err("the login fails");
        assert_ne!(
            err.sqlite_error_code(),
            Some(ErrorCode::AuthorizationForStatementDenied),
            "{err}"
        );
    }
}
