//! A server that admits registered keys alone, with the bound of a registration. The tests register their keys
//! through the server's administration listener, over mutual TLS. They need:
//!
//! - `SQLITE_REMOTE_TEST_REGISTERED_URL`: the WebSocket URL of a server started with
//!   `SQLITE_REMOTE_REQUIRE_REGISTERED_KEY=true`;
//! - `SQLITE_REMOTE_TEST_ADMIN_ADDR`: the host and port of its administration listener, e.g. `127.0.0.1:18095`;
//! - `SQLITE_REMOTE_TEST_ADMIN_CA_FILE`, `SQLITE_REMOTE_TEST_ADMIN_CERT_FILE` and `SQLITE_REMOTE_TEST_ADMIN_KEY_FILE`:
//!   the CA of the listener's certificate, and the admitted client's certificate and key, in PEM.
//!
//! They are skipped without them. The start-server action of CI sets them up.

mod pq_keys;

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pq_keys::CompositeKey;
use rusqlite::{Connection, ErrorCode, OpenFlags};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sqlite_remote_vfs::{Cache, Config, Failure, RemoteVfs, Server, Signer, Store, Usage};

struct Setup {
    url: String,
    admin: Admin,
}

fn setup() -> Option<Setup> {
    let var = |name: &str| std::env::var(name).ok();
    let (Some(url), Some(addr), Some(ca), Some(cert), Some(key)) = (
        var("SQLITE_REMOTE_TEST_REGISTERED_URL"),
        var("SQLITE_REMOTE_TEST_ADMIN_ADDR"),
        var("SQLITE_REMOTE_TEST_ADMIN_CA_FILE"),
        var("SQLITE_REMOTE_TEST_ADMIN_CERT_FILE"),
        var("SQLITE_REMOTE_TEST_ADMIN_KEY_FILE"),
    ) else {
        eprintln!(
            "skipped: SQLITE_REMOTE_TEST_REGISTERED_URL and the SQLITE_REMOTE_TEST_ADMIN_* variables are not set"
        );
        return None;
    };
    Some(Setup {
        url,
        admin: Admin::new(addr, &ca, &cert, &key),
    })
}

/// A client of the administration listener: one HTTP/1.1 request per connection, over mutual TLS.
struct Admin {
    addr: String,
    tls: Arc<rustls::ClientConfig>,
}

impl Admin {
    fn new(addr: String, ca: &str, cert: &str, key: &str) -> Admin {
        let mut roots = rustls::RootCertStore::empty();
        for der in CertificateDer::pem_file_iter(ca).unwrap() {
            roots.add(der.unwrap()).unwrap();
        }
        let chain: Vec<_> = CertificateDer::pem_file_iter(cert)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_file(key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .unwrap();
        Admin {
            addr,
            tls: Arc::new(tls),
        }
    }

    /// Sends one request and returns the status and the body.
    fn call(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let host = self.addr.rsplit_once(':').unwrap().0.to_string();
        let name = ServerName::try_from(host).unwrap();
        let tls = rustls::ClientConnection::new(self.tls.clone(), name).unwrap();
        let mut stream = rustls::StreamOwned::new(tls, TcpStream::connect(&self.addr).unwrap());
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            self.addr,
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        // The server closes the connection after the response; a missing close_notify is no failure here.
        let _ = stream.read_to_end(&mut response);
        let response = String::from_utf8(response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, body.to_string())
    }

    fn register(&self, owner: &str, signer: &Arc<dyn Signer>, label: &str, bound: u64) -> (u16, String) {
        let body = format!(
            r#"{{"sig_alg":"SIG_ALG_ML_DSA_87_ECDSA_P384","public_key":"{}","label":"{label}","bound_bytes":{bound}}}"#,
            URL_SAFE_NO_PAD.encode(signer.public_key())
        );
        self.call("PUT", &format!("/v1/owners/{owner}/key"), &body)
    }

    /// Registers signer for owner, replacing the key the owner holds under the same label.
    fn replace(&self, owner: &str, signer: &Arc<dyn Signer>, label: &str) -> (u16, String) {
        let body = format!(
            r#"{{"sig_alg":"SIG_ALG_ML_DSA_87_ECDSA_P384","public_key":"{}","label":"{label}","replace":true}}"#,
            URL_SAFE_NO_PAD.encode(signer.public_key())
        );
        self.call("PUT", &format!("/v1/owners/{owner}/key"), &body)
    }

    fn delete(&self, owner: &str) -> (u16, String) {
        self.call("DELETE", &format!("/v1/owners/{owner}"), "")
    }
}

fn unique(prefix: &str) -> String {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).unwrap();
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}")
}

fn register(url: &str, signer: &Arc<dyn Signer>) -> Result<RemoteVfs, sqlite_remote_vfs::Error> {
    RemoteVfs::register(
        &unique("registered"),
        Config::new(Store::Server(Server::new(url, signer.clone()))),
    )
}

fn register_with_copy(
    url: &str,
    signer: &Arc<dyn Signer>,
    path: &std::path::Path,
) -> Result<RemoteVfs, sqlite_remote_vfs::Error> {
    let mut server = Server::new(url, signer.clone());
    server.cache = Cache::File(path.to_path_buf());
    RemoteVfs::register(&unique("registered"), Config::new(Store::Server(server)))
}

fn rows(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM t", [], |row| row.get(0)).unwrap()
}

fn open(vfs: &RemoteVfs) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags_and_vfs("db", flags, vfs.name())?;
    let _: String = conn.query_row("PRAGMA journal_mode = MEMORY", [], |row| row.get(0))?;
    Ok(conn)
}

/// The server refuses an unregistered key after its signature. The registration does not wait for that answer, so
/// the first request reports it: an open with `SQLITE_AUTH`, another request as access denied.
#[test]
fn an_unregistered_key_is_denied() {
    let Some(setup) = setup() else { return };
    let vfs = register(&setup.url, &CompositeKey::fresh()).expect("the registration sends the login");
    let err = open(&vfs).expect_err("the login is refused");
    assert_eq!(
        err.sqlite_error_code(),
        Some(ErrorCode::AuthorizationForStatementDenied),
        "{err}"
    );

    let vfs = register(&setup.url, &CompositeKey::fresh()).expect("the registration sends the login");
    let err = vfs.usage().expect_err("the login is refused");
    assert!(err.is_access_denied(), "{err}");
}

#[test]
fn a_registered_key_stores() {
    let Some(setup) = setup() else { return };
    let signer = CompositeKey::fresh();
    let owner = unique("owner");
    assert_eq!(setup.admin.register(&owner, &signer, "device-1", 0).0, 200);

    let vfs = register(&setup.url, &signer).expect("the registered key logs in");
    let conn = open(&vfs).unwrap();
    conn.execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('stored');")
        .unwrap();
    let value: String = conn.query_row("SELECT v FROM t", [], |row| row.get(0)).unwrap();
    assert_eq!(value, "stored");
}

#[test]
fn the_owner_holds_one_key() {
    let Some(setup) = setup() else { return };
    let owner = unique("owner");
    assert_eq!(
        setup.admin.register(&owner, &CompositeKey::fresh(), "device-1", 0).0,
        200
    );
    let (status, body) = setup.admin.register(&owner, &CompositeKey::fresh(), "device-2", 0);
    assert_eq!(status, 409, "{body}");
    assert!(
        body.contains(r#""label":"device-1""#),
        "the answer names the label held: {body}"
    );
}

#[test]
fn the_bound_fails_a_commit_as_full() {
    let Some(setup) = setup() else { return };
    let signer = CompositeKey::fresh();
    let owner = unique("owner");
    assert_eq!(setup.admin.register(&owner, &signer, "device-1", 64 * 1024).0, 200);

    let vfs = register(&setup.url, &signer).unwrap();
    let conn = open(&vfs).unwrap();
    conn.execute_batch("CREATE TABLE t (v BLOB)").unwrap();
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |row| row.get(0)).unwrap();
    let page_count: i64 = conn.query_row("PRAGMA page_count", [], |row| row.get(0)).unwrap();
    assert_eq!(
        vfs.usage().unwrap(),
        Usage {
            bound_bytes: Some(64 * 1024),
            used_bytes: (page_count * page_size) as u64
        }
    );
    let err = conn
        .execute("INSERT INTO t VALUES (zeroblob(256 * 1024))", [])
        .expect_err("the commit exceeds the bound");
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::DiskFull), "{err}");
    assert_eq!(vfs.failure(), Some(Failure::Full));
}

#[test]
fn a_deleted_owner_can_no_longer_store() {
    let Some(setup) = setup() else { return };
    let signer = CompositeKey::fresh();
    let owner = unique("owner");
    assert_eq!(setup.admin.register(&owner, &signer, "device-1", 0).0, 200);
    let vfs = register(&setup.url, &signer).unwrap();
    let conn = open(&vfs).unwrap();
    conn.execute_batch("CREATE TABLE t (v TEXT)").unwrap();

    let (status, body) = setup.admin.delete(&owner);
    assert_eq!(status, 200);
    assert!(body.contains(r#""deleted":true"#), "{body}");
    conn.execute("INSERT INTO t VALUES ('after')", [])
        .expect_err("the deleted key's database no longer takes a commit");
    let vfs = register(&setup.url, &signer).expect("the registration sends the login");
    let err = open(&vfs).expect_err("the deleted key is refused");
    assert_eq!(
        err.sqlite_error_code(),
        Some(ErrorCode::AuthorizationForStatementDenied),
        "{err}"
    );
}

/// The operator replaces a device's key with a new one under the same owner and label. The databases pass to the new
/// key, and a client of the new key keeps the local copy the old key wrote: it catches it up instead of loading the
/// database anew.
#[test]
fn a_new_key_of_the_same_device_catches_the_copy_up() {
    let Some(setup) = setup() else { return };
    let owner = unique("owner");
    let (old, new) = (CompositeKey::fresh(), CompositeKey::fresh());
    let path = std::env::temp_dir().join(format!("{}.copy", unique("replaced")));
    assert_eq!(setup.admin.register(&owner, &old, "device-1", 0).0, 200);

    let vfs = register_with_copy(&setup.url, &old, &path).unwrap();
    let conn = open(&vfs).unwrap();
    conn.execute_batch("CREATE TABLE t (v TEXT)").unwrap();
    for i in 0..400 {
        conn.execute("INSERT INTO t VALUES (?1)", [format!("{i:0>400}")])
            .unwrap();
    }
    drop(conn);
    drop(vfs);

    let (status, body) = setup.admin.replace(&owner, &new, "device-1");
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(r#""replaced":true"#) && body.contains(r#""databases":1"#),
        "{body}"
    );
    let err = open(&register(&setup.url, &old).unwrap()).expect_err("the old key is refused");
    assert_eq!(
        err.sqlite_error_code(),
        Some(ErrorCode::AuthorizationForStatementDenied),
        "{err}"
    );

    // The new key on another instance, without a copy, commits three rows: the copy is behind.
    let other = register(&setup.url, &new).unwrap();
    let conn = open(&other).unwrap();
    assert_eq!(rows(&conn), 400, "the new key finds the database");
    for i in 0..3 {
        conn.execute("INSERT INTO t VALUES (?1)", [format!("new {i}")]).unwrap();
    }
    drop(conn);
    drop(other);

    let again = register_with_copy(&setup.url, &new, &path).unwrap();
    let conn = open(&again).unwrap();
    assert_eq!(rows(&conn), 403);
    let check: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0)).unwrap();
    assert_eq!(check, "ok");
    let stats = again.stats();
    assert_eq!(stats.caught_up, 1, "the copy the old key wrote is caught up");
    assert_eq!(stats.fetches, 1, "only the changed blocks are fetched, in one request");
    assert!(
        stats.fetched_blocks < stats.local_blocks_read / 4,
        "{} blocks fetched, {} read from the copy",
        stats.fetched_blocks,
        stats.local_blocks_read
    );
    drop(conn);
    drop(again);
    let _ = std::fs::remove_file(path);
}
