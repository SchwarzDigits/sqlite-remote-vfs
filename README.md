# sqlite-remote-vfs

[![CI](https://github.com/SchwarzDigits/sqlite-remote-vfs/actions/workflows/ci.yml/badge.svg)](https://github.com/SchwarzDigits/sqlite-remote-vfs/actions/workflows/ci.yml)

A SQLite VFS that stores the database file on a remote server instead of the local disk. SQLite runs unchanged in
the client process. A commit returns only after the server has stored it. With encryption above the VFS, such as
SQLite3 Multiple Ciphers or SQLCipher, the server stores only encrypted pages.

Runs natively and in the browser (`wasm32-unknown-unknown`). In the browser it can also keep databases only in
IndexedDB, without a server.

Status: works and is tested, not yet in production use. Versions are 0.x: the protocol and the API can still change.

A sqlite-remote-vfs and a sqlite-remote-server of the same minor version work together: 0.7.x with 0.7.x. A change that
breaks this raises the minor version of both projects. Patch versions are each project's own.

## Contents

- [How it works](#how-it-works)
- [Example](#example) and its [configuration](#configuration)
- [Behaviour](#behaviour): [commits and one writer](#commits-and-one-writer),
  [encryption](#encryption-above-the-vfs), [login](#login),
  [registered keys, bound and usage](#registered-keys-bound-and-usage),
  [access tokens and slots](#access-tokens-and-slots), [errors](#errors), [outages](#outages-and-healing),
  [cache, memory and loading](#cache-memory-and-loading), [TLS](#tls)
- [In the browser](#in-the-browser), with [local databases](#local-databases)
- [Other languages](#other-languages)
- [Not there yet](#not-there-yet)
- [Development](#development)
- [License](#license)

## How it works

```mermaid
flowchart LR
  subgraph client [Client process]
    app[Application] --> sqlite["SQLite with SQLite3 Multiple Ciphers or SQLCipher"]
    sqlite --> vfs[sqlite-remote-vfs]
    vfs --> cache[("cache: file or IndexedDB")]
  end
  vfs <-->|"Protocol Buffers over WebSocket"| server[sqlite-remote-server]
  server --> store[("PostgreSQL or memory")]
```

The server stores the main database file as numbered blocks of the page size, plus a version number per database
that increases with every commit. Journals and temporary files stay in the client's memory. WAL mode is not
available, because the server keeps the main database file only: the VFS answers `PRAGMA journal_mode = WAL` with the
current journal mode, also in exclusive locking mode, where SQLite would need no shared memory for WAL. The client
follows the page size and page count the server reports only within SQLite's limits; other values fail the open
instead of sizing anything.

At `SQLITE_FCNTL_SYNC` the VFS sends all blocks changed by the transaction to the server and waits for the
acknowledgement. The server applies a commit atomically.

Client and server exchange Protocol Buffers messages over a WebSocket, one binary frame per message. The protocol is
defined in `proto/sqlite_remote/v1/sqlite_remote.proto`. `proto/testdata/v1/` contains one encoded sample of every
message; a server implementation can check that it decodes and encodes them identically.

The server is [sqlite-remote-server](https://github.com/SchwarzDigits/sqlite-remote-server), written in Go, with an
in-memory store and a PostgreSQL store.

## Example

```rust
use std::sync::Arc;

use rusqlite::{Connection, OpenFlags};
use sqlite_remote_vfs::{Algorithm, Config, RemoteVfs, Signer};

struct Key(ed25519_dalek::SigningKey);

impl Signer for Key {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Ed25519
    }

    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        self.0.sign(message).to_bytes().to_vec()
    }
}

let signer: Arc<dyn Signer> = Arc::new(Key(signing_key));
let vfs = RemoteVfs::register("remote", Config::server("wss://server.example/v1/ws", signer))?;

let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
let conn = Connection::open_with_flags_and_vfs("app.db", flags, vfs.encrypted_name().as_str())?;
conn.pragma_update(None, "key", database_key)?;
// From here on, use SQLite as usual.
```

The example uses SQLite3 Multiple Ciphers. With SQLCipher, open through `vfs.name()` instead.

### Configuration

`Config::server(url, signer)` takes the defaults below. For other settings, build a `Server` with `Server::new`, change
its fields, and pass `Config::new(Store::Server(server))`.

| Field | Default | Meaning |
|---|---|---|
| `Config::store` | | `Store::Server(server)`, or in the browser `Store::Local { namespace }` |
| `Config::page_size` | 4096 | page size of new databases |
| `Config::load` | `Load::Preload` | `Preload` reads the whole database when it is opened. `OnDemand { blocks_per_fetch }` fetches blocks when SQLite first reads them, `blocks_per_fetch` consecutive blocks per fetch |
| `Config::memory` | `Memory::Unlimited` | `Blocks(n)` keeps at most `n` blocks in memory and evicts the least recently used. Blocks modified since the last commit are never evicted |
| `Config::takeover` | `false` | open a database even if another instance has it open, see [Commits and one writer](#commits-and-one-writer) |
| `Config::refuse_plaintext` | `false` | refuse an unencrypted page 1, see [Encryption](#encryption-above-the-vfs) |
| `Config::timeout` | 10 s | for connecting and for each response of the server |
| `Server::url` | | WebSocket URL, e.g. `wss://server.example/v1/ws` |
| `Server::signer` | | the login key, see [Login](#login) |
| `Server::token` | `None` | source of access tokens, see [Access tokens and slots](#access-tokens-and-slots) |
| `Server::instance_id` | random | identifier of this client instance, see [Commits and one writer](#commits-and-one-writer) |
| `Server::cache` | `Cache::None` | `Cache::File(path)` natively, `Cache::Browser` in the browser, see [Cache, memory and loading](#cache-memory-and-loading) |
| `Server::on_takeover` | `None` | called with the database's name when another instance takes it over |
| `Server::reconnect_timeout` | 10 s | how long a commit tries to reconnect before the database fails as `Unreachable` |
| `Server::trace_fetches` | `false` | record the block ranges of every fetch, read with `vfs.fetch_trace()` |
| `Server::extra_roots` | none | additional DER-encoded CA certificates for `wss://`; not in the browser |

`vfs.stats()` returns counters for commits, fetches, the cache and evictions.

## Behaviour

### Commits and one writer

- **Durable commits.** A commit returns only after the server has stored it. After a connection loss the VFS
  reconnects and checks whether the last commit was applied before it sends the commit again.
- **One writer per database.** Opening a database acquires a lease. A newer lease has a higher epoch and fences off
  all older ones, so an outdated client cannot overwrite newer data. While another instance holds the lease, opening
  fails with `SQLITE_BUSY`; with `Config::takeover` it takes the lease, and the other instance can no longer commit.
- **Instance ID.** An instance with the same `Server::instance_id` as the current holder of a lease opens the database
  without `takeover`. A client that sets a stable ID, e.g. per device and account, gets its databases back at once
  after a restart instead of waiting until its old lease expires. Two instances that run at the same time must never
  use the same ID: each would take the lease from the other at every open.
- **Takeover without a request.** The server tells the holder of a database when another instance takes it over.
  `failure()` then returns `TakenOver`, and the function in `Server::on_takeover` is called with the database's name,
  never during a call from SQLite: in a browser at once, natively within one ping interval. While idle, the client
  pings the server, so the connection and the leases stay alive; in a browser the connection worker does that.
- **Deletion.** `RemoteVfs::delete_database` deletes a database on the server, and its cache. Opened again with
  `SQLITE_OPEN_CREATE`, it comes back empty and may use another page size and another key. A client that held a lease
  on the deleted database can no longer commit, also not after the database was created anew. A cache of a deleted
  database is never used again, also on other devices. The server also deletes databases that have not been used for
  a configurable time (180 days by default).

### Encryption above the VFS

The VFS itself does not encrypt and depends on no encryption library. Encryption that runs above it keeps plaintext
and the database key away from the server. Tested with SQLite3 Multiple Ciphers (open through
`RemoteVfs::encrypted_name()`) and SQLCipher (open through `RemoteVfs::name()`), in both cases with `PRAGMA key`.
With plain SQLite the server stores plaintext.

`Config::refuse_plaintext` guards against that by mistake: a read or write of page 1 with an unencrypted SQLite
header then fails with `SQLITE_PERM`, and `failure()` returns `Plaintext`. This catches a build that linked plain
SQLite instead of SQLCipher, where `PRAGMA key` was silently ignored, and a `PRAGMA key` that was forgotten or given an
empty key on a connection through `encrypted_name()`. It needs a plaintext header (`plaintext_header_size`) of at
most 72 bytes.

### Login

The application passes a `Signer`: an algorithm, a public key and a sign function. The server sends a challenge,
verifies the signature and derives the client's subject from the public key. A client can only open databases under
its own subject. The VFS holds no key material.

| `Algorithm` | Standard | Signature context |
|---|---|---|
| `Ed25519` | RFC 8032 | none |
| `MlDsa87` | ML-DSA-87, FIPS 204 | `LOGIN_CONTEXT` (`sqlite-remote-auth-v1`) |
| `MlDsa87EcdsaP384` | `id-MLDSA87-ECDSA-P384-SHA512` of draft-ietf-lamps-pq-composite-sigs-19 | `LOGIN_CONTEXT` (`sqlite-remote-auth-v1`) |

The signature is not bound to the connection, so a server the client connects to could relay another server's
challenge. Use a separate key for each server.

The VFS does not wait for the server's answer to the signature: the first request after a login, usually the open or
the resumption of a database after a reconnect, goes out right behind it. That saves a round trip at each login. The
server reads the frames of a connection in order, so it answers the request after the login, and closes the
connection if the login fails. A refused key or signature is therefore reported by that first request, not by
`RemoteVfs::register`. Until the answer is read, the VFS pings every second.

### Registered keys, bound and usage

A server may admit only keys that its operator registered. It refuses an unregistered key at the login, after the
signature: the first open fails with `SQLITE_AUTH`, and any other first request with `Error::is_access_denied()`. A
registration may bound the bytes the key's databases hold; a commit beyond the bound fails with `SQLITE_FULL`, and
`failure()` returns `Full`.

`RemoteVfs::usage()` asks the server for the bound of this VFS's key, `None` without one, and the bytes its databases
hold now, also those another instance wrote. Both are logical bytes, as the client wrote them: a database counts its
page count times its page size, the unit of the bound. The server stores more for them.

### Access tokens and slots

For a server that admits only clients with a token from a token service, set `Server::token` to a `TokenSource`. The
VFS asks it for a token before every login and sends it in the `Hello`; the token is opaque to the VFS. If the server
rejects the token, the VFS asks once more. It reconnects with a new token before the old one expires, between two
requests, and resumes its databases. A rejected token fails the registration with `Error::is_access_denied()`, and a
later open or commit with `SQLITE_AUTH`.

A slot ties the token's owner (`sub`) to one key, for applications where a user has exactly one set of databases at a
time.

- `RemoteVfs::claim_slot()` passes the owner's slot to this key. The server deletes the databases of the key that held
  it before, and that key's open databases fail with `TakenOver`. The result names the label of the replaced slot.
- `RemoteVfs::set_slot_label()` sets the label, e.g. a device ID. Only the key that holds the slot can.
- `RemoteVfs::delete_slot()` releases the slot and deletes all databases of this key.
- While another key holds the owner's slot, opening fails with `SQLITE_PERM`. The server tells the slot's label
  without a key, see sqlite-remote-server.

### Errors

Opening a database fails with:

| Code | When |
|---|---|
| `SQLITE_CANTOPEN` | without `SQLITE_OPEN_CREATE`, only if the database does not exist |
| `SQLITE_BUSY` | another instance has it open |
| `SQLITE_PERM` | another key holds the owner's slot |
| `SQLITE_AUTH` | the server rejects the access token or the key |
| `SQLITE_IOERR` | any other failure, such as an unreachable server |

An application can therefore tell a database that is not stored from one it cannot reach.

After a failed commit or read, `RemoteVfs::failure()` tells why the open database can no longer be used:

| `Failure` | Why |
|---|---|
| `TakenOver` | another instance took the database over, or another key claimed the owner's slot |
| `Unreachable` | the server could not be reached, or kept failing the commit, for `Server::reconnect_timeout`. Heals by itself, see [Outages and healing](#outages-and-healing) |
| `Denied` | the server rejected the access token or the key |
| `Rejected` | the server rejected a commit, or was at another version than expected after reconnecting |
| `Full` | the commit would exceed the key's bound, or in the browser the storage quota |
| `Plaintext` | with `refuse_plaintext`, page 1 carried an unencrypted SQLite header |

Closing and opening the database again resets it.

### Outages and healing

A database that failed as `Unreachable` heals by itself on the same SQLite connection. While the server is gone,
every access fails at once; in the background the VFS tries to connect. The first access after the server accepted a
connection resumes the lease and reloads the database as of the server's version.

With a journal on the VFS (journal mode `DELETE`, SQLite's default, `TRUNCATE` or `PERSIST`), SQLite then rolls a
commit that failed back, also if it had reached the server. With journal mode `MEMORY` the database keeps the
server's version, with or without that commit. A takeover during the outage is reported as `TakenOver`.

If the server fails a commit for now (`ERROR_CODE_INTERNAL`, e.g. while its database is unreachable, or
`ERROR_CODE_RATE_LIMITED`), the VFS sends the same commit again after a short pause; the server acknowledges a
repeated commit without applying it twice. If that does not succeed within `Server::reconnect_timeout`, the database
fails as `Unreachable` and heals as above, instead of failing for good.

### Cache, memory and loading

- **Cache (optional).** A file natively. In the browser, an IndexedDB database per database, so that several
  databases of one key keep their own caches. Reads are served from it without a round trip. It contains only data
  the server has acknowledged and may be incomplete; missing blocks are fetched from the server. A stale cache is
  brought up to date from the server's change log: only the blocks changed since its version are discarded.
- **Memory limit (optional).** `Memory::Blocks(n)` keeps at most `n` blocks in memory and evicts the least recently
  used. Blocks modified since the last commit are never evicted.
- **Loading.** `Load::Preload` (default) reads the whole database when it is opened. `Load::OnDemand` fetches blocks
  when SQLite first reads them.

### TLS

`wss://` natively via rustls, trusting the operating system's certificate store and the CAs in `Server::extra_roots`.
In the browser, the browser handles TLS. `ws://` is supported for local servers and servers behind a TLS-terminating
proxy.

## In the browser

- Register with `RemoteVfs::register_async` instead of `register`.
- SQLite and the VFS must run in a dedicated worker. The VFS blocks with `Atomics.wait`, which browsers do not allow
  on the main thread.
- The page must be cross-origin isolated (`Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Embedder-Policy: require-corp`), because the VFS uses `SharedArrayBuffer`.
- The VFS starts a second worker that holds the WebSocket connection.
- `Cache::Browser` keeps the cache in IndexedDB.

[`browser/`](browser/README.md) builds SQLite with SQLite3 Multiple Ciphers for the browser and contains the browser
tests; its README lists them and how to run them.

### Local databases

In the browser, a VFS can keep its databases only in IndexedDB, for development, demos, tests and deployments without
a server. Opening, encryption and SQL are the same as with a server:

```rust
let vfs = RemoteVfs::register_async("local", Config::local("my-app")).await?;
let conn = Connection::open_with_flags_and_vfs("app.db", flags, vfs.encrypted_name().as_str())?;
```

- Each database is an IndexedDB database named `sqlite-remote-vfs-local/<namespace>/<database>`. The namespace keeps
  applications or users apart and must not be empty or contain `/`.
- **Durability.** A commit returns when its IndexedDB transaction is complete. It is requested with durability
  `strict`, which asks the browser to write it to disk before completing; browsers without that option use their
  default. A completed commit survives a crash of the tab or the browser. Whether it survives a crash of the operating
  system or a power loss depends on that write to disk.
- **Failures.** A failed commit leaves the stored database unchanged. SQLite gets `SQLITE_FULL` if the storage quota
  is exhausted, otherwise `SQLITE_IOERR_FSYNC`, and rolls back. The database then accepts no more writes until it is
  opened again.
- **One instance per database.** Opening takes a Web Lock named after the database, which also covers other tabs
  and workers of the origin. A second instance gets `SQLITE_BUSY`. With `Config::takeover` it takes the database over;
  the first instance then can no longer commit. Opening also increments an epoch in the stored database, and every
  commit checks it in its transaction, so this holds even before the first instance learns that it lost the lock.
  Locks need a secure context (HTTPS or localhost).
- `RemoteVfs::delete_database` takes the lock too, so it fails while another instance has the database open, unless
  `Config::takeover` is set.
- The data is lost when the user clears the site data, and the browser may evict it under storage pressure. The
  application can ask for persistent storage with `navigator.storage.persist()`.
- `Load` and `Memory` work as with a server. `vfs.stats()` counts commits to IndexedDB as commits and reads from it
  as `local_reads`; the server counters stay zero.

To move a local database to a server, open it and an empty database on a server VFS, both with the same key, and copy
it with SQLite's online backup API (`rusqlite::backup::Backup`), in steps. The source can be used between the steps.
The copy reaches the server as one commit, so it must fit the server's commit limit (256 MiB by default).

## Other languages

`sqlite-remote-vfs-ext` builds the VFS as a loadable SQLite extension with a C interface. It contains no SQLite: it
uses the SQLite that loads it, whether plain SQLite, SQLite3 Multiple Ciphers, SQLCipher or another build (3.14.0 or
later, with extension loading enabled). `sqlite-remote-vfs-ffi` builds the same interface as a static library for
programs that link SQLite themselves.

```sh
cargo build --release -p sqlite-remote-vfs-ext   # target/release/libsqlite_remote_vfs_ext.so or .dylib
cargo build --release -p sqlite-remote-vfs-ffi   # target/release/libsqlite_remote_vfs_ffi.a
```

The interface is declared in `crates/sqlite-remote-vfs-ffi/include/sqlite_remote_vfs.h`:

1. Load the extension with `sqlite3_load_extension()` or `load_extension()`. With the static library, skip this step.
2. Call `sqlite_remote_vfs_register()` with a name and a configuration: URL, public key and a sign function. With the
   extension, call it from the loaded library: link against it or look it up with `dlsym`. The private key stays in
   the calling program; the sign function is called at every login.
3. Open databases through the VFS name, or through `multipleciphers-<name>` with SQLite3 Multiple Ciphers.
4. To delete a database, call `sqlite_remote_vfs_delete_database()` with the VFS name and the database name.

A program that links the static library also links SQLite and the system libraries that
`cargo rustc -p sqlite-remote-vfs-ffi --crate-type staticlib -- --print native-static-libs` lists.

```c
sqlite_remote_vfs_config config = {
    .struct_size = sizeof config,
    .url = "wss://vfs.example/v1/ws",
    .algorithm = SQLITE_REMOTE_VFS_ED25519,
    .public_key = public_key,
    .public_key_len = 32,
    .sign = sign,              /* signs with the application's Ed25519 key */
    .sign_context = key,
};
char *error = NULL;
if (sqlite_remote_vfs_register("remote", &config, &error) != SQLITE_OK) {
    fprintf(stderr, "%s\n", error);
    sqlite_remote_vfs_free(error);
}
sqlite3_open_v2("app.db", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "remote");
```

`examples/python/remote_vfs.py` does the same from Python with the `sqlite3` and `ctypes` modules.

The C interface covers part of the Rust API today:

| | Rust | C |
|---|---|---|
| Login with Ed25519 | yes | yes |
| Login with ML-DSA-87 or the composite | yes | no |
| Page size, timeout, reconnect timeout, takeover, `refuse_plaintext`, additional CA certificates | yes | yes |
| Memory limit and loading on demand | yes | yes (`memory_blocks`, `blocks_per_fetch`) |
| Cache | yes | yes, called the local copy (`local_copy_path`) |
| Deleting a database | yes | yes |
| Usage (`usage()`) | yes | no |
| Why a database stopped (`failure()`) | yes | no |
| Takeover notice (`on_takeover`) | yes | no |
| Instance ID | yes | no |
| Access tokens | yes | no |
| Slots | yes | no |

## Not there yet

- One database per registered VFS, one connection per database.
- The C interface lacks what the table above marks "no".
- Recovery after the server was restored from a backup: a client that has seen commits the restored server no
  longer has is not handled yet. The protocol reserves a field number for it.

## Development

### Layout

| Path | Content |
|---|---|
| `proto/sqlite_remote/v1/sqlite_remote.proto` | protocol definition |
| `proto/testdata/v1/` | one encoded sample of every message |
| `crates/sqlite-remote-protocol` | Rust types for the protocol, generated with prost and checked in, and the tests that check them against the `.proto` file and check the samples |
| `crates/sqlite-remote-vfs` | the VFS, with its tests in `tests/`, see [Build and test](#build-and-test) |
| `crates/sqlite-remote-vfs-ffi` | C interface and header, built as a static library |
| `crates/sqlite-remote-vfs-ext` | the loadable extension: the C interface plus the entry point, using the SQLite that loads it |
| `crates/sqlite-remote-harness` | test tool: crash test, fault injection, measurements, latency proxy, load test |
| `browser/` | separate workspace for `wasm32-unknown-unknown` with the browser tests, see [`browser/README.md`](browser/README.md) |
| `extension/` | separate workspace that tests the extension and the static library with plain SQLite |
| `examples/python/` | the extension used from Python |
| `sqlcipher/` | separate workspace that tests the VFS with SQLCipher instead of SQLite3 Multiple Ciphers |
| `vendor/libsqlite3-sys` | libsqlite3-sys 0.36.0 with SQLite3 Multiple Ciphers for native builds, see `vendor/libsqlite3-sys/sqlite3mc/README.md` |

### Build and test

Requires rustup. `rust-toolchain.toml` pins Rust 1.97.1.

```sh
cargo test
cargo test --test spike -- --nocapture    # also prints the recorded VFS calls
SQLITE_REMOTE_TEST_URL=ws://localhost:8080/v1/ws \
  cargo test -p sqlite-remote-vfs --test remote --test tls --test algorithms
```

The tests in `crates/sqlite-remote-vfs/tests/`, and what they need:

| File | Checks | Needs |
|---|---|---|
| `spike.rs` | SQLite's VFS behaviour, with an in-memory VFS | nothing |
| `leak.rs` | the `Debug` output of a `Config` holds no secret key | nothing |
| `remote.rs` | the VFS against a server | `SQLITE_REMOTE_TEST_URL` |
| `tls.rs` | `wss://` through a TLS terminator that the test starts, with its own CA, and the certificates the VFS must reject | `SQLITE_REMOTE_TEST_URL` |
| `algorithms.rs` | logins with ML-DSA-87 and the composite | `SQLITE_REMOTE_TEST_URL` |
| `token.rs` | access tokens and slots | `SQLITE_REMOTE_TEST_GATED_URL`: a server with the JWKS in `tests/data/token-jwks.json`, the issuer `sqlite-remote-vfs-tests` and a token leeway of 1 s |
| `registered.rs` | registered keys and the bound | `SQLITE_REMOTE_TEST_REGISTERED_URL`: a server with `SQLITE_REMOTE_REQUIRE_REGISTERED_KEY=true`; `SQLITE_REMOTE_TEST_ADMIN_ADDR`, and `SQLITE_REMOTE_TEST_ADMIN_CA_FILE`, `_CERT_FILE` and `_KEY_FILE` for its administration listener |

A test whose variables are not set is skipped. The server is
[sqlite-remote-server](https://github.com/SchwarzDigits/sqlite-remote-server); its `SQLITE_REMOTE_SERVER_ID` must
equal the URL the tests use. The tests log in with random keys, so they can share one server. The module comment of
`token.rs` shows the command that starts its server.

The Rust code for the protocol is generated with prost and checked in as
`crates/sqlite-remote-protocol/src/sqlite_remote.v1.rs`, so a build runs no code generator. After a change to the
`.proto` file, rewrite that code, then the samples in `proto/testdata`. `protox` compiles the `.proto` file in Rust, so
`protoc` and `buf` are not needed:

```sh
SQLITE_REMOTE_UPDATE_GENERATED=1 cargo test -p sqlite-remote-protocol --test generated
SQLITE_REMOTE_UPDATE_GOLDEN=1 cargo test -p sqlite-remote-protocol --test golden
```

The native tests use SQLite3 Multiple Ciphers. The tests with SQLCipher are a separate workspace, because one build
links exactly one SQLite. They build SQLCipher and OpenSSL from source:

```sh
cd sqlcipher && cargo test          # with SQLITE_REMOTE_TEST_URL also against a server
```

The tests of the extension and the static library are a separate workspace too, with plain SQLite. They load the
extension from `target/debug`:

```sh
cargo build -p sqlite-remote-vfs-ext && (cd extension && cargo test)
```

### CI

CI runs the tests against servers built from sqlite-remote-server:

- the native tests and those of the extension and the static library on Linux, macOS and Windows;
- a second server that admits only clients with an access token, for the token tests, in the native and the browser
  jobs;
- on Linux, the tests against PostgreSQL, with a server that admits registered keys alone and its administration
  listener, and a short run of the crash test;
- the tests with SQLCipher on Linux;
- the browser tests in Firefox, Chrome, Edge and Safari, with the relay from `browser/relay.py` for the healing tests.

`cargo deny check` checks the licenses, advisories and sources of the dependencies against `deny.toml`. Each of the
four workspaces has a lockfile of its own, so CI runs it for each: in the root, and with `--manifest-path` for
`browser`, `extension` and `sqlcipher`. Install it with `cargo install --locked cargo-deny`. The clippy lints that
apply to every crate are in `[workspace.lints]` in `Cargo.toml`.

### Harness

`sqlite-remote-harness` runs against a server that is already running:

```sh
cargo run -p sqlite-remote-harness -- <command> --url ws://localhost:8080/v1/ws [options]
```

| Command | What it does | Options and their defaults |
|---|---|---|
| `crash` | kills a writer at random and checks that no acknowledged commit is lost | `--iterations 30`, `--seed 1`, `--min-ms 50`, `--max-ms 800`, `--local <path>` for a cache file |
| `faults` | breaks the connection during commits, through a proxy | `--transactions 1500`, `--seed 1` |
| `load` | runs many clients in parallel, then reopens each database from the server and checks that it holds exactly the acknowledged commits | `--clients 10`, `--seconds 20`, `--rate 0`, `--kind keystore` or `message`, `--seed 1` |
| `measure` | runs the measurements and prints them as Markdown tables | `--transactions 300`, `--delays-ms 0,25,50`, `--sizes-mb 1,10,50` |
| `proxy` | adds a fixed delay and an optional bandwidth limit in front of the server, to measure other clients such as a browser | `--port 0` (any free port), `--delay-ms 25`, `--mbit 0` (no limit) |

For `load`, `--rate` is commits per second per client; `0` means as fast as possible. With a rate, latency is
measured from the time a commit was due, so a server that falls behind shows up as latency.

## License

GNU Affero General Public License version 3 (AGPL-3.0-only), see [`LICENSE`](LICENSE).

`vendor/libsqlite3-sys` contains third-party code under its own licenses: libsqlite3-sys under the MIT license
(`vendor/libsqlite3-sys/LICENSE`), SQLite3 Multiple Ciphers under the MIT license
(`vendor/libsqlite3-sys/sqlite3mc/LICENSE`), and SQLite in the public domain.
