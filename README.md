# sqlite-remote-vfs

[![CI](https://github.com/SchwarzDigits/sqlite-remote-vfs/actions/workflows/ci.yml/badge.svg)](https://github.com/SchwarzDigits/sqlite-remote-vfs/actions/workflows/ci.yml)

A SQLite VFS that keeps the database file on a server instead of the local disk. SQLite runs unchanged in the client
process.

- **Durable commits.** A commit returns only after the server has stored it.
- **Encrypted on the client.** With SQLite3 Multiple Ciphers or SQLCipher above the VFS, the server stores only
  encrypted pages.
- **One writer per database.** Leases with fencing keep an outdated client from overwriting newer data.
- **Native and in the browser** (`wasm32-unknown-unknown`). In the browser it can also keep databases in IndexedDB
  alone, without a server.

Status: works and is tested, not yet in production use. Versions are 0.x: the protocol and the API can still change.
The server is [sqlite-remote-server](https://github.com/SchwarzDigits/sqlite-remote-server); see
[Versions](#versions-and-compatibility) for which versions work together.

## Contents

| If you want to | Read |
|---|---|
| use it from Rust | [Example](#example), [Configuration](#configuration), [Behaviour](#behaviour) |
| use it in a browser | [In the browser](#in-the-browser), [Local databases](#local-databases) |
| use it from C or Python | [Other languages](#other-languages) |
| understand it | [How it works](#how-it-works) |
| change it | [Development](#development) |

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

The example uses SQLite3 Multiple Ciphers and opens through `vfs.encrypted_name()`. With SQLCipher, open through
`vfs.name()` instead.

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

- **What the server stores.** The main database file, as numbered blocks of the page size, and a version per
  database that increases with every commit.
- **What stays on the client.** Journals and temporary files, in memory.
- **No WAL mode.** The server keeps only the main database file. The VFS answers `PRAGMA journal_mode = WAL` with the
  current journal mode, also in exclusive locking mode, where SQLite would need no shared memory for WAL.
- **Commits.** At `SQLITE_FCNTL_SYNC` the VFS sends all blocks the transaction changed and waits for the
  acknowledgement. The server applies a commit atomically.
- **Sizes from the server.** The client follows the page size and page count the server reports only within SQLite's
  limits. Other values fail the open, instead of sizing anything.
- **The protocol.** Protocol Buffers messages over a WebSocket, one binary frame per message, defined in
  `proto/sqlite_remote/v1/sqlite_remote.proto`. `proto/testdata/v1/` holds one encoded sample of every message, so a
  server implementation can check that it decodes and encodes them identically.

## Configuration

`Config::server(url, signer)` takes the defaults below. For other settings, build a `Server` with `Server::new`, change
its fields, and pass `Config::new(Store::Server(server))`.

**`Config`: every database of the VFS**

| Field | Default | Meaning |
|---|---|---|
| `store` | | `Store::Server(server)`, or in the browser `Store::Local { namespace }` |
| `page_size` | 4096 | page size of new databases |
| `load` | `Load::Preload` | when blocks are read, see [Cache, memory and loading](#cache-memory-and-loading) |
| `memory` | `Memory::Unlimited` | how many blocks stay in memory, see [Cache, memory and loading](#cache-memory-and-loading) |
| `takeover` | `false` | open a database even if another instance has it open, see [One writer](#one-writer-per-database) |
| `refuse_plaintext` | `false` | refuse an unencrypted page 1, see [Encryption](#encryption) |
| `timeout` | 10 s | for connecting, and for each response of the server |

**`Server`: the connection**

| Field | Default | Meaning |
|---|---|---|
| `url` | | WebSocket URL, e.g. `wss://server.example/v1/ws` |
| `signer` | | the login key, see [Login](#login) |
| `token` | `None` | source of access tokens, see [Access tokens and slots](#access-tokens-and-slots) |
| `instance_id` | random | identifier of this client instance, see [One writer](#one-writer-per-database) |
| `cache` | `Cache::None` | `Cache::File(path)` natively, `Cache::Browser` or `Cache::BrowserNamespace(namespace)` in the browser |
| `on_takeover` | `None` | called with the database's name when another instance takes it over |
| `reconnect_timeout` | 10 s | how long a commit tries to reconnect before the database fails as `Unreachable` |
| `trace_fetches` | `false` | record the block ranges of every fetch; read them with `vfs.fetch_trace()` |
| `extra_roots` | none | additional DER-encoded CA certificates for `wss://`; not in the browser |

`vfs.stats()` returns counters for commits, fetches, the cache and evictions.

## Behaviour

### One writer per database

- **Leases.** Opening a database takes its lease. A newer lease has a higher epoch and fences off all older ones, so
  an outdated client cannot overwrite newer data.
- **Busy.** While another instance holds the lease, opening fails with `SQLITE_BUSY`. With `Config::takeover` it takes
  the lease, and the other instance can no longer commit.
- **Instance ID.** An instance with the same `Server::instance_id` as the current holder opens without takeover. A
  client that sets a stable ID, e.g. per device and account, gets its databases back at once after a restart,
  instead of waiting until its old lease expires. Two instances that run at the same time must never share an ID:
  each would take the lease from the other at every open.
- **Being taken over.** The server tells the holder when another instance takes a database over. `failure()` then
  returns `TakenOver`, and `Server::on_takeover` is called with the database's name: in a browser at once, natively
  within one ping interval, never during a call from SQLite.
- **Pings.** While idle, the client pings the server, so the connection and the leases stay alive. In a browser the
  connection worker does that.

### Deleting

- `RemoteVfs::delete_database` deletes a database on the server, and its cache.
- Opened again with `SQLITE_OPEN_CREATE`, it comes back empty, and may use another page size and another key.
- A client that held a lease on the deleted database can no longer commit, also not after the database was created
  anew.
- A cache of a deleted database is never used again, also on other devices.
- The server also deletes databases nobody used for a configurable time, 180 days by default.

### Durability and outages

- **Durable commits.** A commit returns only after the server has stored it.
- **Lost connection.** The VFS reconnects, checks whether the last commit was applied, and only then sends it again.
- **Commits the server fails for now** (`ERROR_CODE_INTERNAL`, e.g. while its database is unreachable, or
  `ERROR_CODE_RATE_LIMITED`): the VFS sends the same commit again after a short pause. The server acknowledges a
  repeated commit without applying it twice.
- **Server gone.** If a commit does not succeed within `Server::reconnect_timeout`, the database fails as
  `Unreachable`. It heals by itself, on the same SQLite connection:
  1. While the server is gone, every access fails at once. In the background the VFS tries to connect.
  2. The first access after the server accepted a connection resumes the lease and reloads the database as of the
     server's version.
  3. With a journal on the VFS (journal mode `DELETE`, SQLite's default, `TRUNCATE` or `PERSIST`), SQLite rolls the
     failed commit back, also if it had reached the server. With journal mode `MEMORY`, the database keeps the
     server's version, with or without that commit.
  4. A takeover during the outage is reported as `TakenOver`.

### Encryption

The VFS itself does not encrypt and depends on no encryption library. Encryption above it keeps the plaintext and the
database key away from the server. With plain SQLite, the server stores plaintext.

| Library | Open through | Key |
|---|---|---|
| SQLite3 Multiple Ciphers | `RemoteVfs::encrypted_name()` | `PRAGMA key` |
| SQLCipher | `RemoteVfs::name()` | `PRAGMA key` |

**`Config::refuse_plaintext`** guards against plaintext by mistake. A read or write of page 1 with an unencrypted
SQLite header then fails with `SQLITE_PERM`, and `failure()` returns `Plaintext`. It catches:

- a build that linked plain SQLite instead of SQLCipher, where `PRAGMA key` was silently ignored;
- a `PRAGMA key` that was forgotten, or given an empty key, on a connection through `encrypted_name()`.

It needs a plaintext header (`plaintext_header_size`) of at most 72 bytes.

### Login

The application passes a `Signer`: an algorithm, a public key and a sign function. The VFS holds no key material.

1. The server sends a challenge.
2. The VFS has the `Signer` sign the login transcript, which holds the challenge.
3. The server verifies the signature and derives the client's subject from the public key. A client can open
   databases only under its own subject.

| `Algorithm` | Standard | Signature context |
|---|---|---|
| `Ed25519` | RFC 8032 | none |
| `MlDsa87` | ML-DSA-87, FIPS 204 | `LOGIN_CONTEXT` (`sqlite-remote-auth-v1`) |
| `MlDsa87EcdsaP384` | `id-MLDSA87-ECDSA-P384-SHA512` of draft-ietf-lamps-pq-composite-sigs-19 | `LOGIN_CONTEXT` (`sqlite-remote-auth-v1`) |

- **One key per server.** The signature is not bound to the connection, so a server the client connects to could
  relay another server's challenge.
- **No wait for the login.** The first request after a login, usually the open or the resumption of a database after
  a reconnect, goes out right behind the signature. That saves a round trip at each login. The server answers the
  frames of a connection in order, and closes the connection if the login fails. A refused key or signature is
  therefore reported by that first request, not by `RemoteVfs::register`. Until the answer is read, the VFS pings
  every second.

### Registered keys, bound and usage

A server may admit only keys its operator registered.

- It refuses an unregistered key after the signature. The first open fails with `SQLITE_AUTH`; any other first
  request with `Error::is_access_denied()`.
- A registration may bound the bytes the key's databases hold. A commit beyond the bound fails with `SQLITE_FULL`,
  and `failure()` returns `Full`.
- `RemoteVfs::usage()` asks the server for the bound of this VFS's key (`None` without one) and the bytes its
  databases hold now, also those another instance wrote. Both are logical bytes: page count times page size per
  database, the unit of the bound. The server stores more for them.

### Access tokens and slots

For a server that admits only clients with a token from a token service, set `Server::token` to a `TokenSource`.

- The VFS asks it for a token before every login and sends it in the `Hello`. The token is opaque to the VFS.
- If the server rejects the token, the VFS asks once more.
- Before the token expires, the VFS reconnects with a new one, between two requests, and resumes its databases.
- A rejected token fails the registration with `Error::is_access_denied()`, and a later open or commit with
  `SQLITE_AUTH`.

A **slot** ties the token's owner (`sub`) to one key, for applications where a user has exactly one set of databases
at a time.

| Call | What it does |
|---|---|
| `RemoteVfs::claim_slot()` | passes the owner's slot to this key. The server deletes the databases of the key that held it before, and that key's open databases fail with `TakenOver`. The result names the label of the replaced slot |
| `RemoteVfs::set_slot_label()` | sets the label, e.g. a device ID. Only the key that holds the slot can |
| `RemoteVfs::delete_slot()` | releases the slot and deletes all databases of this key |

While another key holds the owner's slot, opening fails with `SQLITE_PERM`. The server tells the slot's label to a
client without a key, see sqlite-remote-server.

### Errors

**Opening a database fails with:**

| Code | When |
|---|---|
| `SQLITE_CANTOPEN` | without `SQLITE_OPEN_CREATE`, only if the database does not exist |
| `SQLITE_BUSY` | another instance has it open |
| `SQLITE_PERM` | another key holds the owner's slot |
| `SQLITE_AUTH` | the server rejects the access token or the key |
| `SQLITE_IOERR` | any other failure, such as an unreachable server |

So an application can tell a database that is not stored from one it cannot reach.

**After a failed commit or read**, `RemoteVfs::failure()` tells why the open database can no longer be used:

| `Failure` | Why |
|---|---|
| `TakenOver` | another instance took the database over, or another key claimed the owner's slot |
| `Unreachable` | the server could not be reached, or kept failing the commit, for `Server::reconnect_timeout`. Heals by itself, see [Durability and outages](#durability-and-outages) |
| `Denied` | the server rejected the access token or the key |
| `Rejected` | the server rejected a commit, or was at another version than expected after reconnecting |
| `Full` | the commit would exceed the key's bound, or in the browser the storage quota |
| `Plaintext` | with `refuse_plaintext`, page 1 carried an unencrypted SQLite header |

Closing and opening the database again resets it.

### Cache, memory and loading

| | Options | What it does |
|---|---|---|
| **Cache** | `Server::cache`: `Cache::None` (default), `Cache::File(path)` natively, `Cache::Browser` or `Cache::BrowserNamespace(namespace)` in the browser | serves reads without a round trip. Holds only data the server has acknowledged, and may be incomplete: missing blocks come from the server. In the browser, every database has its own IndexedDB database |
| **Catch-up** | | a stale cache is brought up to date from the server: only the blocks changed since its version are discarded |
| **Ownership** | | a cache is used only for the database it was written for. The server names each database's content with a `data_id`, and at login a scope that stays the same when the operator passes the databases to a new key of the same owner and label. A cache under the same scope with the same `data_id` is caught up, also under a new key; any other is cleared. sqlite-remote-server sends both from 0.7.9 on; with a server that sends neither, the cache stays under the subject, as before |
| **Memory** | `Config::memory`: `Memory::Unlimited` (default) or `Memory::Blocks(n)` | `Blocks(n)` keeps at most `n` blocks in memory and evicts the least recently used. Blocks changed since the last commit are never evicted |
| **Loading** | `Config::load`: `Load::Preload` (default) or `Load::OnDemand { blocks_per_fetch }` | `Preload` reads the whole database when it is opened. `OnDemand` fetches blocks when SQLite first reads them, `blocks_per_fetch` consecutive blocks per fetch |

### TLS

- Natively, `wss://` uses rustls. It trusts the operating system's certificate store and the CAs in
  `Server::extra_roots`.
- In the browser, the browser handles TLS.
- `ws://` works for local servers, and for servers behind a proxy that terminates TLS.

## In the browser

- Register with `RemoteVfs::register_async` instead of `register`.
- Run SQLite and the VFS in a dedicated worker. The VFS blocks with `Atomics.wait`, which browsers do not allow on the
  main thread.
- Serve the page cross-origin isolated (`Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Embedder-Policy: require-corp`). The VFS uses `SharedArrayBuffer`.
- The VFS starts a second worker that holds the WebSocket connection.
- `Cache::Browser` keeps the cache in IndexedDB, one database per database: `sqlite-remote-vfs-cache/<scope>/<name>`,
  or with a server that sends no scope `sqlite-remote-vfs-cache-<subject>/<name>`. Once the server sends a scope, the
  VFS deletes the caches named after a subject, also those of another server on the same origin that sends none: its
  clients then load their databases anew.
- `Cache::BrowserNamespace(namespace)` keeps the cache under a namespace the application chooses:
  `sqlite-remote-vfs-copy/<namespace>/<name>`. The namespace must not be empty or contain `/`.
  - The application deletes such a cache without a server and without a login: `delete_browser_cache(namespace,
    name)`, for example for a device it gives up whose key the server refuses. It works in every browser the VFS runs
    in. `delete_browser_caches(namespace)` deletes all caches of a namespace, in browsers with
    `indexedDB.databases()` (Firefox from 126).
  - The VFS never deletes a cache because the server refuses a key: the new key of the same device catches the cache
    up.
  - Instances that bring the same cache scope share the cache: those of one key, and the new key after a
    replacement. Instances with different scopes in one namespace, for example two accounts, clear each other's cache:
    give each its own namespace. The namespace must stay the same when the key is replaced, or the cache is loaded
    anew.
  - Delete a cache when no instance uses the database under the namespace. An instance that has it open closes it, so
    the deletion completes, and goes on with the server; its next reads and commits write a new cache.
  - Caches that the VFS kept under other names before the application set a namespace stay: they are only space.

[`browser/`](browser/README.md) builds SQLite with SQLite3 Multiple Ciphers for the browser and holds the browser
tests. Its README lists them and how to run them.

### Local databases

In the browser, a VFS can keep its databases in IndexedDB alone: for development, demos, tests and deployments
without a server. Opening, encryption and SQL are the same as with a server.

```rust
let vfs = RemoteVfs::register_async("local", Config::local("my-app")).await?;
let conn = Connection::open_with_flags_and_vfs("app.db", flags, vfs.encrypted_name().as_str())?;
```

- **Naming.** Each database is an IndexedDB database named `sqlite-remote-vfs-local/<namespace>/<database>`. The
  namespace keeps applications or users apart. It must not be empty or contain `/`.
- **Durability.** A commit returns when its IndexedDB transaction is complete. It asks for durability `strict`, so
  the browser writes it to disk before completing; browsers without that option use their default. A completed commit
  survives a crash of the tab or the browser. Whether it survives a crash of the operating system or a power loss
  depends on that write to disk.
- **Failures.** A failed commit leaves the stored database unchanged. SQLite gets `SQLITE_FULL` if the storage quota
  is exhausted, otherwise `SQLITE_IOERR_FSYNC`, and rolls back. The database then accepts no more writes until it is
  opened again.
- **One instance per database.** Opening takes a Web Lock named after the database, which also covers other tabs and
  workers of the origin. A second instance gets `SQLITE_BUSY`; with `Config::takeover` it takes the database over,
  and the first can no longer commit. Opening also increments an epoch in the stored database, which every commit
  checks in its transaction, so this holds even before the first instance learns that it lost the lock. Web Locks
  need a secure context (HTTPS or localhost).
- **Deleting.** `RemoteVfs::delete_database` takes the lock too, so it fails while another instance has the database
  open, unless `Config::takeover` is set.
- **Eviction.** The data is lost when the user clears the site data, and the browser may evict it under storage
  pressure. The application can ask for persistent storage with `navigator.storage.persist()`.
- **Same options.** `Load` and `Memory` work as with a server. `vfs.stats()` counts commits to IndexedDB as commits
  and reads from it as `local_reads`; the server counters stay zero.

**Moving a local database to a server.** Open it, and an empty database on a server VFS, both with the same key, and
copy it with SQLite's online backup API (`rusqlite::backup::Backup`), in steps. The source can be used between the
steps. The copy reaches the server as one commit, so it must fit the server's commit limit (256 MiB by default).

## Other languages

Two builds offer the VFS through a C interface, declared in `crates/sqlite-remote-vfs-ffi/include/sqlite_remote_vfs.h`:

| Build | What it is | Built with |
|---|---|---|
| `sqlite-remote-vfs-ext` | a loadable SQLite extension. It contains no SQLite and uses the SQLite that loads it: plain SQLite, SQLite3 Multiple Ciphers, SQLCipher or another build, 3.14.0 or later, with extension loading enabled | `cargo build --release -p sqlite-remote-vfs-ext`, gives `target/release/libsqlite_remote_vfs_ext.so` or `.dylib` |
| `sqlite-remote-vfs-ffi` | a static library, for programs that link SQLite themselves | `cargo build --release -p sqlite-remote-vfs-ffi`, gives `target/release/libsqlite_remote_vfs_ffi.a` |

1. Load the extension with `sqlite3_load_extension()` or `load_extension()`. With the static library, skip this step.
2. Call `sqlite_remote_vfs_register()` with a name and a configuration: URL, public key and a sign function. With the
   extension, call it from the loaded library: link against it, or look it up with `dlsym`. The private key stays in
   the calling program; the sign function is called at every login.
3. Open databases through the VFS name, or through `multipleciphers-<name>` with SQLite3 Multiple Ciphers.
4. To delete a database, call `sqlite_remote_vfs_delete_database()` with the VFS name and the database name.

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

- A program that links the static library also links SQLite, and the system libraries that
  `cargo rustc -p sqlite-remote-vfs-ffi --crate-type staticlib -- --print native-static-libs` lists.
- `examples/python/remote_vfs.py` does the same from Python, with the `sqlite3` and `ctypes` modules.

The C interface covers part of the Rust API:

| Feature | Rust | C |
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

- One database per registered VFS, and one connection per database.
- The C interface lacks what the table above marks "no".
- Recovery after the server was restored from a backup. A client that has seen commits the restored server no longer
  has is not handled yet; the protocol reserves a field number for it.

## Versions and compatibility

A sqlite-remote-vfs and a sqlite-remote-server of the same minor version work together: 0.7.x with 0.7.x. A change
that breaks this raises the minor version of both projects. Patch versions are each project's own. This repository
owns the protocol; the server copies it from a release.

## Development

Needs rustup. `rust-toolchain.toml` pins Rust 1.97.1.

### Layout

| Path | Content |
|---|---|
| `proto/sqlite_remote/v1/sqlite_remote.proto` | the protocol definition |
| `proto/testdata/v1/` | one encoded sample of every message |
| `crates/sqlite-remote-protocol` | Rust types for the protocol, generated with prost and checked in, with the tests that check them against the `.proto` file and check the samples |
| `crates/sqlite-remote-vfs` | the VFS, with its tests in `tests/` |
| `crates/sqlite-remote-vfs-ffi` | the C interface and header, built as a static library |
| `crates/sqlite-remote-vfs-ext` | the loadable extension: the C interface plus the entry point, using the SQLite that loads it |
| `crates/sqlite-remote-harness` | test tool: crash test, fault injection, measurements, latency proxy, load test |
| `browser/` | separate workspace for `wasm32-unknown-unknown`, with the browser tests, see [`browser/README.md`](browser/README.md) |
| `extension/` | separate workspace that tests the extension and the static library with plain SQLite |
| `sqlcipher/` | separate workspace that tests the VFS with SQLCipher instead of SQLite3 Multiple Ciphers |
| `examples/python/` | the extension used from Python |
| `vendor/libsqlite3-sys` | libsqlite3-sys 0.36.0 with SQLite3 Multiple Ciphers for native builds, see `vendor/libsqlite3-sys/sqlite3mc/README.md` |

### Tests

```sh
cargo test
cargo test --test spike -- --nocapture    # also prints the recorded VFS calls
SQLITE_REMOTE_TEST_URL=ws://localhost:8080/v1/ws \
  cargo test -p sqlite-remote-vfs --test remote --test tls --test algorithms
```

| Test in `crates/sqlite-remote-vfs/tests/` | Checks | Needs |
|---|---|---|
| `spike.rs` | SQLite's VFS behaviour, with an in-memory VFS | nothing |
| `leak.rs` | that the `Debug` output of a `Config` holds no secret key | nothing |
| `remote.rs` | the VFS against a server | `SQLITE_REMOTE_TEST_URL` |
| `tls.rs` | `wss://` through a TLS terminator that the test starts, with its own CA, and the certificates the VFS must reject | `SQLITE_REMOTE_TEST_URL` |
| `algorithms.rs` | logins with ML-DSA-87 and the composite | `SQLITE_REMOTE_TEST_URL` |
| `token.rs` | access tokens and slots | `SQLITE_REMOTE_TEST_GATED_URL`: a server with the JWKS in `tests/data/token-jwks.json`, the issuer `sqlite-remote-vfs-tests` and a token leeway of 1 s |
| `registered.rs` | registered keys and the bound | `SQLITE_REMOTE_TEST_REGISTERED_URL`: a server with `SQLITE_REMOTE_REQUIRE_REGISTERED_KEY=true`; `SQLITE_REMOTE_TEST_ADMIN_ADDR`, and `SQLITE_REMOTE_TEST_ADMIN_CA_FILE`, `_CERT_FILE` and `_KEY_FILE` for its administration listener |

- A test whose variables are not set is skipped.
- The server's `SQLITE_REMOTE_SERVER_ID` must equal the URL the tests use.
- The tests log in with random keys, so they can share one server.
- Servers since sqlite-remote-server#25 refuse Ed25519 logins and EdDSA tokens by default. Most tests log in with
  Ed25519, so their server needs
  `SQLITE_REMOTE_LOGIN_ALGORITHMS=SIG_ALG_ED25519,SIG_ALG_ML_DSA_87,SIG_ALG_ML_DSA_87_ECDSA_P384`; the server for
  `token.rs` also needs `SQLITE_REMOTE_TOKEN_ALGORITHMS=EdDSA`. `registered.rs` logs in with composite keys and works
  with the defaults; its administration listener needs certificates on P-384 or P-521.
- The module comment of `token.rs` shows the command that starts its server.

**The other workspaces.** One build links exactly one SQLite, so the tests with other SQLite builds are separate
workspaces.

- SQLCipher. The tests build SQLCipher and OpenSSL from source; with `SQLITE_REMOTE_TEST_URL` they also run against a
  server:

  ```sh
  cd sqlcipher && cargo test
  ```

- The extension and the static library, with plain SQLite. The tests load the extension from `target/debug`:

  ```sh
  cargo build -p sqlite-remote-vfs-ext && (cd extension && cargo test)
  ```

**After a change to the `.proto` file**, rewrite the generated Rust code
(`crates/sqlite-remote-protocol/src/sqlite_remote.v1.rs`, checked in so that a build runs no code generator), then the
samples in `proto/testdata`. `protox` compiles the `.proto` file in Rust, so neither `protoc` nor `buf` is needed:

```sh
SQLITE_REMOTE_UPDATE_GENERATED=1 cargo test -p sqlite-remote-protocol --test generated
SQLITE_REMOTE_UPDATE_GOLDEN=1 cargo test -p sqlite-remote-protocol --test golden
```

### CI

CI runs the tests against servers built from sqlite-remote-server:

- the native tests, and those of the extension and the static library, on Linux, macOS and Windows;
- the token tests, in the native and the browser jobs, against a second server that admits only clients with an
  access token;
- on Linux: the tests against PostgreSQL, with a server that admits registered keys alone and its administration
  listener, and a short run of the crash test;
- the tests with SQLCipher, on Linux;
- the browser tests in Firefox, Chrome, Edge and Safari, with the relay from `browser/relay.py` for the healing tests.

`cargo deny check` checks the licenses, advisories and sources of the dependencies against `deny.toml`. Each of the
four workspaces has its own lockfile, so CI runs it for each: in the root, and with `--manifest-path` for `browser`,
`extension` and `sqlcipher`. Install it with `cargo install --locked cargo-deny`. The clippy lints for every crate
are in `[workspace.lints]` in `Cargo.toml`.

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

For `load`, `--rate` is commits per second per client; `0` means as fast as possible. With a rate, latency is measured
from the time a commit was due, so a server that falls behind shows up as latency.

## License

GNU Affero General Public License version 3 (AGPL-3.0-only), see [`LICENSE`](LICENSE).

`vendor/libsqlite3-sys` contains third-party code under its own licenses:

- libsqlite3-sys, under the MIT license (`vendor/libsqlite3-sys/LICENSE`);
- SQLite3 Multiple Ciphers, under the MIT license (`vendor/libsqlite3-sys/sqlite3mc/LICENSE`);
- SQLite, in the public domain.
