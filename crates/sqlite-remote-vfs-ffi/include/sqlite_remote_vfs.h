/*
 * C interface to sqlite-remote-vfs: a SQLite VFS that stores the database file on a remote page server.
 *
 * Two ways to use it:
 *
 * - Loadable extension: load libsqlite_remote_vfs_ext with sqlite3_load_extension() (or load_extension() in SQL),
 *   then call sqlite_remote_vfs_register() from the same library. The extension uses the SQLite that loaded it.
 * - Static library: link libsqlite_remote_vfs_ffi into a program that links SQLite itself, then call
 *   sqlite_remote_vfs_register().
 *
 * After registration, open databases through the VFS name: with SQLite3 Multiple Ciphers through
 * "multipleciphers-<name>", otherwise through "<name>". The VFS does not encrypt. Without encryption above it, the
 * server stores plaintext.
 */
#ifndef SQLITE_REMOTE_VFS_H
#define SQLITE_REMOTE_VFS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Signature algorithm of the login key. */
#define SQLITE_REMOTE_VFS_ED25519 1

/*
 * Signs a login transcript. Writes the signature to `signature`, which holds `signature_capacity` bytes, and its
 * length to `*signature_len`. Returns 0 on success. On failure the login fails.
 *
 * Called whenever the VFS logs in, which includes reconnects, possibly from different threads. It must be
 * thread-safe, and `context` must stay valid for the life of the process.
 */
typedef int (*sqlite_remote_vfs_sign_fn)(void *context, const uint8_t *message, size_t message_len,
                                         uint8_t *signature, size_t signature_capacity, size_t *signature_len);

typedef struct sqlite_remote_vfs_config {
    /* Must be sizeof(sqlite_remote_vfs_config). A program built against the header of version 0.5.0, before
     * refuse_plaintext, passes the smaller size of that version and gets the default for the fields after it. */
    size_t struct_size;
    /* WebSocket URL of the page server, e.g. "wss://vfs.example/v1/ws". Required. */
    const char *url;
    /* Login key: algorithm (SQLITE_REMOTE_VFS_ED25519), public key and sign function. Required. */
    int algorithm;
    const uint8_t *public_key;
    size_t public_key_len;
    sqlite_remote_vfs_sign_fn sign;
    void *sign_context;
    /* Path of the local copy file. NULL: no local copy. */
    const char *local_copy_path;
    /* Maximum number of blocks kept in memory. 0: no limit. */
    uint64_t memory_blocks;
    /* 0: load all blocks when a database is opened. n > 0: load blocks on first read, n consecutive blocks per
     * fetch. */
    uint64_t blocks_per_fetch;
    /* Page size of new databases. 0: 4096. */
    uint32_t page_size;
    /* Timeout for connecting and for each response, in milliseconds. 0: 10000. */
    uint32_t timeout_ms;
    /* How long a commit tries to reconnect before it fails, in milliseconds. 0: 10000. */
    uint32_t reconnect_timeout_ms;
    /* Nonzero: take the lease of a database even if another instance holds it. */
    int takeover;
    /* Additional DER-encoded CA certificates for wss://, trusted besides those of the operating system. */
    const uint8_t *const *extra_roots;
    const size_t *extra_root_lens;
    size_t extra_roots_count;
    /* Nonzero: refuse plaintext. A read or write of page 1 that carries an unencrypted SQLite header fails with
     * SQLITE_PERM, so that a database is never stored in plaintext by mistake, e.g. when the program linked plain
     * SQLite instead of SQLCipher and PRAGMA key was silently ignored. A write transaction rolls back.
     * Not for a database with a plaintext header of more than 72 bytes (plaintext_header_size in SQLite3 Multiple
     * Ciphers, cipher_plaintext_header_size in SQLCipher): its page 1 can then pass as plaintext.
     * 64 bits wide, so that the struct is larger than that of version 0.5.0 on every target: on a target with 4-byte
     * pointers the 0.5.0 struct ends in padding, which an int would fill without changing the size. */
    uint64_t refuse_plaintext;
} sqlite_remote_vfs_config;

/*
 * Connects to the server, logs in and registers the VFS with SQLite under `name`. The VFS stays registered for the
 * life of the process. It does not wait for the server's answer to the login's signature: a key or signature the
 * server refuses fails the first open instead, a refused key with SQLITE_AUTH.
 *
 * Returns 0 on success. On failure returns a nonzero SQLite result code and, if `error` is not NULL, sets `*error` to
 * a message that the caller releases with sqlite_remote_vfs_free().
 */
int sqlite_remote_vfs_register(const char *name, const sqlite_remote_vfs_config *config, char **error);

/*
 * Deletes the database `db_name` on the server, and its local copy, through the VFS `vfs_name` registered with
 * sqlite_remote_vfs_register(). The database must not be open. While another instance holds an unexpired lease on it,
 * deleting fails unless the VFS was registered with `takeover`. Deleting a database that does not exist succeeds.
 * Opening it again with SQLITE_OPEN_CREATE creates it empty, with any page size and any key.
 *
 * Returns 0 on success. On failure returns a nonzero SQLite result code and, if `error` is not NULL, sets `*error` to
 * a message that the caller releases with sqlite_remote_vfs_free().
 */
int sqlite_remote_vfs_delete_database(const char *vfs_name, const char *db_name, char **error);

/* Releases a message returned by sqlite_remote_vfs_register() or sqlite_remote_vfs_delete_database(). NULL is
 * allowed. */
void sqlite_remote_vfs_free(char *message);

#ifdef __cplusplus
}
#endif

#endif /* SQLITE_REMOTE_VFS_H */
