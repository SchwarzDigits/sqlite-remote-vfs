//! Client for the page server protocol: one WebSocket connection, one request at a time, blocking I/O.
//!
//! Blocking I/O matches how SQLite calls the VFS: synchronously, and a commit must be stored on the server before the
//! call returns.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use prost::Message as _;
use sqlite_remote_protocol::v1::{self as pb, client_frame, server_frame};

use crate::platform::Moment;
use crate::transport::{Transport, dial};

pub(crate) const PROTOCOL_VERSION: u32 = 1;

/// Longest cache scope the client accepts from the server, as the protocol allows. It becomes part of the name of a
/// cache.
const MAX_CACHE_SCOPE_BYTES: usize = 64;
/// The client reconnects with a new access token this long before the old one expires, or after half its lifetime
/// if that is shorter.
const TOKEN_RENEWAL_MARGIN: Duration = Duration::from_secs(30);
/// Ping interval from sending a login until its answer is read, when the server's interval is not known yet.
const LOGIN_PING_INTERVAL: Duration = Duration::from_secs(1);

// `url` and `timeout` are only used for dialling. In a browser the connection worker dials, and the client reaches it
// through the bridge.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
#[derive(Clone, Debug)]
pub(crate) struct ClientConfig {
    pub url: String,
    pub signer: std::sync::Arc<dyn crate::Signer>,
    pub token: Option<std::sync::Arc<dyn crate::TokenSource>>,
    pub instance_id: [u8; 16],
    pub timeout: Duration,
    pub trace_fetches: bool,
    #[cfg(not(target_arch = "wasm32"))]
    pub extra_roots: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub(crate) enum ClientError {
    /// The connection failed or broke. The request may or may not have reached the server.
    Transport(String),
    /// The server rejected the request.
    Server(pb::Error),
    /// The server sent a response that does not match the request.
    Protocol(String),
    /// The token source returned no access token.
    Token(String),
}

impl ClientError {
    /// The database was taken over: another instance took its lease, or another key took the owner's slot.
    pub fn is_fenced(&self) -> bool {
        matches!(self, Self::Server(e) if matches!(e.code(), pb::ErrorCode::Fenced | pb::ErrorCode::SlotTaken))
    }

    /// The server could not complete the request for now, e.g. because its database was unreachable. The request may
    /// have taken effect.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Server(e) if matches!(e.code(), pb::ErrorCode::Internal | pb::ErrorCode::RateLimited))
    }

    /// Another key holds the slot of the access token's owner.
    pub fn is_slot_taken(&self) -> bool {
        matches!(self, Self::Server(e) if e.code() == pb::ErrorCode::SlotTaken)
    }

    /// The commit would exceed the bound of the client's key.
    pub fn is_quota_exceeded(&self) -> bool {
        matches!(self, Self::Server(e) if e.code() == pb::ErrorCode::QuotaExceeded)
    }

    pub fn is_lease_held(&self) -> bool {
        matches!(self, Self::Server(e) if e.code() == pb::ErrorCode::LeaseHeld)
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Server(e) if e.code() == pb::ErrorCode::NotFound)
    }

    /// The server rejected the access token, or the token source returned none.
    pub fn is_access_denied(&self) -> bool {
        matches!(self, Self::Server(e) if e.code() == pb::ErrorCode::AccessDenied) || matches!(self, Self::Token(_))
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(reason) => write!(f, "connection: {reason}"),
            Self::Server(e) => write!(f, "server: {}: {}", e.code().as_str_name(), e.detail),
            Self::Protocol(reason) => write!(f, "protocol: {reason}"),
            Self::Token(reason) => write!(f, "access token: {reason}"),
        }
    }
}

fn transport(err: impl fmt::Display) -> ClientError {
    ClientError::Transport(err.to_string())
}

/// Limits the server sent in `HelloOk`.
// `ping_interval` is only used by the native ping thread. In a browser the connection worker sends the pings.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub max_frame_bytes: u32,
    pub ping_interval: Duration,
}

pub(crate) struct Client {
    config: ClientConfig,
    socket: Option<Box<dyn Transport>>,
    /// Whether the connection is usable. After a break the transport is kept, because in a browser it is the
    /// connection worker, which cannot be started again during a call from SQLite.
    connected: bool,
    limits: Limits,
    next_id: u64,
    last_request: Moment,
    /// Databases whose lease the server revoked, with the newest lease epoch it named. A lease with an older epoch is
    /// revoked; one taken later, with this epoch or a newer one, is not.
    revoked: HashMap<String, u64>,
    /// Databases revoked since the last `take_unreported`, for the takeover listener.
    unreported: Vec<String>,
    /// Number of logins so far. A database opened on an earlier login must be opened again on the current
    /// connection: the server keeps open databases per connection.
    logins: u64,
    /// Request id of the login's `Proof` while its answer is unread. See `say_hello`.
    login_pending: Option<u64>,
    /// The cache scope of the last login, empty from a server that sends none. See `cache_scope`.
    cache_scope: Vec<u8>,
    /// Time from which the connection counts as broken, so that the next request reconnects with a new access token
    /// before the server closes the connection. `None` without a token.
    token_renewal: Option<Moment>,
    /// Block ranges of all fetches, if `trace_fetches` is set in the configuration.
    trace: Option<Vec<(u64, u64)>>,
}

impl Client {
    /// Connects to the server and logs in. The answer to the login is read with the first request: see `say_hello`.
    pub fn connect(config: ClientConfig) -> Result<Self, ClientError> {
        let config_trace = config.trace_fetches.then(Vec::new);
        let mut client = Client {
            config,
            socket: None,
            connected: false,
            limits: Limits {
                max_frame_bytes: 0,
                ping_interval: Duration::from_secs(10),
            },
            next_id: 0,
            last_request: Moment::now(),
            revoked: HashMap::new(),
            unreported: Vec::new(),
            logins: 0,
            login_pending: None,
            cache_scope: Vec::new(),
            token_renewal: None,
            trace: config_trace,
        };
        client.reconnect()?;
        Ok(client)
    }

    /// Logs in over a transport that was opened elsewhere, as `connect` does. In a browser the transport must be
    /// created before SQLite blocks, so the client cannot dial it itself.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub fn with_transport(transport: Box<dyn Transport>, config: ClientConfig) -> Result<Self, ClientError> {
        let trace = config.trace_fetches.then(Vec::new);
        let mut client = Client {
            config,
            socket: Some(transport),
            connected: true,
            limits: Limits {
                max_frame_bytes: 0,
                ping_interval: Duration::from_secs(10),
            },
            next_id: 0,
            last_request: Moment::now(),
            revoked: HashMap::new(),
            unreported: Vec::new(),
            logins: 0,
            login_pending: None,
            cache_scope: Vec::new(),
            token_renewal: None,
            trace,
        };
        client.log_in()?;
        Ok(client)
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Where the caches of this client's databases are kept: the cache scope the server sent at the last login, or
    /// `None` from a server that sends none. Known once the login is answered, which is at the latest with the answer
    /// to the first request after it.
    pub fn cache_scope(&self) -> Option<&[u8]> {
        (!self.cache_scope.is_empty()).then_some(self.cache_scope.as_slice())
    }

    /// Whether the connection is usable. It is not once the access token is due for renewal: the callers then
    /// reconnect and resume their databases, as after a broken connection.
    pub fn is_connected(&self) -> bool {
        self.is_open() && !self.token_renewal.is_some_and(|due| Moment::now() >= due)
    }

    /// Whether the connection is open, also if the access token is due for renewal. The server accepts pings with an
    /// expired token, so the leases stay renewed until the next request reconnects. Only the native ping thread asks.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub fn is_open(&self) -> bool {
        self.connected && self.socket.is_some()
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub fn idle_for(&self) -> Duration {
        self.last_request.elapsed()
    }

    /// Whether the server revoked the lease of `db_id` with epoch `lease_epoch`.
    /// Number of logins so far, see `logins`.
    pub fn logins(&self) -> u64 {
        self.logins
    }

    pub fn was_revoked(&self, db_id: &str, lease_epoch: u64) -> bool {
        self.revoked.get(db_id).is_some_and(|&newer| newer > lease_epoch)
    }

    /// Records a `LeaseRevoked` from the server. In a browser the connection worker also hands it over as soon as it
    /// arrives, so it may be recorded twice; the second time changes nothing.
    pub fn note_revoked(&mut self, revoked: pb::LeaseRevoked) {
        let newer = self.revoked.entry(revoked.db_id.clone()).or_insert(0);
        if revoked.new_lease_epoch > *newer {
            *newer = revoked.new_lease_epoch;
            if !self.unreported.contains(&revoked.db_id) {
                self.unreported.push(revoked.db_id);
            }
        }
    }

    /// Returns the databases revoked since the last call.
    pub fn take_unreported(&mut self) -> Vec<String> {
        std::mem::take(&mut self.unreported)
    }

    /// Block ranges fetched so far. Empty unless `trace_fetches` is set.
    pub fn fetch_trace(&self) -> Vec<(u64, u64)> {
        self.trace.clone().unwrap_or_default()
    }

    /// Marks the connection as broken, as after a network failure. The transport is kept so that it can be reopened.
    pub fn disconnect(&mut self) {
        self.connected = false;
    }

    /// Whether the server accepted a connection since the last call that returned true. Does not block. See
    /// `Transport::reachable`.
    pub fn reachable(&mut self) -> bool {
        match &mut self.socket {
            Some(socket) => socket.reachable(),
            None => true,
        }
    }

    /// Opens a new connection and logs in. Databases opened on the old connection must be resumed.
    pub fn reconnect(&mut self) -> Result<(), ClientError> {
        self.open_socket()?;
        self.log_in()
    }

    fn open_socket(&mut self) -> Result<(), ClientError> {
        match &mut self.socket {
            Some(socket) => socket.reopen().map_err(ClientError::Transport)?,
            None => self.socket = Some(dial(&self.config).map_err(ClientError::Transport)?),
        }
        self.connected = true;
        Ok(())
    }

    /// Logs in on the open connection. If the server rejects the access token, asks the token source for a new one
    /// and tries once more: the token may have expired just before the login.
    fn log_in(&mut self) -> Result<(), ClientError> {
        match self.say_hello() {
            Err(err) if err.is_access_denied() && self.config.token.is_some() => {
                // The server closes the connection after rejecting a token.
                self.open_socket()?;
                self.say_hello()
            }
            result => result,
        }
    }

    /// Logs in on a new connection: sends `Hello`, signs the challenge and sends the `Proof`. Does not wait for the
    /// answer to the `Proof`: the next request goes out right behind it, and `finish_login` reads the answer before
    /// the request's. The server reads the frames of a connection in order, so it answers the request after the
    /// login, and closes the connection without answering it if the login fails. That saves a round trip on each
    /// login.
    ///
    /// The server checks the access token on `Hello`, so a rejected token is still returned here. A key the server
    /// does not admit, or a signature it does not accept, is returned by the next request.
    fn say_hello(&mut self) -> Result<(), ClientError> {
        self.login_pending = None;
        let signer = std::sync::Arc::clone(&self.config.signer);
        let public_key = signer.public_key();
        let access_token = match &self.config.token {
            Some(source) => source.token().map_err(ClientError::Token)?,
            None => zeroize::Zeroizing::new(String::new()),
        };
        let hello = client_frame::Body::Hello(pb::Hello {
            protocol_version: PROTOCOL_VERSION,
            instance_id: self.config.instance_id.to_vec(),
            sig_alg: crate::identity::wire_algorithm(signer.algorithm()),
            public_key: public_key.clone(),
            access_token: access_token.to_string(),
        });
        // Refuse a server that does not send a challenge: it would accept any client under any subject.
        let challenge = match self.call(hello)? {
            server_frame::Body::Challenge(challenge) => challenge,
            other => {
                return Err(ClientError::Protocol(format!(
                    "expected Challenge, got {other:?}; refusing a server that does not authenticate clients"
                )));
            }
        };
        // The signer holds the private key. The client only receives the signature.
        let signed = crate::identity::login_transcript(
            &challenge.server_id,
            &challenge.nonce,
            &self.config.instance_id,
            signer.algorithm(),
            &public_key,
        );
        let proof = self.send(client_frame::Body::Proof(pb::Proof {
            signature: signer.sign(&signed),
        }))?;
        self.login_pending = Some(proof);
        // Counted now, so that a database opened on the old connection is resumed before its next request.
        self.logins += 1;
        // Until the answer is read, the server's ping interval and token lifetime are unknown. A short interval keeps
        // the connection open also if the first request comes late and the server pings often.
        self.token_renewal = None;
        self.limits.ping_interval = LOGIN_PING_INTERVAL;
        if let Some(socket) = &mut self.socket {
            socket.logged_in(LOGIN_PING_INTERVAL);
        }
        Ok(())
    }

    /// Reads the answer to the login's `Proof` if it is still unread, and stores the limits from `HelloOk`. A failed
    /// login breaks the connection: the server closes it.
    fn finish_login(&mut self) -> Result<(), ClientError> {
        let Some(proof) = self.login_pending else {
            return Ok(());
        };
        let answer = loop {
            let frame = self.receive()?;
            if frame.request_id == proof {
                break frame.body;
            }
        };
        self.login_pending = None;
        match answer {
            Some(server_frame::Body::HelloOk(ok)) => {
                if ok.cache_scope.len() > MAX_CACHE_SCOPE_BYTES {
                    self.connected = false;
                    return Err(ClientError::Protocol(format!(
                        "cache scope of {} bytes, at most {MAX_CACHE_SCOPE_BYTES} are allowed",
                        ok.cache_scope.len()
                    )));
                }
                self.cache_scope = ok.cache_scope;
                self.limits = Limits {
                    max_frame_bytes: ok.max_frame_bytes,
                    ping_interval: Duration::from_millis(ok.ping_interval_ms.into()),
                };
                let ttl = Duration::from_millis(ok.access_token_ttl_ms);
                self.token_renewal =
                    (!ttl.is_zero()).then(|| Moment::now().plus(ttl - TOKEN_RENEWAL_MARGIN.min(ttl / 2)));
                if let Some(socket) = &mut self.socket {
                    socket.logged_in(self.limits.ping_interval);
                }
                Ok(())
            }
            Some(server_frame::Body::Error(e)) => {
                self.connected = false;
                Err(ClientError::Server(e))
            }
            other => {
                self.connected = false;
                Err(ClientError::Protocol(format!("expected HelloOk, got {other:?}")))
            }
        }
    }

    /// Sends one request and returns the response to it.
    pub fn call(&mut self, body: client_frame::Body) -> Result<server_frame::Body, ClientError> {
        let id = self.send(body)?;
        self.finish_login()?;
        loop {
            let frame = self.receive()?;
            if frame.request_id != id {
                continue;
            }
            return match frame.body {
                Some(server_frame::Body::Error(e)) => Err(ClientError::Server(e)),
                Some(body) => Ok(body),
                None => Err(ClientError::Protocol("empty response".into())),
            };
        }
    }

    /// Deletes a database on the server. Succeeds if it does not exist. It must not be open on this connection.
    pub fn delete(&mut self, db_id: &str, takeover: bool) -> Result<(), ClientError> {
        let answer = self.call(client_frame::Body::Delete(pb::Delete {
            db_id: db_id.into(),
            takeover,
        }))?;
        match answer {
            server_frame::Body::Ok(_) => Ok(()),
            other => Err(ClientError::Protocol(format!("expected Ok, got {other:?}"))),
        }
    }

    /// Passes the slot of the access token's owner to this client's key. The server deletes the databases of the key
    /// that held it before. A new holder starts with an empty label.
    pub fn claim_slot(&mut self) -> Result<pb::Slot, ClientError> {
        match self.call(client_frame::Body::ClaimSlot(pb::ClaimSlot {}))? {
            server_frame::Body::Slot(slot) => Ok(slot),
            other => Err(ClientError::Protocol(format!("expected Slot, got {other:?}"))),
        }
    }

    /// Returns the bound of this client's key and the bytes its databases hold.
    pub fn usage(&mut self) -> Result<pb::Usage, ClientError> {
        match self.call(client_frame::Body::GetUsage(pb::GetUsage {}))? {
            server_frame::Body::Usage(usage) => Ok(usage),
            other => Err(ClientError::Protocol(format!("expected Usage, got {other:?}"))),
        }
    }

    /// Sets the label of the owner's slot, which this client's key must hold.
    pub fn set_slot_label(&mut self, label: &str) -> Result<pb::Slot, ClientError> {
        match self.call(client_frame::Body::SetSlotLabel(pb::SetSlotLabel {
            label: label.into(),
        }))? {
            server_frame::Body::Slot(slot) => Ok(slot),
            other => Err(ClientError::Protocol(format!("expected Slot, got {other:?}"))),
        }
    }

    /// Releases the owner's slot and deletes all databases of this client's key. No database may be open on this
    /// connection.
    pub fn delete_slot(&mut self) -> Result<(), ClientError> {
        match self.call(client_frame::Body::DeleteSlot(pb::DeleteSlot {}))? {
            server_frame::Body::Ok(_) => Ok(()),
            other => Err(ClientError::Protocol(format!("expected Ok, got {other:?}"))),
        }
    }

    /// Returns the blocks changed since `from_version`, from the server's change log. Used to catch up an outdated
    /// local copy.
    pub fn changes(&mut self, db_id: &str, from_version: u64) -> Result<pb::Changes, ClientError> {
        let answer = self.call(client_frame::Body::Changed(pb::Changed {
            db_id: db_id.into(),
            from_version,
        }))?;
        match answer {
            server_frame::Body::Changes(changes) => Ok(changes),
            other => Err(ClientError::Protocol(format!("expected Changes, got {other:?}"))),
        }
    }

    /// Fetches a range of blocks of `block_size` bytes each. The server may split the response across several
    /// frames.
    pub fn fetch(&mut self, fetch: pb::Fetch, block_size: usize) -> Result<Vec<Vec<u8>>, ClientError> {
        let expected = fetch.count;
        if let Some(trace) = &mut self.trace {
            trace.push((fetch.first_block, fetch.count));
        }
        let blocks = self.fetch_frames(fetch, expected, block_size)?;
        Ok(blocks.into_iter().map(|(_, data)| data).collect())
    }

    /// Fetches several block ranges of blocks of `block_size` bytes in one request and returns each block with its
    /// index.
    ///
    /// Used to catch up an outdated local copy. The blocks changed by recent commits are spread across the file, and
    /// one request per range would cost one round trip each.
    pub fn fetch_ranges(
        &mut self,
        db_id: &str,
        version: u64,
        ranges: &[(u64, u64)],
        block_size: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, ClientError> {
        if let Some(trace) = &mut self.trace {
            trace.extend(ranges.iter().copied());
        }
        let expected: u64 = ranges.iter().map(|(_, count)| count).sum();
        self.fetch_frames(
            pb::Fetch {
                db_id: db_id.into(),
                version,
                first_block: 0,
                count: 0,
                ranges: ranges
                    .iter()
                    .map(|&(first_block, count)| pb::Range { first_block, count })
                    .collect(),
            },
            expected,
            block_size,
        )
    }

    /// Reads the response frames of one fetch and pairs each block with its index. Each frame carries the index of
    /// its first block, and no frame spans two ranges, so every block's index follows from its frame.
    ///
    /// Every block must have `block_size` bytes. The page store slices blocks by the page size, so a shorter one
    /// would panic at the first read inside a VFS callback, and a longer one would be committed back as it is.
    fn fetch_frames(
        &mut self,
        fetch: pb::Fetch,
        expected: u64,
        block_size: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, ClientError> {
        let id = self.send(client_frame::Body::Fetch(fetch))?;
        self.finish_login()?;
        let mut blocks = Vec::new();
        loop {
            let frame = self.receive()?;
            if frame.request_id != id {
                continue;
            }
            match frame.body {
                Some(server_frame::Body::Pages(pages)) => {
                    if let Some(data) = pages.blocks.iter().find(|data| data.len() != block_size) {
                        return Err(ClientError::Protocol(format!(
                            "block of {} bytes, expected {block_size}",
                            data.len()
                        )));
                    }
                    for (offset, data) in pages.blocks.into_iter().enumerate() {
                        blocks.push((pages.first_block + offset as u64, data));
                    }
                    if pages.last {
                        if blocks.len() as u64 != expected {
                            return Err(ClientError::Protocol(format!(
                                "requested {expected} blocks, received {}",
                                blocks.len()
                            )));
                        }
                        return Ok(blocks);
                    }
                }
                Some(server_frame::Body::Error(e)) => return Err(ClientError::Server(e)),
                other => return Err(ClientError::Protocol(format!("expected Pages, got {other:?}"))),
            }
        }
    }

    /// Sends all parts of a commit without waiting between them and returns the new version.
    ///
    /// The server responds to every part it rejects, and always to the last part. The first rejection is returned.
    pub fn commit(&mut self, parts: Vec<pb::Commit>) -> Result<u64, ClientError> {
        let mut ids = Vec::with_capacity(parts.len());
        for part in parts {
            ids.push(self.send(client_frame::Body::Commit(part))?);
        }
        self.finish_login()?;
        let Some(&last) = ids.last() else {
            return Err(ClientError::Protocol("commit without parts".into()));
        };
        let mut refusal = None;
        loop {
            let frame = self.receive()?;
            if !ids.contains(&frame.request_id) {
                continue;
            }
            match frame.body {
                Some(server_frame::Body::Error(e)) => {
                    refusal.get_or_insert(e);
                    if frame.request_id == last {
                        return Err(ClientError::Server(refusal.unwrap_or_default()));
                    }
                }
                Some(server_frame::Body::CommitAck(ack)) if frame.request_id == last => {
                    return match refusal {
                        Some(e) => Err(ClientError::Server(e)),
                        None => Ok(ack.version),
                    };
                }
                other => {
                    return Err(ClientError::Protocol(format!(
                        "unexpected response to a commit: {other:?}"
                    )));
                }
            }
        }
    }

    fn send(&mut self, body: client_frame::Body) -> Result<u64, ClientError> {
        if !self.connected {
            return Err(ClientError::Transport("not connected".into()));
        }
        let socket = self
            .socket
            .as_mut()
            .ok_or_else(|| ClientError::Transport("not connected".into()))?;
        self.next_id += 1;
        let frame = pb::ClientFrame {
            request_id: self.next_id,
            body: Some(body),
        };
        if let Err(err) = socket.send(frame.encode_to_vec()) {
            self.connected = false;
            return Err(transport(err));
        }
        self.last_request = Moment::now();
        Ok(self.next_id)
    }

    /// Returns the next response frame. Frames the server sends unprompted (request id 0, such as `LeaseRevoked`)
    /// are handled here and skipped.
    fn receive(&mut self) -> Result<pb::ServerFrame, ClientError> {
        loop {
            if !self.connected {
                return Err(ClientError::Transport("not connected".into()));
            }
            let socket = self
                .socket
                .as_mut()
                .ok_or_else(|| ClientError::Transport("not connected".into()))?;
            let data = match socket.receive() {
                Ok(data) => data,
                Err(err) => {
                    self.connected = false;
                    return Err(ClientError::Transport(err));
                }
            };
            let frame = pb::ServerFrame::decode(data.as_ref())
                .map_err(|err| ClientError::Protocol(format!("malformed frame: {err}")))?;
            if frame.request_id == 0 {
                if let Some(server_frame::Body::LeaseRevoked(revoked)) = frame.body {
                    self.note_revoked(revoked);
                }
                continue;
            }
            return Ok(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use prost::Message as _;
    use sqlite_remote_protocol::v1::{self as pb, client_frame, server_frame};

    use super::{Client, ClientConfig};
    use crate::transport::Transport;
    use crate::{Algorithm, Signer};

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

    /// A server that answers in memory and records what the client does on the connection, in order.
    struct Recording {
        answers: VecDeque<Vec<u8>>,
        /// `send <request>`, `receive`, or `ping every <interval>` for each call of `logged_in`.
        log: Arc<Mutex<Vec<String>>>,
        /// The answer to the `Proof`: `HelloOk`, or this error.
        refuse: Option<pb::ErrorCode>,
    }

    impl Transport for Recording {
        fn send(&mut self, frame: Vec<u8>) -> Result<(), String> {
            let frame = pb::ClientFrame::decode(frame.as_slice()).map_err(|err| err.to_string())?;
            let (name, body) = match frame.body {
                Some(client_frame::Body::Hello(_)) => (
                    "Hello",
                    server_frame::Body::Challenge(pb::Challenge {
                        nonce: vec![1; 32],
                        server_id: "ws://recording".into(),
                        expires_at_ms: u64::MAX,
                    }),
                ),
                Some(client_frame::Body::Proof(_)) => (
                    "Proof",
                    match self.refuse {
                        Some(code) => server_frame::Body::Error(pb::Error {
                            code: code.into(),
                            detail: "refused".into(),
                            ..Default::default()
                        }),
                        None => server_frame::Body::HelloOk(pb::HelloOk {
                            protocol_version: 1,
                            max_frame_bytes: 1 << 20,
                            ping_interval_ms: 10_000,
                            lease_ttl_ms: 300_000,
                            access_token_ttl_ms: 0,
                            cache_scope: Vec::new(),
                        }),
                    },
                ),
                Some(client_frame::Body::Delete(_)) => ("Delete", server_frame::Body::Ok(pb::Ok {})),
                other => return Err(format!("unexpected request {other:?}")),
            };
            self.log.lock().unwrap().push(format!("send {name}"));
            // A server that refused the login closes the connection: it answers nothing after the refusal.
            if self.refuse.is_none() || name != "Delete" {
                let answer = pb::ServerFrame {
                    request_id: frame.request_id,
                    body: Some(body),
                };
                self.answers.push_back(answer.encode_to_vec());
            }
            Ok(())
        }

        fn receive(&mut self) -> Result<Vec<u8>, String> {
            self.log.lock().unwrap().push("receive".into());
            self.answers.pop_front().ok_or_else(|| "connection closed".into())
        }

        fn reopen(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn reachable(&mut self) -> bool {
            true
        }

        fn logged_in(&mut self, ping_interval: Duration) {
            self.log.lock().unwrap().push(format!("ping every {ping_interval:?}"));
        }
    }

    fn recording(refuse: Option<pb::ErrorCode>) -> (Client, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = Recording {
            answers: VecDeque::new(),
            log: Arc::clone(&log),
            refuse,
        };
        let config = ClientConfig {
            url: "ws://recording".into(),
            signer: Arc::new(NoKey),
            token: None,
            instance_id: [3; 16],
            timeout: Duration::from_secs(1),
            trace_fetches: false,
            #[cfg(not(target_arch = "wasm32"))]
            extra_roots: Vec::new(),
        };
        let client = Client::with_transport(Box::new(transport), config).unwrap();
        (client, log)
    }

    fn taken(log: &Mutex<Vec<String>>) -> Vec<String> {
        std::mem::take(&mut *log.lock().unwrap())
    }

    /// The login does not wait for the answer to the `Proof`. The first request goes out right behind it, and the
    /// client reads both answers after sending it: one round trip less than waiting for `HelloOk`.
    #[test]
    fn the_first_request_goes_out_behind_the_proof() {
        let (mut client, log) = recording(None);
        assert_eq!(
            taken(&log),
            ["send Hello", "receive", "send Proof", "ping every 1s"],
            "the login sends the Proof without waiting for its answer"
        );
        assert_eq!(client.logins(), 1);

        client.delete("db", false).unwrap();
        assert_eq!(
            taken(&log),
            ["send Delete", "receive", "ping every 10s", "receive"],
            "the request is sent before the answer to the Proof is read"
        );
        assert_eq!(client.limits().max_frame_bytes, 1 << 20);
        assert_eq!(client.limits().ping_interval, Duration::from_secs(10));

        client.delete("db", false).unwrap();
        assert_eq!(taken(&log), ["send Delete", "receive"]);
    }

    /// A key the server refuses at the `Proof` is reported by the first request, and the connection counts as broken:
    /// the server closes it.
    #[test]
    fn a_refused_login_fails_the_first_request() {
        let (mut client, _log) = recording(Some(pb::ErrorCode::AccessDenied));
        let err = client.delete("db", false).unwrap_err();
        assert!(err.is_access_denied(), "{err}");
        assert!(!client.is_connected());
    }
}
