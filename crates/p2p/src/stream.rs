// SPDX-License-Identifier: Apache-2.0
//! Byte streams between two members of the swarm, to a named service
//! (`org.velarx.Stream`, on `p2p-stream.sock`): a program of the node
//! listens on a service, a program of another member connects to it, and
//! each is given one end, a connected unix stream socket.  What flows in a
//! stream is the business of the two programs.
//!
//! A stream is a bidirectional stream of the QUIC connection of streams to
//! the peer ([`crate::quic::Quic::open_stream`]): admitted as all the QUIC
//! traffic is (the swarm key or the certificate of the authority), with the
//! flow control of QUIC.  The connection proves membership; who is at each
//! end is proved on each stream by the key of its node (its peer id), over
//! the TLS exporter of the connection, so that a proof is good on that
//! connection only; with an authority, that key must be the one of the
//! certificate of the connection, on both ends (the roles of a certificate
//! are not passed over with another member's key).  The node that opens
//! sends:
//!
//! * the version (1), the length of the service (u8) and the service;
//! * its public key (protobuf) and its signature, each with its length
//!   (u16), of `OPEN`, the exporter and the service.
//!
//! The node that listens answers with a status (`Status`), its public
//! key and its signature of `ANSWER`, the exporter, the service and the
//! status, and a reason (u16 and text, maybe empty).  The opener takes only
//! the answer of the peer it asked for.  It takes a stream only from a peer
//! connected to it (a member), within its limits and the listener's queue.
//! After an open answer the stream carries the bytes: what one end writes
//! the other reads, the end of what one end sends (a FIN) is a
//! shutdown(SHUT_WR) of the other's socket, and one that stops reading is a
//! shutdown(SHUT_RD).  An end that goes away (an error of its socket, the
//! connection lost, the node that stops) resets the stream, and the other
//! end's socket is closed both ways.  Each direction is copied through one
//! buffer of [`PIECE`] bytes: what a slow reader leaves is held by the
//! windows of QUIC and of the sockets, not by the node.

use crate::quic::{Quic, NO_STREAMS};
use libp2p::identity::{Keypair, PublicKey};
use libp2p::PeerId;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info};
use velarx_base::sync::Locked;

/// The version of the header of a stream.
pub(crate) const VERSION: u8 = 1;

/// The label of the exporter of the connection that the proofs sign.
const EXPORTER_LABEL: &[u8] = b"EXPORTER-velarx-stream";

/// The longest public key and signature of a header.
const MAX_PROOF: usize = 512;

/// The longest reason of an answer.
const MAX_REASON: usize = 1024;

/// The bytes copied at once in each direction of a stream.
pub const PIECE: usize = 64 << 10;

/// The streams that may wait for their listener to take them.
const QUEUE: usize = 16;

/// The code a stream is reset with when one end went away.
const ABORT: u32 = 1;

/// What the node that listens answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Status {
    /// The stream is given to the listener: the bytes follow
    Open = 0,
    NoListener = 1,
    /// Over a limit of the listener's node, or its listener is behind
    Limited = 2,
    /// The opener is not connected to the listener's node
    NotMember = 3,
    /// Not a header of a stream
    Invalid = 4,
}

impl Status {
    fn of(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Open,
            1 => Self::NoListener,
            2 => Self::Limited,
            3 => Self::NotMember,
            4 => Self::Invalid,
            _ => return None,
        })
    }
}

/// What the node takes (`[...settings.stream]`).
#[derive(Debug, Clone, PartialEq)]
pub struct Limits {
    /// The streams open at once on the node, both ways
    pub max_streams: usize,
    /// The streams open at once with one member, both ways
    pub max_per_peer: usize,
    /// The time an open may take, from the connection to the answer
    pub open_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_streams: 256,
            max_per_peer: 32,
            open_timeout: Duration::from_secs(10),
        }
    }
}

/// Why a stream is not opened or not listened to.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Refused {
    #[error("`{0}` is not a service: 1 to 128 letters, digits, `-`, `_` and `.`")]
    InvalidService(String),
    #[error("another client listens on `{0}` on this node")]
    ServiceTaken(String),
    #[error("nothing listens on `{service}` on {peer}")]
    NoListener { peer: PeerId, service: String },
    #[error("{peer} cannot be reached: {reason}")]
    Unreachable { peer: PeerId, reason: String },
    #[error("{0}")]
    Limited(String),
    #[error(
        "streams are not enabled on this node (`enabled` of [sources.external.settings.stream])"
    )]
    Off,
}

/// A stream given to a listener: the member that opened it and the
/// listener's end.
pub type Given = (PeerId, OwnedFd);

/// The listener of a service.
struct Listener {
    id: u64,
    tx: mpsc::Sender<Given>,
}

#[derive(Default)]
struct State {
    listeners: HashMap<String, Listener>,
    per_peer: HashMap<PeerId, usize>,
    next: u64,
}

/// The streams of the node: its listeners, and what is open.
pub struct Streams {
    limits: Limits,
    identity: Keypair,
    /// Who is connected to the node: only they open streams to it
    members: watch::Receiver<crate::P2PStatus>,
    state: Mutex<State>,
    /// The streams open now
    open: watch::Sender<usize>,
}

/// The place of an open stream in the counts of the node: given back when
/// it is dropped, whatever ended the stream.
struct Ticket {
    streams: Arc<Streams>,
    peer: PeerId,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.streams.state.locked();
        if let Some(n) = state.per_peer.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                state.per_peer.remove(&self.peer);
            }
        }
        self.streams.open.send_modify(|n| *n -= 1);
    }
}

/// A service listened to: the streams opened to it, until it is dropped.
pub struct Listening {
    rx: mpsc::Receiver<Given>,
    service: String,
    id: u64,
    streams: Arc<Streams>,
}

impl Listening {
    /// The next stream opened to the service.
    pub async fn next(&mut self) -> Option<Given> {
        self.rx.recv().await
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        let mut state = self.streams.state.locked();
        if state
            .listeners
            .get(&self.service)
            .is_some_and(|l| l.id == self.id)
        {
            state.listeners.remove(&self.service);
            info!("Nothing listens on the stream service `{}`", self.service);
        }
    }
}

/// A header of a stream as it was proved.
pub(crate) struct Proved {
    pub(crate) peer: PeerId,
    pub(crate) service: String,
}

impl Streams {
    pub fn new(
        limits: Limits,
        identity: Keypair,
        members: watch::Receiver<crate::P2PStatus>,
    ) -> Arc<Self> {
        Arc::new(Self {
            limits,
            identity,
            members,
            state: Mutex::default(),
            open: watch::channel(0).0,
        })
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The streams open now, both ways, as they change.
    pub fn open(&self) -> watch::Receiver<usize> {
        self.open.subscribe()
    }

    /// A place for a stream with `peer`, within the limits.
    fn take(self: &Arc<Self>, peer: PeerId) -> Result<Ticket, String> {
        let mut state = self.state.locked();
        let open = *self.open.borrow();
        if open >= self.limits.max_streams {
            return Err(format!(
                "{open} streams are open on this node, the most of max_streams"
            ));
        }
        let with = state.per_peer.entry(peer).or_default();
        if *with >= self.limits.max_per_peer {
            return Err(format!(
                "{with} streams are open with {peer}, the most of max_per_peer"
            ));
        }
        *with += 1;
        self.open.send_modify(|n| *n += 1);
        Ok(Ticket {
            streams: self.clone(),
            peer,
        })
    }

    /// Take the streams opened to `service`: one listener a service.
    pub fn listen(self: &Arc<Self>, service: &str) -> Result<Listening, Refused> {
        if !crate::broadcast::is_topic(service) {
            return Err(Refused::InvalidService(service.to_string()));
        }
        let mut state = self.state.locked();
        if state.listeners.contains_key(service) {
            return Err(Refused::ServiceTaken(service.to_string()));
        }
        state.next += 1;
        let id = state.next;
        let (tx, rx) = mpsc::channel(QUEUE);
        state
            .listeners
            .insert(service.to_string(), Listener { id, tx });
        info!("Listening on the stream service `{service}`");
        Ok(Listening {
            rx,
            service: service.to_string(),
            id,
            streams: self.clone(),
        })
    }

    /// A stream to `service` on `peer`, whose QUIC endpoint is at `addr`:
    /// the local end of it.
    pub async fn connect(
        self: &Arc<Self>,
        quic: &Arc<Quic>,
        addr: SocketAddr,
        peer: PeerId,
        service: &str,
    ) -> Result<OwnedFd, Refused> {
        if !crate::broadcast::is_topic(service) {
            return Err(Refused::InvalidService(service.to_string()));
        }
        let ticket = self.take(peer).map_err(|reason| {
            info!("A stream to `{service}` on {peer} is not opened: {reason}");
            Refused::Limited(reason)
        })?;
        let unreachable = |reason: String| Refused::Unreachable { peer, reason };
        let timeout = self.limits.open_timeout;
        let opened = tokio::time::timeout(timeout, self.open_to(quic, addr, peer, service))
            .await
            .unwrap_or_else(|_| {
                Err(unreachable(format!(
                    "no answer in {} s (open_timeout_secs)",
                    timeout.as_secs()
                )))
            });
        let (connection, send, recv) = match opened {
            Ok(stream) => stream,
            Err(e) => {
                info!("A stream to `{service}` on {peer} is not opened: {e}");
                return Err(e);
            }
        };
        let (local, theirs) = pair().map_err(|e| unreachable(format!("no socket pair: {e}")))?;
        let what = format!("to `{service}` on {peer}");
        info!("Stream {what} opened");
        tokio::spawn(relay(local, connection, send, recv, ticket, what));
        Ok(theirs)
    }

    /// Open a stream to `service` on `peer`, at `addr`, and read its answer.
    async fn open_to(
        &self,
        quic: &Arc<Quic>,
        addr: SocketAddr,
        peer: PeerId,
        service: &str,
    ) -> Result<(quinn::Connection, quinn::SendStream, quinn::RecvStream), Refused> {
        let unreachable = |reason: String| Refused::Unreachable { peer, reason };
        let (connection, certified, mut send, mut recv) = quic
            .open_stream(addr)
            .await
            .map_err(|e| unreachable(e.to_string()))?;
        let exporter = exporter_of(&connection, b"open").map_err(unreachable)?;
        let mut header = vec![VERSION, service.len() as u8];
        header.extend_from_slice(service.as_bytes());
        put_proof(
            &mut header,
            &self.identity,
            &velarx_signed_core::stream_open(&exporter, service.as_bytes()),
        );
        let lost = |e: &dyn std::fmt::Display| unreachable(format!("the stream: {e}"));
        send.write_all(&header).await.map_err(|e| lost(&e))?;
        let mut status = [0u8];
        match recv.read_exact(&mut status).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::ReadError(quinn::ReadError::Reset(code)))
                if code == NO_STREAMS.into() =>
            {
                return Err(unreachable(
                    "it takes no streams (`enabled` of its settings)".into(),
                ))
            }
            Err(e) => return Err(lost(&e)),
        }
        let answer = exporter_of(&connection, b"answer").map_err(unreachable)?;
        let who = read_proof(
            &mut recv,
            &velarx_signed_core::stream_answer(&answer, service.as_bytes(), status[0]),
        )
        .await
        .map_err(unreachable)?;
        if who != peer {
            return Err(unreachable(format!(
                "the node at {addr} is {who}, not the peer asked for"
            )));
        }
        if let Some(certified) = certified.filter(|c| *c != who) {
            return Err(unreachable(format!(
                "the node at {addr} has the certificate of {certified}, and answers as {who}"
            )));
        }
        let reason = read_text(&mut recv, MAX_REASON)
            .await
            .map_err(unreachable)?;
        let reason = if reason.is_empty() {
            String::new()
        } else {
            format!(": {reason}")
        };
        match Status::of(status[0]) {
            Some(Status::Open) => Ok((connection, send, recv)),
            Some(Status::NoListener) => Err(Refused::NoListener {
                peer,
                service: service.to_string(),
            }),
            Some(Status::Limited) => Err(Refused::Limited(format!("refused by {peer}{reason}"))),
            Some(Status::NotMember) => Err(unreachable(format!(
                "it has no connection to this node{reason}"
            ))),
            Some(Status::Invalid) | None => Err(unreachable(format!(
                "it does not take the stream (status {}){reason}",
                status[0]
            ))),
        }
    }

    /// Take a stream that a member opened on `connection`, whose
    /// certificate is of `certified` (with an authority): its header, its
    /// place, its listener; answer, then relay it.
    async fn accept(
        self: Arc<Self>,
        connection: quinn::Connection,
        certified: Option<PeerId>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let from = connection.remote_address();
        let timeout = self.limits.open_timeout;
        let header = tokio::time::timeout(
            timeout,
            read_header(&mut recv, || exporter_of(&connection, b"open")),
        )
        .await
        .unwrap_or_else(|_| Err(format!("no header in {} s", timeout.as_secs())));
        let Proved { peer, service } = match header {
            Ok(proved) => proved,
            Err(e) => {
                debug!("A stream from {from} is not taken: {e}");
                let _ = send.reset(ABORT.into());
                let _ = recv.stop(ABORT.into());
                return;
            }
        };
        if let Some(certified) = certified.filter(|c| *c != peer) {
            info!(
                "A stream from {from} to `{service}` is not taken: its header is signed by \
                 {peer}, its connection has the certificate of {certified}"
            );
            let _ = send.reset(ABORT.into());
            let _ = recv.stop(ABORT.into());
            return;
        }
        let taken = self.give(peer, &service);
        let (status, reason) = match &taken {
            Ok(_) => (Status::Open, String::new()),
            Err((status, reason)) => {
                info!("A stream from {peer} to `{service}` is refused: {reason}");
                (*status, reason.clone())
            }
        };
        let answered = tokio::time::timeout(
            timeout,
            self.answer(&connection, &mut send, &service, status, &reason),
        )
        .await
        .unwrap_or_else(|_| Err(format!("the answer not taken in {} s", timeout.as_secs())));
        match (taken, answered) {
            (Ok((ticket, local)), Ok(())) => {
                let what = format!("from {peer} to `{service}`");
                info!("Stream {what} opened");
                relay(local, connection, send, recv, ticket, what).await;
            }
            (Ok(_), Err(e)) => {
                info!("A stream from {peer} to `{service}` is lost before it opened: {e}");
                let _ = send.reset(ABORT.into());
                let _ = recv.stop(ABORT.into());
            }
            (Err(_), _) => {
                let _ = send.finish();
                let _ = recv.stop(0u32.into());
            }
        }
    }

    /// The place of a stream from `peer` to `service`, and the local end of
    /// it, given to its listener; or why not.
    fn give(
        self: &Arc<Self>,
        peer: PeerId,
        service: &str,
    ) -> Result<(Ticket, tokio::net::UnixStream), (Status, String)> {
        if !self.members.borrow().connected.contains(&peer) {
            return Err((
                Status::NotMember,
                "not connected to this node (a member is)".into(),
            ));
        }
        let ticket = self.take(peer).map_err(|r| (Status::Limited, r))?;
        let tx = self
            .state
            .locked()
            .listeners
            .get(service)
            .map(|l| l.tx.clone())
            .ok_or_else(|| (Status::NoListener, "nothing listens on it".to_string()))?;
        let (local, theirs) =
            pair().map_err(|e| (Status::Limited, format!("no socket pair: {e}")))?;
        tx.try_send((peer, theirs)).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => (
                Status::Limited,
                format!("its listener has {QUEUE} streams to take already"),
            ),
            mpsc::error::TrySendError::Closed(_) => {
                (Status::NoListener, "its listener is gone".to_string())
            }
        })?;
        Ok((ticket, local))
    }

    /// Answer the opener of a stream on `connection` with `status`.
    async fn answer(
        &self,
        connection: &quinn::Connection,
        send: &mut quinn::SendStream,
        service: &str,
        status: Status,
        reason: &str,
    ) -> Result<(), String> {
        let exporter = exporter_of(connection, b"answer")?;
        let mut answer = vec![status as u8];
        put_proof(
            &mut answer,
            &self.identity,
            &velarx_signed_core::stream_answer(&exporter, service.as_bytes(), status as u8),
        );
        let reason = &reason.as_bytes()[..reason.len().min(MAX_REASON)];
        answer.extend_from_slice(&(reason.len() as u16).to_be_bytes());
        answer.extend_from_slice(reason);
        send.write_all(&answer).await.map_err(|e| e.to_string())
    }
}

/// What takes the streams the members open to the node, for the QUIC
/// endpoint.
pub struct Accepting(pub Arc<Streams>);

impl crate::quic::StreamHandler for Accepting {
    fn opened(
        &self,
        connection: &quinn::Connection,
        certified: Option<PeerId>,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) {
        tokio::spawn(
            self.0
                .clone()
                .accept(connection.clone(), certified, send, recv),
        );
    }
}

/// A connected pair of unix stream sockets: the end the node relays, and
/// the one it hands over.
fn pair() -> std::io::Result<(tokio::net::UnixStream, OwnedFd)> {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    ours.set_nonblocking(true)?;
    Ok((tokio::net::UnixStream::from_std(ours)?, theirs.into()))
}

/// The exporter of `connection` for the proofs of `side`.
fn exporter_of(connection: &quinn::Connection, side: &[u8]) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    connection
        .export_keying_material(&mut out, EXPORTER_LABEL, side)
        .map_err(|_| "no TLS exporter".to_string())?;
    Ok(out)
}

/// Append the public key of `key` and its signature of `statement`, each
/// with its length.
pub(crate) fn put_proof(out: &mut Vec<u8>, key: &Keypair, statement: &[u8]) {
    let public = key.public().encode_protobuf();
    let signature = key.sign(statement).expect("an ed25519 key signs");
    for field in [&public, &signature] {
        out.extend_from_slice(&(field.len() as u16).to_be_bytes());
        out.extend_from_slice(field);
    }
}

/// A field of at most `max` bytes, after its length (u16).
async fn read_field<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len)
        .await
        .map_err(|e| format!("the stream: {e}"))?;
    let len = u16::from_be_bytes(len) as usize;
    if len > max {
        return Err(format!("a field of {len} bytes, more than {max}"));
    }
    let mut field = vec![0u8; len];
    recv.read_exact(&mut field)
        .await
        .map_err(|e| format!("the stream: {e}"))?;
    Ok(field)
}

async fn read_text<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
    max: usize,
) -> Result<String, String> {
    String::from_utf8(read_field(recv, max).await?).map_err(|_| "a text that is not UTF-8".into())
}

/// The peer whose key signed `statement`, as the proof that follows says.
async fn read_proof<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
    statement: &[u8],
) -> Result<PeerId, String> {
    let key = read_field(recv, MAX_PROOF).await?;
    let signature = read_field(recv, MAX_PROOF).await?;
    let key = PublicKey::try_decode_protobuf(&key).map_err(|_| "not a public key".to_string())?;
    if !key.verify(statement, &signature) {
        return Err("a wrong proof of its peer id".into());
    }
    Ok(key.to_peer_id())
}

/// The header of a stream, proved; `exporter` gives the exporter of the
/// connection it was opened on, asked once the service is read.
pub(crate) async fn read_header<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
    exporter: impl FnOnce() -> Result<[u8; 32], String>,
) -> Result<Proved, String> {
    let mut head = [0u8; 2];
    recv.read_exact(&mut head)
        .await
        .map_err(|e| format!("the stream: {e}"))?;
    if head[0] != VERSION {
        return Err(format!("version {} of the header", head[0]));
    }
    let mut service = vec![0u8; head[1] as usize];
    recv.read_exact(&mut service)
        .await
        .map_err(|e| format!("the stream: {e}"))?;
    let service = String::from_utf8(service)
        .ok()
        .filter(|s| crate::broadcast::is_topic(s))
        .ok_or("not a service")?;
    let exporter = exporter()?;
    let peer = read_proof(
        recv,
        &velarx_signed_core::stream_open(&exporter, service.as_bytes()),
    )
    .await?;
    Ok(Proved { peer, service })
}

/// Copy between the local end `local` and the stream (`send`, `recv`) of
/// `connection` both ways until both ended, or one end went away (the
/// stream is reset then, and `local` closed); `ticket` is given back after.
async fn relay(
    mut local: tokio::net::UnixStream,
    connection: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    ticket: Ticket,
    what: String,
) {
    let (mut sent, mut received) = (0u64, 0u64);
    let stopped = send.stopped();
    let ended = match local.as_fd().try_clone_to_owned() {
        Ok(control) => {
            let (mut reader, mut writer) = local.split();
            let pumps = async {
                tokio::try_join!(
                    up(&mut reader, &mut send, &mut sent, &control),
                    down(&mut recv, &mut writer, &mut received),
                )
                .map(|_| ())
            };
            tokio::select! {
                ended = pumps => ended,
                why = watch(&connection, stopped, &control) => Err(why),
            }
        }
        Err(e) => Err(format!("the local end: {e}")),
    };
    if ended.is_err() {
        let _ = send.reset(ABORT.into());
        let _ = recv.stop(ABORT.into());
    }
    drop(local);
    drop(ticket);
    match ended {
        Ok(()) => info!("Stream {what} closed: {sent} bytes sent, {received} received"),
        Err(why) => info!("Stream {what} reset: {sent} bytes sent, {received} received: {why}"),
    }
}

/// What ends a stream whatever its pumps wait for (a local end that sends
/// nothing, or reads nothing, after the other way ended): the connection
/// lost (the peer's node gone, or silent for its idle time), or a peer that
/// stops reading with an error.  A peer that stops reading with 0 is a
/// shutdown(SHUT_RD) of the local end (through `control`), which ends `up`.
async fn watch(
    connection: &quinn::Connection,
    stopped: impl std::future::Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>>,
    control: &OwnedFd,
) -> String {
    let stopped = async {
        match stopped.await {
            Ok(Some(code)) if code == 0u32.into() => {
                let _ = rustix::net::shutdown(control, rustix::net::Shutdown::Read);
            }
            Ok(Some(code)) => return format!("stopped by the peer (code {code})"),
            Ok(None) => {}
            Err(e) => return format!("the stream: {e}"),
        }
        std::future::pending().await
    };
    tokio::select! {
        why = stopped => why,
        e = connection.closed() => format!("the connection: {e}"),
    }
}

/// From the local end to the stream: its end is a FIN; a peer that stops
/// reading is a shutdown(SHUT_RD) of the local end (through `control`, a
/// descriptor of it).
async fn up(
    reader: &mut tokio::net::unix::ReadHalf<'_>,
    send: &mut quinn::SendStream,
    count: &mut u64,
    control: &OwnedFd,
) -> Result<(), String> {
    let mut buf = vec![0u8; PIECE];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| format!("the local end: {e}"))?;
        if n == 0 {
            let _ = send.finish();
            return Ok(());
        }
        match send.write_all(&buf[..n]).await {
            Ok(()) => *count += n as u64,
            Err(quinn::WriteError::Stopped(code)) if code == 0u32.into() => {
                let _ = rustix::net::shutdown(control, rustix::net::Shutdown::Read);
                return Ok(());
            }
            Err(e) => return Err(format!("the stream: {e}")),
        }
    }
}

/// From the stream to the local end: its FIN is a shutdown(SHUT_WR) of the
/// local end; a local end that takes no more stops the stream.
async fn down(
    recv: &mut quinn::RecvStream,
    writer: &mut tokio::net::unix::WriteHalf<'_>,
    count: &mut u64,
) -> Result<(), String> {
    let mut buf = vec![0u8; PIECE];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                if writer.write_all(&buf[..n]).await.is_err() {
                    let _ = recv.stop(0u32.into());
                    return Ok(());
                }
                *count += n as u64;
            }
            Ok(None) => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Err(quinn::ReadError::Reset(code)) => {
                return Err(format!("reset by the peer (code {code})"))
            }
            Err(e) => return Err(format!("the stream: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn streams(limits: Limits) -> Arc<Streams> {
        let status = crate::P2PStatus {
            peer_id: PeerId::random(),
            listen_addresses: Vec::new(),
            connected: Default::default(),
            quic_peers: Default::default(),
            provider_records: 0,
        };
        Streams::new(
            limits,
            Keypair::generate_ed25519(),
            watch::channel(status).1,
        )
    }

    #[test]
    fn the_places_are_given_back_when_a_stream_ends() {
        let s = streams(Limits {
            max_streams: 3,
            max_per_peer: 2,
            ..Limits::default()
        });
        let (a, b) = (PeerId::random(), PeerId::random());
        let first = s.take(a).unwrap();
        let _second = s.take(a).unwrap();
        assert!(s.take(a).err().unwrap().contains("max_per_peer"));
        let _third = s.take(b).unwrap();
        assert!(s.take(b).err().unwrap().contains("max_streams"));
        drop(first);
        assert_eq!(*s.open().borrow(), 2);
        assert!(s.take(a).is_ok());
    }

    #[test]
    fn a_service_has_one_listener_at_a_time() {
        let s = streams(Limits::default());
        assert!(matches!(s.listen("a b"), Err(Refused::InvalidService(_))));
        let first = s.listen("svc").unwrap();
        assert!(matches!(s.listen("svc"), Err(Refused::ServiceTaken(_))));
        drop(first);
        assert!(s.listen("svc").is_ok());
    }

    #[test]
    fn a_stream_from_a_peer_not_connected_is_refused() {
        let s = streams(Limits::default());
        let _l = s.listen("svc").unwrap();
        assert!(matches!(
            s.give(PeerId::random(), "svc"),
            Err((Status::NotMember, _))
        ));
        assert_eq!(*s.open().borrow(), 0);
    }

    /// The streams of a node with `identity`, to which `connected` are
    /// connected.
    fn streams_of(identity: &Keypair, connected: &[PeerId]) -> Arc<Streams> {
        let status = crate::P2PStatus {
            peer_id: identity.public().to_peer_id(),
            listen_addresses: Vec::new(),
            connected: connected.iter().copied().collect(),
            quic_peers: Default::default(),
            provider_records: 0,
        };
        Streams::new(
            Limits::default(),
            identity.clone(),
            watch::channel(status).1,
        )
    }

    /// With an authority, the key that signs a header or an answer is the
    /// one of the certificate of the connection: a member that may open
    /// streams does not open one as a member that may not, nor answers as
    /// another.
    #[tokio::test]
    async fn the_proof_of_a_stream_is_the_certificate_of_its_connection() {
        use crate::authority::tests::Swarm;
        use crate::authority::Role;
        let swarm = Swarm::new();
        let (server, puller, seed) = (
            swarm.node("server", None, Role::Both),
            swarm.node("puller", None, Role::Pull),
            swarm.node("seed", None, Role::Serve),
        );
        let bind = |node: &crate::authority::tests::Node| {
            Quic::bind(
                "127.0.0.1:0".parse().unwrap(),
                Arc::default(),
                node.authority(),
            )
            .unwrap()
        };
        let peer = |node: &crate::authority::tests::Node| node.key.public().to_peer_id();
        let (at_server, at_puller) = (bind(&server), bind(&puller));
        let addr = at_server.local_addr();
        let taking = streams_of(&server.key, &[peer(&puller), peer(&seed)]);
        at_server.take_streams(Arc::new(Accepting(taking.clone())));
        let mut listening = taking.listen("svc").unwrap();

        let forged = streams_of(&seed.key, &[]);
        let refused = forged
            .connect(&at_puller, addr, peer(&server), "svc")
            .await
            .unwrap_err();
        assert!(matches!(refused, Refused::Unreachable { .. }), "{refused}");
        assert_eq!(*forged.open().borrow(), 0);

        let honest = streams_of(&puller.key, &[]);
        let _mine = honest
            .connect(&at_puller, addr, peer(&server), "svc")
            .await
            .unwrap();
        let (from, _theirs) = listening.next().await.unwrap();
        assert_eq!(from, peer(&puller));
        assert!(listening.rx.try_recv().is_err());

        // (and the opener takes no answer signed by another key than the
        // certificate's)
        let other = swarm.node("other", None, Role::Both);
        let at_other = bind(&server);
        let answering = streams_of(&other.key, &[peer(&puller)]);
        at_other.take_streams(Arc::new(Accepting(answering.clone())));
        let _listening = answering.listen("svc").unwrap();
        let refused = honest
            .connect(&at_puller, at_other.local_addr(), peer(&other), "svc")
            .await
            .unwrap_err();
        assert!(
            matches!(&refused, Refused::Unreachable { reason, .. } if reason.contains("certificate")),
            "{refused}"
        );
    }

    #[test]
    fn a_proof_is_good_for_what_it_signed_only() {
        let key = Keypair::generate_ed25519();
        let mut out = Vec::new();
        let open = velarx_signed_core::stream_open(&[1u8; 32], b"svc");
        put_proof(&mut out, &key, &open);
        let len = u16::from_be_bytes([out[0], out[1]]) as usize;
        let public = PublicKey::try_decode_protobuf(&out[2..2 + len]).unwrap();
        let signature = &out[4 + len..];
        assert!(public.verify(&open, signature));
        let other = velarx_signed_core::stream_open(&[2u8; 32], b"svc");
        assert!(!public.verify(&other, signature));
        let answer = velarx_signed_core::stream_answer(&[1u8; 32], b"svc", 0);
        assert!(!public.verify(&answer, signature));
    }

    /// What the node key signs is on the wire: the bytes are pinned in
    /// crates/signed-core (src/tests.rs); here the callers are the ones that
    /// call it, and the header of the request of enrolment is as it was.
    #[test]
    fn what_the_node_key_signs_is_made_by_the_crate() {
        assert_eq!(
            crate::broadcast::signed("ab", 0x0102, 0xff00_0000_0000_0003, "xyz"),
            velarx_signed_core::broadcast(b"ab", 0x0102, 0xff00_0000_0000_0003, b"xyz")
        );
        assert_eq!(crate::ca::REQUEST_HEADER, "velarx-enrolment/1");
    }
}
