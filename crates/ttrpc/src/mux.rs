// SPDX-License-Identifier: Apache-2.0
//! The multiplexed socket of NRI: one stream socket (the trunk) carries the
//! byte streams of several connections, each frame prefixed by the mux head
//! of [`velarx_ttrpc_core`].  [`Mux::with_conns`] opens the connections the
//! other end may write to at once and starts the two tasks that read and
//! write the trunk; [`Mux::open`] gives the [`Conn`] of another id.
//!
//! A connection reads and writes ttrpc messages, not bytes: what the mux
//! hands to a connection is cut anywhere, and [`ConnReader::recv`] puts the
//! pieces together.  A message is written as two frames, its head and its
//! payload: the Go implementation hands every frame to one read call of a
//! 4 KiB buffer, so a head and a large payload in one frame would not be
//! read there.
//!
//! The trunk ends for good when a frame is over the limit (there is no
//! marker to start again from), when it fails or ends, when a connection
//! does not keep up (its queue is full: the same as the Go implementation,
//! and the reading never waits on a connection, because the answer it waits
//! for may come on another), or when [`Mux::close`] is called.  Every
//! connection then ends with the same [`MuxError`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use velarx_ttrpc_core as framing;

/// Frames a connection may have waiting to be read before the trunk ends.
const READ_QUEUE: usize = 64;
/// Messages waiting to be written to the trunk.
const WRITE_QUEUE: usize = 64;
/// A payload up to this size is written in one buffer with its mux head.
const SMALL: usize = 4096;

/// Why a trunk, and with it every connection of it, ended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MuxError {
    /// The other end closed the trunk, or [`Mux::close`] was called.
    #[error("the connection is closed")]
    Closed,
    /// Reading or writing the trunk failed.
    #[error("the trunk failed: {0}")]
    Io(String),
    /// A frame said its payload was over the limit.
    #[error("a frame of {0} bytes is over the limit")]
    TooLarge(usize),
    /// A connection had too many frames it had not read.
    #[error("connection {0} does not read its frames")]
    QueueFull(u32),
}

/// What [`Mux::open`] refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// The connection 0 is reserved.
    #[error("connection 0 is reserved")]
    Reserved,
    /// The connection is open already.
    #[error("connection {0} is open already")]
    InUse(u32),
    /// The trunk has ended.
    #[error("{0}")]
    Closed(MuxError),
}

/// What [`ConnWriter::send`] refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The payload is over [`velarx_ttrpc_core::MAX_MESSAGE`]; nothing was
    /// written.
    #[error(
        "a message of {len} bytes is over the limit of {} bytes",
        framing::MAX_MESSAGE
    )]
    TooLarge { len: usize },
    /// The trunk has ended.
    #[error("{0}")]
    Closed(MuxError),
}

/// A message that a connection read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A message with its payload.
    Message {
        header: framing::Header,
        payload: Vec<u8>,
    },
    /// A message whose payload is over the limit: the head is returned at
    /// once, so that the call can be answered, and the payload is dropped
    /// as it arrives, never kept.
    Oversize(framing::Header),
}

struct Outgoing {
    conn: u32,
    header: framing::Header,
    payload: Vec<u8>,
}

struct Shared {
    conns: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    ended: watch::Sender<Option<MuxError>>,
}

impl Shared {
    /// End the trunk for `why`, unless it ended before: the connections
    /// lose their queues, which tells their readers.
    fn end(&self, why: MuxError) {
        self.ended.send_if_modified(|e| {
            if e.is_some() {
                return false;
            }
            *e = Some(why);
            true
        });
        self.conns.lock().expect("the connections").clear();
    }

    fn cause(&self) -> MuxError {
        self.ended.borrow().clone().unwrap_or(MuxError::Closed)
    }
}

/// The multiplexed socket.  Cloning gives another handle to the same trunk;
/// the trunk ends when [`Mux::close`] is called, when it fails, or when
/// every handle and every connection is dropped.
#[derive(Clone)]
pub struct Mux {
    shared: Arc<Shared>,
    out: mpsc::Sender<Outgoing>,
}

impl Mux {
    /// Serve the trunk `stream` from two tasks of the current tokio runtime.
    /// The trunk is read from now on, and a frame of a connection that is
    /// not open is dropped: only for a peer that does not write first
    /// ([`Mux::with_conns`]).
    pub fn new<S>(stream: S) -> Mux
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mux, start) = Mux::stopped(stream);
        start();
        mux
    }

    /// [`Mux::new`] with the connections `ids` open before the trunk is
    /// read, so that no frame of theirs is lost, not even one that is in the
    /// socket already.
    pub fn with_conns<S, const N: usize>(
        stream: S,
        ids: [u32; N],
    ) -> Result<(Mux, [Conn; N]), OpenError>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mux, start) = Mux::stopped(stream);
        let conns = ids
            .into_iter()
            .map(|id| mux.open(id))
            .collect::<Result<Vec<_>, _>>()?;
        start();
        let conns = conns.try_into().ok().expect("a connection for each id");
        Ok((mux, conns))
    }

    /// The mux of `stream`, and what starts its two tasks.
    fn stopped<S>(stream: S) -> (Mux, impl FnOnce())
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (read, write) = tokio::io::split(stream);
        let (ended, _) = watch::channel(None);
        let shared = Arc::new(Shared {
            conns: Mutex::new(HashMap::new()),
            ended,
        });
        let (out, queue) = mpsc::channel(WRITE_QUEUE);
        let tasks = shared.clone();
        let start = move || {
            tokio::spawn(read_trunk(read, tasks.clone()));
            tokio::spawn(write_trunk(write, queue, tasks));
        };
        (Mux { shared, out }, start)
    }

    /// The connection `id`.  Its frames are kept from now on, those that
    /// came before are lost: [`Mux::with_conns`] opens the ones the other
    /// end may write to first.
    pub fn open(&self, id: u32) -> Result<Conn, OpenError> {
        if id == framing::RESERVED_CONN {
            return Err(OpenError::Reserved);
        }
        let mut conns = self.shared.conns.lock().expect("the connections");
        if self.shared.ended.borrow().is_some() {
            return Err(OpenError::Closed(self.shared.cause()));
        }
        if conns.contains_key(&id) {
            return Err(OpenError::InUse(id));
        }
        let (tx, rx) = mpsc::channel(READ_QUEUE);
        conns.insert(id, tx);
        Ok(Conn {
            reader: ConnReader {
                rx,
                buf: Vec::new(),
                pos: 0,
                skip: 0,
                shared: self.shared.clone(),
            },
            writer: ConnWriter {
                id,
                out: self.out.clone(),
                shared: self.shared.clone(),
            },
        })
    }

    /// End the trunk: every connection ends with [`MuxError::Closed`].
    pub fn close(&self) {
        self.shared.end(MuxError::Closed);
    }

    /// Wait until the trunk has ended, and say why.
    pub async fn ended(&self) -> MuxError {
        wait_ended(self.shared.ended.subscribe()).await
    }
}

/// One connection of a trunk.
pub struct Conn {
    pub reader: ConnReader,
    pub writer: ConnWriter,
}

/// The reading half of a connection.
pub struct ConnReader {
    rx: mpsc::Receiver<Vec<u8>>,
    /// What came; from `pos` on, what is not a whole message yet.
    buf: Vec<u8>,
    /// Where the bytes not read yet start in `buf`.  The read bytes are
    /// dropped when more come, not message by message: a frame of many
    /// small messages would otherwise move the rest of it for each.
    pos: usize,
    /// Bytes of the payload of an oversize message still to drop.
    skip: usize,
    shared: Arc<Shared>,
}

impl ConnReader {
    /// The next message, waiting for it.
    pub async fn recv(&mut self) -> Result<Incoming, MuxError> {
        loop {
            if self.skip > 0 {
                let n = self.skip.min(self.buf.len() - self.pos);
                self.pos += n;
                self.skip -= n;
                if self.skip > 0 {
                    self.more().await?;
                    continue;
                }
            }
            let rest = &self.buf[self.pos..];
            if let Some(header) = framing::head(rest) {
                if header.is_oversize() {
                    self.pos += framing::HEADER_LEN;
                    self.skip = header.len as usize;
                    return Ok(Incoming::Oversize(header));
                }
                let total = framing::HEADER_LEN + header.len as usize;
                if rest.len() >= total {
                    let payload = rest[framing::HEADER_LEN..total].to_vec();
                    self.pos += total;
                    return Ok(Incoming::Message { header, payload });
                }
            }
            self.more().await?;
        }
    }

    async fn more(&mut self) -> Result<(), MuxError> {
        match self.rx.recv().await {
            Some(piece) => {
                self.buf.drain(..self.pos);
                self.pos = 0;
                self.buf.extend_from_slice(&piece);
                Ok(())
            }
            None => Err(self.shared.cause()),
        }
    }
}

/// The writing half of a connection; cloning gives another writer of the
/// same connection, and a message is never mixed with another.
#[derive(Clone)]
pub struct ConnWriter {
    id: u32,
    out: mpsc::Sender<Outgoing>,
    shared: Arc<Shared>,
}

impl ConnWriter {
    /// Queue the message for the trunk, waiting while the queue is full.
    /// The `len` of the header is the length of the payload.
    pub async fn send(&self, kind: u8, stream: u32, payload: Vec<u8>) -> Result<(), SendError> {
        if payload.len() > framing::MAX_MESSAGE {
            return Err(SendError::TooLarge { len: payload.len() });
        }
        let header = framing::Header {
            len: payload.len() as u32,
            stream,
            kind,
            flags: 0,
        };
        self.out
            .send(Outgoing {
                conn: self.id,
                header,
                payload,
            })
            .await
            .map_err(|_| SendError::Closed(self.shared.cause()))
    }

    /// Why the trunk ended; `Closed` while it has not.
    pub fn cause(&self) -> MuxError {
        self.shared.cause()
    }
}

/// Wait until the trunk has ended, and say why.
async fn wait_ended(mut rx: watch::Receiver<Option<MuxError>>) -> MuxError {
    let ended = rx.wait_for(Option::is_some).await;
    match ended {
        Ok(e) => e.clone().unwrap_or(MuxError::Closed),
        Err(_) => MuxError::Closed,
    }
}

fn io_error(e: &std::io::Error) -> MuxError {
    MuxError::Io(e.to_string())
}

async fn read_trunk<R: AsyncRead + Unpin>(mut read: R, shared: Arc<Shared>) {
    let end = tokio::select! {
        e = read_frames(&mut read, &shared) => e,
        _ = wait_ended(shared.ended.subscribe()) => return,
    };
    shared.end(end);
}

/// What a failed read of the trunk is: the end of it, or an error.
fn read_error(e: &std::io::Error) -> MuxError {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => MuxError::Closed,
        _ => io_error(e),
    }
}

/// Read frames until the trunk fails; always an error.
async fn read_frames<R: AsyncRead + Unpin>(read: &mut R, shared: &Shared) -> MuxError {
    loop {
        let mut head = [0u8; framing::MUX_HEADER_LEN];
        if let Err(e) = read.read_exact(&mut head).await {
            return read_error(&e);
        }
        let (conn, len) = match framing::mux_head(&head) {
            framing::Mux::Ready { conn, len } => (conn, len),
            framing::Mux::TooLarge => {
                let len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                return MuxError::TooLarge(len as usize);
            }
            framing::Mux::Need => return MuxError::Closed,
        };
        let mut payload = vec![0u8; len];
        if let Err(e) = read.read_exact(&mut payload).await {
            return read_error(&e);
        }
        let queue = shared
            .conns
            .lock()
            .expect("the connections")
            .get(&conn)
            .cloned();
        let Some(queue) = queue else {
            tracing::debug!(conn, len, "dropping a frame of a connection nobody opened");
            continue;
        };
        if queue.try_send(payload).is_err() {
            if !queue.is_closed() {
                return MuxError::QueueFull(conn);
            }
            // the connection was dropped: its frames are not wanted
            shared.conns.lock().expect("the connections").remove(&conn);
        }
    }
}

async fn write_trunk<W: AsyncWrite + Unpin>(
    mut write: W,
    mut queue: mpsc::Receiver<Outgoing>,
    shared: Arc<Shared>,
) {
    let end = tokio::select! {
        e = write_messages(&mut write, &mut queue) => e,
        _ = wait_ended(shared.ended.subscribe()) => {
            let _ = write.shutdown().await;
            return;
        }
    };
    shared.end(end);
    let _ = write.shutdown().await;
}

/// Write messages until the trunk fails; always an error.
async fn write_messages<W: AsyncWrite + Unpin>(
    write: &mut W,
    queue: &mut mpsc::Receiver<Outgoing>,
) -> MuxError {
    while let Some(m) = queue.recv().await {
        if let Err(e) = write_message(write, &m).await {
            return io_error(&e);
        }
    }
    MuxError::Closed
}

/// The head as one frame, then the payload as another (none for an empty
/// payload).
async fn write_message<W: AsyncWrite + Unpin>(w: &mut W, m: &Outgoing) -> std::io::Result<()> {
    let mut first = frame_head(m.conn, framing::HEADER_LEN).to_vec();
    first.extend_from_slice(&framing::encode_head(&m.header));
    if m.payload.is_empty() {
        w.write_all(&first).await?;
    } else if m.payload.len() <= SMALL {
        first.extend_from_slice(&frame_head(m.conn, m.payload.len()));
        first.extend_from_slice(&m.payload);
        w.write_all(&first).await?;
    } else {
        first.extend_from_slice(&frame_head(m.conn, m.payload.len()));
        w.write_all(&first).await?;
        w.write_all(&m.payload).await?;
    }
    w.flush().await
}

/// The mux head of a frame that is at most [`framing::MAX_MUX_PAYLOAD`]: a
/// message is, by the check of `send`.
fn frame_head(conn: u32, len: usize) -> [u8; framing::MUX_HEADER_LEN] {
    framing::encode_mux_head(conn, len).expect("a message fits a frame")
}
