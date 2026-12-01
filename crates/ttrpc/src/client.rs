// SPDX-License-Identifier: Apache-2.0
//! The client of a connection: unary calls, many at a time.  The calls of
//! a client are numbered 1, 3, 5, ...; its reader task hands each answer to
//! the call that waits for it.  An answer that comes after the call gave up
//! (its timeout) is dropped.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message;
use tokio::sync::oneshot;
use velarx_ttrpc_core as framing;

use crate::message::{Request, Response};
use crate::mux::{Conn, ConnWriter, Incoming, MuxError, SendError};
use crate::status::Status;

/// How a call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// The other side answered with an error.
    #[error("{0}")]
    Status(Status),
    /// No answer came in time; the call is given up.
    #[error("no answer in {0:?}")]
    Timeout(Duration),
    /// The request is over the limit of a message; nothing was sent.  A
    /// caller that can send less (NRI sends its state in chunks) does.
    #[error("the request of {len} bytes is over the limit of a message")]
    TooLarge { len: usize },
    /// The trunk ended before the answer.
    #[error("{0}")]
    Closed(MuxError),
    /// The answer is not a response of this protocol, or its payload is
    /// not the message that was expected.
    #[error("bad answer: {0}")]
    Bad(String),
}

type Pending = Mutex<HashMap<u32, oneshot::Sender<Result<Vec<u8>, CallError>>>>;

struct Inner {
    writer: ConnWriter,
    next: AtomicU32,
    pending: Pending,
}

/// The calls a connection makes.  Cloning gives another handle to the same
/// connection.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    /// Make the calls on `conn`, from a task of the current runtime that
    /// reads the answers.  The client ends with the trunk.
    pub fn new(conn: Conn) -> Client {
        let Conn { reader, writer } = conn;
        let inner = Arc::new(Inner {
            writer,
            next: AtomicU32::new(1),
            pending: Mutex::new(HashMap::new()),
        });
        tokio::spawn(read_answers(reader, inner.clone()));
        Client { inner }
    }

    /// Call `method` of `service` with `request` and wait for the answer, at
    /// most `timeout` (none: as long as the trunk lives).
    pub async fn call<Req, Resp>(
        &self,
        service: &str,
        method: &str,
        request: &Req,
        timeout: Option<Duration>,
    ) -> Result<Resp, CallError>
    where
        Req: Message,
        Resp: Message + Default,
    {
        let bytes = self
            .call_raw(service, method, request.encode_to_vec(), timeout)
            .await?;
        Resp::decode(bytes.as_slice()).map_err(|e| CallError::Bad(e.to_string()))
    }

    /// [`Client::call`] with the protobuf of the request and of the answer
    /// as they are.
    pub async fn call_raw(
        &self,
        service: &str,
        method: &str,
        payload: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, CallError> {
        let request = Request {
            service: service.to_string(),
            method: method.to_string(),
            payload,
            timeout_nano: timeout.map_or(0, |t| i64::try_from(t.as_nanos()).unwrap_or(i64::MAX)),
            metadata: Vec::new(),
        };
        let bytes = request.encode_to_vec();
        if bytes.len() > framing::MAX_MESSAGE {
            return Err(CallError::TooLarge { len: bytes.len() });
        }
        let (tx, rx) = oneshot::channel();
        let stream = self.register(tx);
        let wait = async {
            let sent = self
                .inner
                .writer
                .send(framing::KIND_REQUEST, stream, bytes)
                .await;
            match sent {
                Ok(()) => {}
                Err(SendError::TooLarge { len }) => return Err(CallError::TooLarge { len }),
                Err(SendError::Closed(e)) => return Err(CallError::Closed(e)),
            }
            match rx.await {
                Ok(answer) => answer,
                Err(_) => Err(CallError::Closed(self.inner.writer.cause())),
            }
        };
        let answer = match timeout {
            Some(t) => match tokio::time::timeout(t, wait).await {
                Ok(answer) => answer,
                Err(_) => Err(CallError::Timeout(t)),
            },
            None => wait.await,
        };
        self.inner
            .pending
            .lock()
            .expect("the pending calls")
            .remove(&stream);
        answer
    }

    /// The id for a call, taken by `tx`.
    fn register(&self, tx: oneshot::Sender<Result<Vec<u8>, CallError>>) -> u32 {
        let mut pending = self.inner.pending.lock().expect("the pending calls");
        loop {
            let id = self.inner.next.fetch_add(2, Ordering::Relaxed);
            if let std::collections::hash_map::Entry::Vacant(e) = pending.entry(id) {
                e.insert(tx);
                return id;
            }
        }
    }
}

async fn read_answers(mut reader: crate::mux::ConnReader, inner: Arc<Inner>) {
    loop {
        let (header, payload) = match reader.recv().await {
            Ok(Incoming::Message { header, payload }) => (header, payload),
            Ok(Incoming::Oversize(h)) => {
                answer(
                    &inner,
                    h.stream,
                    Err(CallError::Bad(format!(
                        "an answer of {} bytes is over the limit",
                        h.len
                    ))),
                );
                continue;
            }
            Err(_) => break,
        };
        if header.kind != framing::KIND_RESPONSE {
            tracing::debug!(kind = header.kind, "a message that is no response");
            continue;
        }
        let result = match Response::decode(payload.as_slice()) {
            Err(e) => Err(CallError::Bad(e.to_string())),
            Ok(r) => match Status::from_wire(r.status) {
                Some(s) => Err(CallError::Status(s)),
                None => Ok(r.payload),
            },
        };
        answer(&inner, header.stream, result);
    }
    // the trunk ended: the calls that wait find out from their queues
    inner.pending.lock().expect("the pending calls").clear();
}

/// Give the answer to the call `stream`, if it still waits.
fn answer(inner: &Inner, stream: u32, result: Result<Vec<u8>, CallError>) {
    let tx = inner
        .pending
        .lock()
        .expect("the pending calls")
        .remove(&stream);
    match tx {
        Some(tx) => {
            let _ = tx.send(result);
        }
        None => tracing::debug!(stream, "an answer to no call"),
    }
}
