// SPDX-License-Identifier: Apache-2.0
//! The server of a connection: each request is handled by a task of its
//! own, so that a slow call does not hold the others, and its answer is
//! written when it is ready.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message;
use velarx_ttrpc_core as framing;

use crate::message::{Request, Response};
use crate::mux::{Conn, ConnWriter, Incoming, MuxError};
use crate::status::{Code, Status};

/// The calls of one connection that are answered at a time: more are
/// refused with `ResourceExhausted`, so that a plugin that calls in a loop
/// without waiting for the answers does not grow the runtime without end.
pub const MAX_IN_FLIGHT: usize = 1024;

/// The bytes of the requests of one connection that are answered at a
/// time: a call that would go over is refused as one over
/// [`MAX_IN_FLIGHT`] (a request may have 4 MiB, and 1024 of them would be
/// 4 GiB).
pub const MAX_BYTES_IN_FLIGHT: usize = 64 << 20;

/// A call to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The full name of the service: `package.Service`.
    pub service: String,
    pub method: String,
    /// The protobuf of the argument of the method.
    pub payload: Vec<u8>,
}

/// What a handler gives back: the protobuf of the answer, or the error.
pub type Answer = Result<Vec<u8>, Status>;

/// The future of a handler.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The methods a server answers.  A method that is not known answers
/// `Status::new(Code::Unimplemented, ...)`.
pub trait Handler: Send + Sync + 'static {
    fn call(&self, call: Call) -> BoxFuture<'_, Answer>;
}

/// Why [`serve`] stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServeError {
    /// The trunk ended.
    #[error("{0}")]
    Closed(MuxError),
    /// The client broke the protocol: the connection is dropped.
    #[error("protocol error: {0}")]
    Protocol(&'static str),
}

/// Answer the calls of `conn` with `handler` until the trunk ends or the
/// client breaks the protocol (an even call id, a call that is already
/// running).  A client that has [`MAX_IN_FLIGHT`] calls, or
/// [`MAX_BYTES_IN_FLIGHT`] bytes of requests, waiting gets
/// `ResourceExhausted` for the next.  A request that is not a unary call is answered with
/// `Unimplemented`, one that is over the limit with `ResourceExhausted`, as
/// the Go implementation does, and its payload is not kept.
pub async fn serve(conn: Conn, handler: Arc<dyn Handler>) -> ServeError {
    let Conn { mut reader, writer } = conn;
    // (the calls that are answered, with the size of their requests)
    let running = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let (header, payload) = match reader.recv().await {
            Ok(Incoming::Message { header, payload }) => (header, payload),
            Ok(Incoming::Oversize(h)) => {
                let status = Status::new(
                    Code::ResourceExhausted,
                    format!(
                        "message length {} exceed maximum message size of {}",
                        h.len,
                        framing::MAX_MESSAGE
                    ),
                );
                if h.kind == framing::KIND_REQUEST && h.from_client() {
                    let _ = reply(&writer, h.stream, Err(status)).await;
                }
                continue;
            }
            Err(e) => return ServeError::Closed(e),
        };
        if header.kind != framing::KIND_REQUEST {
            tracing::debug!(kind = header.kind, "a message that is no request");
            continue;
        }
        if !header.from_client() {
            return ServeError::Protocol("a call has an even id");
        }
        let (full, fresh) = {
            let mut running = running.lock().expect("the running calls");
            let bytes: usize = running.values().sum();
            let full =
                running.len() >= MAX_IN_FLIGHT || bytes + payload.len() > MAX_BYTES_IN_FLIGHT;
            let fresh = !full && !running.contains_key(&header.stream);
            if fresh {
                running.insert(header.stream, payload.len());
            }
            (full, fresh)
        };
        if full {
            let status = Status::new(Code::ResourceExhausted, "too many calls at a time");
            let _ = reply(&writer, header.stream, Err(status)).await;
            continue;
        }
        if !fresh {
            return ServeError::Protocol("a call has the id of a call that is running");
        }
        let request = match Request::decode(payload.as_slice()) {
            Ok(r) => r,
            Err(e) => {
                running
                    .lock()
                    .expect("the running calls")
                    .remove(&header.stream);
                let status = Status::new(Code::InvalidArgument, format!("bad request: {e}"));
                let _ = reply(&writer, header.stream, Err(status)).await;
                continue;
            }
        };
        if header.flags != 0 {
            running
                .lock()
                .expect("the running calls")
                .remove(&header.stream);
            let status = Status::new(Code::Unimplemented, "streams are not supported");
            let _ = reply(&writer, header.stream, Err(status)).await;
            continue;
        }
        tokio::spawn(handle(
            handler.clone(),
            writer.clone(),
            running.clone(),
            header.stream,
            request,
        ));
    }
}

async fn handle(
    handler: Arc<dyn Handler>,
    writer: ConnWriter,
    running: Arc<Mutex<HashMap<u32, usize>>>,
    stream: u32,
    request: Request,
) {
    let limit = u64::try_from(request.timeout_nano)
        .ok()
        .filter(|n| *n > 0)
        .map(Duration::from_nanos);
    let call = Call {
        service: request.service,
        method: request.method,
        payload: request.payload,
    };
    let answer = match limit {
        Some(t) => match tokio::time::timeout(t, handler.call(call)).await {
            Ok(a) => a,
            Err(_) => Err(Status::new(
                Code::DeadlineExceeded,
                "context deadline exceeded",
            )),
        },
        None => handler.call(call).await,
    };
    running.lock().expect("the running calls").remove(&stream);
    let _ = reply(&writer, stream, answer).await;
}

/// Write the answer to the call `stream`.  An answer over the limit of a
/// message is an error: the caller finds out instead of a closed trunk.
async fn reply(writer: &ConnWriter, stream: u32, answer: Answer) -> Result<(), MuxError> {
    let response = match answer {
        Ok(payload) => Response {
            status: None,
            payload,
        },
        Err(status) => Response {
            status: Some(status.to_wire()),
            payload: Vec::new(),
        },
    };
    let mut bytes = response.encode_to_vec();
    if bytes.len() > framing::MAX_MESSAGE {
        let status = Status::new(
            Code::ResourceExhausted,
            format!(
                "message length {} exceed maximum message size of {}",
                bytes.len(),
                framing::MAX_MESSAGE
            ),
        );
        bytes = Response {
            status: Some(status.to_wire()),
            payload: Vec::new(),
        }
        .encode_to_vec();
    }
    writer
        .send(framing::KIND_RESPONSE, stream, bytes)
        .await
        .map_err(|e| match e {
            crate::mux::SendError::Closed(m) => m,
            crate::mux::SendError::TooLarge { .. } => MuxError::Closed,
        })
}
