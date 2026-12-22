// SPDX-License-Identifier: Apache-2.0
//! The requests a worker answers: the frames it may send, what a request on it ends with.

use super::spawn::{describe_stop, Conn};
use super::{
    lost, worker_failed, Pool, MAX_MESSAGE, MESSAGE_TIMEOUT, PAYLOAD_TIMEOUT, WAIT_TIMEOUT,
};
use crate::net::proto::{
    json, parse, read_bytes, read_header, write_frame, write_frame_with_fd, Done, ErrorKind,
    ErrorMsg, Kind, Request,
};
use reqwest::StatusCode;
use std::sync::Arc;
use tokio::net::UnixStream;
use tokio::sync::OwnedSemaphorePermit;
use velarx_base::sync::Locked;
use velarx_content::pull::ranges::RangesError;
use velarx_types::digest::Digest;
use velarx_types::{printable, ImageError, ImageResult};
use velarx_xchg_core as xchg;

/// The blob a request asks for.
pub(super) fn blob_of(request: &Request) -> Option<&Digest> {
    match request {
        Request::Blob { digest, .. }
        | Request::Ranges { digest, .. }
        | Request::Chunks { digest, .. } => Some(digest),
        _ => None,
    }
}

/// A message of a worker, shown on a terminal.
pub(super) fn error_of(body: &[u8]) -> ImageError {
    match parse::<ErrorMsg>(body) {
        Ok(e) => worker_failed(printable(
            &e.message.chars().take(MAX_MESSAGE).collect::<String>(),
        )),
        Err(_) => worker_failed("invalid error message"),
    }
}

impl From<Kind> for xchg::Kind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Request => xchg::Kind::Request,
            Kind::Data => xchg::Kind::Data,
            Kind::Reply => xchg::Kind::Reply,
            Kind::Error => xchg::Kind::Error,
            Kind::AuthRequest => xchg::Kind::AuthRequest,
            Kind::AuthReply => xchg::Kind::AuthReply,
        }
    }
}

/// Why a frame was refused.
pub(super) fn refusal(verdict: xchg::Verdict) -> &'static str {
    match verdict {
        xchg::Verdict::NotRead => "a frame was not read",
        xchg::Verdict::Over => "the request is over",
        xchg::Verdict::AuthWithData => "an authorization request with data",
        xchg::Verdict::TooMuch => "it sent more than was asked",
        xchg::Verdict::ReplyWithData => "a reply with data",
        xchg::Verdict::ErrorWithData => "an error with data",
        _ => "it sent a request",
    }
}

/// What a worker answered.
pub enum Event {
    /// A frame of data; its payload is read with [`Exchange::payload`].
    Data { tag: usize, offset: u64, len: usize },
    /// The request is done.
    Reply(Vec<u8>),
}

/// Why an exchange failed.
pub enum Failure {
    /// The server refuses the ranges.
    Rejected(StatusCode),
    /// The server cannot give the ranges: the blob is asked whole.
    WholeBlob,
    /// What was asked is not there (404); an error for who needs it.
    Missing(ImageError),
    /// The body is longer than the limit of the request.
    TooLarge(ImageError),
    Error(ImageError),
}

impl From<ImageError> for Failure {
    fn from(e: ImageError) -> Self {
        Failure::Error(e)
    }
}

impl From<Failure> for RangesError {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Rejected(s) => RangesError::Rejected(s.as_u16()),
            Failure::WholeBlob => RangesError::WholeBlob,
            Failure::Missing(e) | Failure::TooLarge(e) | Failure::Error(e) => RangesError::Other(e),
        }
    }
}

impl From<Failure> for ImageError {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Rejected(s) => worker_failed(format!("the registry answered {s}")),
            Failure::WholeBlob => worker_failed("the registry cannot give the ranges of the blob"),
            Failure::Missing(e) | Failure::TooLarge(e) | Failure::Error(e) => e,
        }
    }
}

/// A request in progress.  The worker goes back to the pool when the
/// request ended with a reply or an error and the exchange is dropped; in
/// any other case it is killed.
pub struct Exchange {
    /// The blob the request is about, to learn where the registry sent it
    digest: Option<Digest>,
    conn: Option<Conn>,
    pool: Arc<Pool>,
    _slot: OwnedSemaphorePermit,
    max_frame: usize,
    /// What the daemon accepted so far: the budget, whether a payload is
    /// waiting to be read, and whether the worker may serve another request
    pub(super) state: xchg::State,
    /// The size of the payload that waits to be read
    payload_len: usize,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if self.state.clean {
            if let Some(conn) = self.conn.take() {
                self.pool.idle.locked().push(conn);
            }
        }
    }
}

impl Exchange {
    pub(super) fn stream(&mut self) -> ImageResult<&mut UnixStream> {
        self.conn
            .as_mut()
            .map(|c| &mut c.stream)
            .ok_or_else(|| worker_failed("the exchange is over"))
    }

    pub async fn next(&mut self) -> Result<Event, Failure> {
        if let Some(why) = xchg::unreadable(self.state) {
            return Err(worker_failed(refusal(why)).into());
        }
        let max_frame = self.max_frame;
        let (header, body, verdict) = loop {
            let stream = self.stream()?;
            let header = match tokio::time::timeout(MESSAGE_TIMEOUT, read_header(stream, max_frame))
                .await
                .map_err(|_| worker_failed("it does not answer"))?
            {
                Ok(h) => h,
                Err(e) => return Err(self.died(e).await.into()),
            };
            let stream = self.stream()?;
            let body =
                match tokio::time::timeout(PAYLOAD_TIMEOUT, read_bytes(stream, header.json_len))
                    .await
                    .map_err(|_| worker_failed("it stopped in the middle of a message"))?
                {
                    Ok(b) => b,
                    Err(e) => return Err(self.died(e).await.into()),
                };
            let (state, verdict) = xchg::admit(self.state, header.kind.into(), header.payload_len);
            if verdict.refused() {
                return Err(worker_failed(refusal(verdict)).into());
            }
            self.state = state;
            if verdict != xchg::Verdict::Auth {
                break (header, body, verdict);
            }
            // the worker waits for the answer before it goes on
            let reply = self.pool.answer_auth(&body).await;
            let stream = self.stream()?;
            write_frame(stream, Kind::AuthReply, &json(&reply).map_err(lost)?, &[])
                .await
                .map_err(lost)?;
        };
        match verdict {
            xchg::Verdict::Data => {
                self.payload_len = header.payload_len;
                Ok(Event::Data {
                    tag: header.tag,
                    offset: header.offset,
                    len: header.payload_len,
                })
            }
            xchg::Verdict::Reply => {
                if let Ok(done) = parse::<Done>(&body) {
                    self.pool.absorb(done.notices);
                    if let (Some(digest), Some(url)) = (&self.digest, done.redirect) {
                        self.pool.note_redirect(digest, url, done.redirect_endpoint);
                    }
                }
                Ok(Event::Reply(body))
            }
            xchg::Verdict::Error => {
                let mut error = parse::<ErrorMsg>(&body);
                if let Ok(e) = &mut error {
                    self.pool.absorb(std::mem::take(&mut *e.notices));
                }
                match error {
                    Ok(ErrorMsg {
                        kind: ErrorKind::Rejected,
                        status: Some(s),
                        ..
                    }) => match StatusCode::from_u16(s) {
                        Ok(s) => Err(Failure::Rejected(s)),
                        Err(_) => Err(worker_failed("invalid status").into()),
                    },
                    Ok(ErrorMsg {
                        kind: ErrorKind::WholeBlob,
                        ..
                    }) => Err(Failure::WholeBlob),
                    Ok(ErrorMsg {
                        kind: ErrorKind::Missing,
                        ..
                    }) => Err(Failure::Missing(error_of(&body))),
                    Ok(ErrorMsg {
                        kind: ErrorKind::Unauthorized,
                        message,
                        ..
                    }) => Err(ImageError::Unauthorized(format!(
                        "pull worker: {}",
                        printable(&message.chars().take(MAX_MESSAGE).collect::<String>())
                    ))
                    .into()),
                    Ok(ErrorMsg {
                        kind: ErrorKind::Forbidden,
                        message,
                        ..
                    }) => Err(ImageError::Forbidden(format!(
                        "pull worker: {}",
                        printable(&message.chars().take(MAX_MESSAGE).collect::<String>())
                    ))
                    .into()),
                    Ok(ErrorMsg {
                        kind: ErrorKind::RegistryNotFound,
                        message,
                        ..
                    }) => Err(ImageError::RegistryNotFound(format!(
                        "pull worker: {}",
                        printable(&message.chars().take(MAX_MESSAGE).collect::<String>())
                    ))
                    .into()),
                    Ok(ErrorMsg {
                        kind: ErrorKind::TooLarge,
                        ..
                    }) => Err(Failure::TooLarge(error_of(&body))),
                    Ok(ErrorMsg {
                        kind: ErrorKind::Contradicted,
                        message,
                        ..
                    }) => Err(ImageError::Contradicted(format!(
                        "pull worker: {}",
                        printable(&message.chars().take(MAX_MESSAGE).collect::<String>())
                    ))
                    .into()),
                    _ => Err(error_of(&body).into()),
                }
            }
            other => Err(worker_failed(refusal(other)).into()),
        }
    }

    /// The payload of the data frame [`next`](Self::next) announced.
    pub async fn payload(&mut self) -> ImageResult<Vec<u8>> {
        let (state, waiting) = xchg::read_payload(self.state);
        if !waiting {
            return Err(worker_failed("no data to read"));
        }
        self.state = state;
        let len = self.payload_len;
        match tokio::time::timeout(PAYLOAD_TIMEOUT, read_bytes(self.stream()?, len))
            .await
            .map_err(|_| worker_failed("it stopped in the middle of a message"))?
        {
            Ok(data) => Ok(data),
            Err(e) => Err(self.died(e).await),
        }
    }

    /// The error of a worker that cannot be read from: why it is gone, from
    /// the kernel's account of its cgroup, or how it ended and its last words.
    async fn died(&mut self, e: std::io::Error) -> ImageError {
        let lost = lost(e);
        // (the end of its socket: it is gone, or about to be)
        let Some(conn) = self.conn.as_mut() else {
            return lost;
        };
        let (tail, before) = (conn.tail.clone(), conn.kills_before);
        let Some(worker) = conn.worker.as_mut() else {
            return lost;
        };
        let status = tokio::time::timeout(WAIT_TIMEOUT, worker.wait()).await;
        if let Some(why) = self
            .pool
            .confinement
            .get()
            .and_then(|c| c.killed_for_memory(before))
        {
            return worker_failed(why);
        }
        describe_stop("worker", lost, status, &tail)
    }
}

impl Exchange {
    /// The one data frame of a request that has one, then the reply.
    pub(super) async fn one_blob(&mut self) -> ImageResult<Vec<u8>> {
        let mut body = None;
        loop {
            match self.next().await.map_err(ImageError::from)? {
                Event::Data { tag, offset, .. }
                    if !xchg::one_frame(body.is_some(), tag, offset) =>
                {
                    return Err(worker_failed("more data than expected"))
                }
                Event::Data { .. } => body = Some(self.payload().await?),
                Event::Reply(_) => {
                    return body.ok_or_else(|| worker_failed("it sent nothing"));
                }
            }
        }
    }
}

impl Pool {
    /// Send a request to a worker.  At most `budget` bytes of data are
    /// accepted for it, in frames of at most `max_frame`.
    pub async fn begin(
        self: &Arc<Self>,
        request: &Request,
        max_frame: usize,
        budget: u64,
    ) -> ImageResult<Exchange> {
        self.begin_with(request, None, max_frame, budget).await
    }

    /// [`begin`](Self::begin) with a descriptor that goes with the request
    /// (the file a request that says `file` is about).
    pub async fn begin_with(
        self: &Arc<Self>,
        request: &Request,
        file: Option<std::os::fd::BorrowedFd<'_>>,
        max_frame: usize,
        budget: u64,
    ) -> ImageResult<Exchange> {
        let slot = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| worker_failed("shut down"))?;
        let idle = self.idle.locked().pop();
        let conn = match idle {
            Some(c) => c,
            None => self.spawn().await?,
        };
        self.start(conn, slot, (request, file), max_frame, budget)
            .await
    }

    /// Send the request on `conn`, which holds `slot` until the exchange
    /// ends.
    pub(super) async fn start(
        self: &Arc<Self>,
        mut conn: Conn,
        slot: OwnedSemaphorePermit,
        (request, file): (&Request, Option<std::os::fd::BorrowedFd<'_>>),
        max_frame: usize,
        budget: u64,
    ) -> ImageResult<Exchange> {
        let digest = blob_of(request).copied();
        if let Some(digest) = &digest {
            if let Some(url) = self.redirect_for(digest) {
                let told = Request::Redirect {
                    digest: *digest,
                    url,
                };
                write_frame(
                    &mut conn.stream,
                    Kind::Request,
                    &json(&told).map_err(lost)?,
                    &[],
                )
                .await
                .map_err(lost)?;
            }
        }
        let json = json(request).map_err(lost)?;
        match file {
            Some(fd) => write_frame_with_fd(&mut conn.stream, fd, Kind::Request, &json).await,
            None => write_frame(&mut conn.stream, Kind::Request, &json, &[]).await,
        }
        .map_err(lost)?;
        Ok(Exchange {
            digest,
            conn: Some(conn),
            pool: self.clone(),
            _slot: slot,
            max_frame,
            state: xchg::State::new(budget),
            payload_len: 0,
        })
    }
}
