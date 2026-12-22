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
use tracing::debug;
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

/// The ports the daemon refused a request, which its workers then ask for
/// none of, and why the first was refused.
#[derive(Clone)]
pub(super) struct Denied {
    pub(super) ports: Vec<u16>,
    pub(super) why: String,
}

impl Denied {
    /// `port` is refused too.
    pub(super) fn add(denied: &mut Option<Denied>, port: u16, why: &str) {
        let d = denied.get_or_insert_with(|| Denied {
            ports: Vec::new(),
            why: why.to_string(),
        });
        if !d.ports.contains(&port) {
            d.ports.push(port);
        }
    }
}

/// What the user is told of a port that is not opened.
pub(super) fn refusal_text(error: &str) -> String {
    format!(
        "{}: a registry may send a client to the ports 80 and 443 and to two ports from 1024 on \
         for each of its endpoints",
        printable(&error.chars().take(MAX_MESSAGE).collect::<String>())
    )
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
    /// What is needed to send the request again to another worker, when the
    /// first is refused a port
    again: Again,
    /// A data frame of the request was given to the caller: it cannot be
    /// sent again
    gave: bool,
    /// The port the last error said the worker was refused, the endpoint
    /// it was for, and why
    refused: Option<(u16, usize, ImageError)>,
    /// The request went to a worker that asks for none of the ports the
    /// pool refused it: which, and why, which is what the user is told if
    /// it fails on one
    pub(super) plain: Option<Denied>,
    /// The error of the last event was the kernel refusing a connection
    confined: bool,
}

/// A request, as it was sent.
struct Again {
    request: Request,
    file: Option<std::os::fd::OwnedFd>,
    budget: u64,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if self.state.clean && self.plain.is_none() {
            if let Some(conn) = self.conn.take() {
                self.pool.idle.locked().push(conn);
            }
        }
    }
}

impl Exchange {
    /// Whether the worker was started with `port`.
    pub(super) fn had_port(&self, port: u16) -> bool {
        self.conn.as_ref().is_some_and(|c| c.ports.contains(&port))
    }

    pub(super) fn stream(&mut self) -> ImageResult<&mut UnixStream> {
        self.conn
            .as_mut()
            .map(|c| &mut c.stream)
            .ok_or_else(|| worker_failed("the exchange is over"))
    }

    /// The next event of the request.  A worker that was refused a port by
    /// its confinement is dropped when the pool agrees to open it, and the
    /// same request goes to a new worker, as long as the caller was given
    /// no data.
    pub async fn next(&mut self) -> Result<Event, Failure> {
        loop {
            self.confined = false;
            let event = self.next_event().await;
            let Some((port, endpoint, error)) = self.refused.take() else {
                // (a worker that asks for none of the ports that were
                // refused fails on a connection the kernel refuses: what
                // the user is told is the rule)
                return match (event, &self.plain) {
                    (Err(Failure::Error(_)), Some(denied)) if self.confined => {
                        Err(worker_failed(refusal_text(&denied.why)).into())
                    }
                    (Err(Failure::Error(e)), _) => Err(Failure::Error(e)),
                    (event, _) => event,
                };
            };
            if self.gave {
                return Err(worker_failed(refusal_text(&error.to_string())).into());
            }
            self.send_again(port, endpoint, error).await?;
        }
    }

    /// Send the request to a new worker: one that has `port` when the pool
    /// opens it, else one that asks for no port, so that the chain of the
    /// request goes on without the endpoint that sends it there.
    async fn send_again(
        &mut self,
        port: u16,
        endpoint: usize,
        error: ImageError,
    ) -> ImageResult<()> {
        let had = self.conn.as_ref().is_some_and(|c| c.ports.contains(&port));
        match self.pool.open_port(port, had, endpoint) {
            xchg::Port::Refused => {
                debug!("The port {port} is refused: the request goes on without it");
                // (the worker is fit for another request: it ended this one
                // and has what the pool opened; one that already
                // asks for none of some ports is not)
                let fit = self.state.clean && self.plain.is_none();
                Denied::add(&mut self.plain, port, &error.to_string());
                if let Some(conn) = self.conn.take().filter(|_| fit) {
                    self.pool.idle.locked().push(conn);
                }
            }
            xchg::Port::Open => debug!("A registry sent a worker to the port {port}"),
            xchg::Port::Again => {}
        }
        // (the worker that was refused is not given the request again)
        self.conn = None;
        let denied = self.plain.as_ref().map_or(&[][..], |d| &d.ports[..]);
        let mut conn = self.pool.spawn_with(denied).await?;
        let digest = self.digest;
        self.pool
            .send_request(
                &mut conn,
                &self.again.request,
                self.again.file.as_ref().map(std::os::fd::AsFd::as_fd),
                digest.as_ref(),
            )
            .await?;
        self.conn = Some(conn);
        self.state = xchg::State::new(self.again.budget);
        Ok(())
    }

    async fn next_event(&mut self) -> Result<Event, Failure> {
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
                self.gave = true;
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
                        kind: ErrorKind::Port,
                        port: Some(port),
                        endpoint,
                        message,
                        ..
                    }) => {
                        self.confined = false;
                        let why = worker_failed(printable(&message));
                        self.refused = Some((port, endpoint.unwrap_or(0), why));
                        Err(worker_failed("refused a port").into())
                    }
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
                    other => {
                        self.confined = matches!(other, Ok(ErrorMsg { confined: true, .. }));
                        Err(error_of(&body).into())
                    }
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
    /// An idle worker that was started with every port the pool has by now;
    /// those that were not end.
    pub(super) fn idle_worker(&self) -> Option<Conn> {
        let open = self.ports.locked().open.clone();
        let mut idle = self.idle.locked();
        while let Some(conn) = idle.pop() {
            if open.iter().all(|p| conn.ports.contains(p)) {
                return Some(conn);
            }
        }
        None
    }

    /// [`begin`](Self::begin) with a worker that asks for no port, for a
    /// request that was refused one.
    pub(super) async fn begin_plain(
        self: &Arc<Self>,
        request: &Request,
        max_frame: usize,
        budget: u64,
        denied: Denied,
    ) -> ImageResult<Exchange> {
        let slot = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| worker_failed("shut down"))?;
        let conn = self.spawn_with(&denied.ports).await?;
        let mut x = self
            .start(conn, slot, (request, None), max_frame, budget)
            .await?;
        x.plain = Some(denied);
        Ok(x)
    }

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
        let idle = self.idle_worker();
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
        self.send_request(&mut conn, request, file, digest.as_ref())
            .await?;
        Ok(Exchange {
            digest,
            conn: Some(conn),
            pool: self.clone(),
            _slot: slot,
            max_frame,
            state: xchg::State::new(budget),
            payload_len: 0,
            again: Again {
                request: request.clone(),
                file: file
                    .map(|fd| fd.try_clone_to_owned())
                    .transpose()
                    .map_err(lost)?,
                budget,
            },
            gave: false,
            refused: None,
            plain: None,
            confined: false,
        })
    }

    /// Write `request` (and, before it, where the registry sent its blob if
    /// the pool knows) on `conn`.
    pub(super) async fn send_request(
        &self,
        conn: &mut Conn,
        request: &Request,
        file: Option<std::os::fd::BorrowedFd<'_>>,
        digest: Option<&Digest>,
    ) -> ImageResult<()> {
        if let Some(digest) = digest {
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
        .map_err(lost)
    }

    /// Whether `port` is opened for the workers that start from now on, on
    /// the word of one that was refused it ([`xchg::port_verdict`]); `had`:
    /// that worker was started with it.
    pub(super) fn open_port(&self, port: u16, had: bool, endpoint: usize) -> xchg::Port {
        let mut ports = self.ports.locked();
        // (an endpoint that is not one of the pool's is the first)
        let at = endpoint.min(ports.opened.len() - 1);
        let verdict =
            xchg::port_verdict(port, had, ports.open.contains(&port), ports.opened[at], 1);
        if verdict == xchg::Port::Open {
            ports.open.push(port);
            ports.opened[at] += 1;
        }
        verdict
    }
}
