// SPDX-License-Identifier: Apache-2.0
//! What a pool asks of the registry: the operations on top of an exchange.

use super::exchange::{error_of, refusal, refusal_text, Denied, Event, Exchange, Failure};
use super::{lost, worker_failed, Pool, MESSAGE_TIMEOUT, PAYLOAD_TIMEOUT};
use crate::net::proto::{
    parse, read_bytes, read_header, write_data, ChunkSpec, Kind, LayerTrailer, Request,
};
use crate::net::ranges::PieceSink;
use bytes::Bytes;
use std::ops::Range;
use std::os::fd::AsFd;
use std::sync::Arc;
use tracing::debug;
use velarx_content::pull::net::origin::{UrlError, UrlTrailer};
use velarx_content::pull::ranges::{Piece, RangesError};
use velarx_registry::target::MAX_MANIFEST_SIZE;
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::{printable, ImageError, ImageResult};
use velarx_xchg_core as xchg;

/// The referrers of a manifest as the registry has them.
pub struct Listing {
    /// An OCI index, not yet parsed: it comes from the registry
    pub index: Option<Bytes>,
}

/// How a push ended: the reply of the worker, or the port it was refused.
enum Pushed {
    Reply(Vec<u8>),
    /// The kernel refused the worker a connection (`EACCES`): the error
    Confined(ImageError),
    Refused {
        port: u16,
        endpoint: usize,
        had: bool,
        why: ImageError,
    },
}

/// The chunks a worker sends.
pub struct ChunkStream {
    exchange: Exchange,
    /// The chunks asked for, in order of their index
    chunks: Vec<xchg::Chunk>,
}

impl ChunkStream {
    /// The index and the size of the next chunk, whose bytes are read with
    /// [`payload`](Self::payload); `None` when the worker is done.
    pub async fn next(&mut self) -> Result<Option<(usize, usize)>, RangesError> {
        match self.exchange.next().await? {
            Event::Data { tag, len, .. } => match xchg::chunk_frame(&mut self.chunks, tag, len) {
                xchg::Got::Chunk => Ok(Some((tag, len))),
                xchg::Got::NotAsked => Err(RangesError::Other(worker_failed(
                    "a chunk that was not asked",
                ))),
                xchg::Got::Wrong => Err(RangesError::Other(worker_failed(
                    "a chunk of the wrong size, or twice",
                ))),
            },
            Event::Reply(_) => Ok(None),
        }
    }

    pub async fn payload(&mut self) -> ImageResult<Vec<u8>> {
        self.exchange.payload().await
    }
}

/// The frames of a layer.
pub struct LayerFrames {
    exchange: Option<Exchange>,
    trailer: Option<LayerTrailer>,
    progress: u64,
}

impl LayerFrames {
    /// The next piece of the uncompressed layer; `None` at the end.
    pub async fn next(&mut self) -> ImageResult<Option<Bytes>> {
        let Some(x) = self.exchange.as_mut() else {
            return Ok(None);
        };
        match x.next().await.map_err(ImageError::from)? {
            Event::Data { offset, .. } => {
                self.progress = offset;
                Ok(Some(Bytes::from(x.payload().await?)))
            }
            Event::Reply(body) => {
                self.trailer = Some(parse(&body).map_err(lost)?);
                self.exchange = None;
                Ok(None)
            }
        }
    }

    /// How many compressed bytes the worker says it had read when it sent
    /// the last frame: to show progress, nothing else.
    pub fn progress(&self) -> u64 {
        self.progress
    }

    /// What the worker says the compressed bytes were, once the frames ended.
    pub fn trailer(&self) -> Option<&LayerTrailer> {
        self.trailer.as_ref()
    }
}

#[cfg(test)]
impl Pool {
    /// The body of an http(s) URL, given to SINK in order, at most LIMIT
    /// bytes (a pool for URLs: no endpoints).
    pub async fn url(
        self: &Arc<Self>,
        url: &str,
        limit: u64,
        sink: &mut (dyn FnMut(&[u8]) -> std::io::Result<()> + Send),
    ) -> ImageResult<UrlTrailer> {
        self.url_opt(url, limit, Default::default(), sink)
            .await
            .map_err(worker_failed)?
            .ok_or_else(|| worker_failed(format!("{url}: 404 Not Found")))
    }
}

impl Pool {
    /// `url`, None when the server answers 404.
    pub async fn url_opt(
        self: &Arc<Self>,
        url: &str,
        limit: u64,
        min_speed: velarx_registry::speed::Speed,
        sink: &mut (dyn FnMut(&[u8]) -> std::io::Result<()> + Send),
    ) -> Result<Option<UrlTrailer>, UrlError> {
        let request = Request::Url {
            url: url.to_string(),
            limit,
            min_speed,
        };
        let mut x = self
            .begin(&request, velarx_content::pull::stream::FRAME_SIZE, limit)
            .await?;
        let mut at = 0u64;
        loop {
            let event = match x.next().await {
                Ok(e) => e,
                Err(Failure::Missing(_)) => return Ok(None),
                Err(Failure::TooLarge(_)) => return Err(UrlError::TooLarge(limit)),
                Err(e) => return Err(ImageError::from(e).into()),
            };
            match event {
                Event::Data { tag, offset, len } => {
                    let Some(next) = xchg::stream_next(at, tag, offset, len) else {
                        return Err(worker_failed("data out of order").into());
                    };
                    let data = x.payload().await?;
                    sink(&data).map_err(ImageError::Io)?;
                    at = next;
                }
                Event::Reply(body) => {
                    let t: UrlTrailer = parse(&body).map_err(lost)?;
                    if !xchg::stream_done(at, t.size) {
                        return Err(worker_failed("the size does not match the data").into());
                    }
                    return Ok(Some(t));
                }
            }
        }
    }

    /// The `tags/list` answer of the repository of the pool.
    pub async fn tags(self: &Arc<Self>, max: u64) -> ImageResult<Bytes> {
        let mut x = self.begin(&Request::Tags, max as usize, max).await?;
        Ok(Bytes::from(x.one_blob().await?))
    }

    /// The referrers of the manifest `digest` as an OCI index: those the
    /// endpoint lists, else (a registry without it, or one whose endpoint
    /// fails or answers what is not understood: a proxy's 5xx, a 400) the
    /// index tagged with the digest, the referrers tag schema, which Velarx
    /// writes itself where the registry does not say it listed what was
    /// put; the index is None when the registry has none.  Nothing is
    /// remembered: the next call asks the endpoint again (a pool outlives
    /// the pull, and a registry may change).
    pub async fn referrers(
        self: &Arc<Self>,
        digest: &Digest,
        artifact_type: &str,
        max_descriptors: usize,
    ) -> ImageResult<Listing> {
        match self.listed(digest, artifact_type, max_descriptors).await {
            Ok(Some(index)) => {
                return Ok(Listing {
                    index: Some(Bytes::from(index)),
                })
            }
            Ok(None) => {}
            Err(e) => debug!(
                "The referrers endpoint gave no listing of {digest}: {}",
                printable(&e.to_string())
            ),
        }
        let index = match velarx_signature::referrers::tag_schema_tag(&digest.to_string()) {
            Some(tag) => self
                .manifest_opt(&tag, MAX_MANIFEST_SIZE)
                .await?
                .map(|(body, _)| body),
            None => None,
        };
        Ok(Listing { index })
    }

    /// What the referrers endpoint of the registry lists, None when it does
    /// not serve it.
    async fn listed(
        self: &Arc<Self>,
        digest: &Digest,
        artifact_type: &str,
        max_descriptors: usize,
    ) -> ImageResult<Option<Vec<u8>>> {
        let request = Request::Referrers {
            digest: *digest,
            artifact_type: artifact_type.to_string(),
            max_descriptors,
        };
        let max = MAX_MANIFEST_SIZE;
        let mut x = self.begin(&request, max as usize, max).await?;
        let mut index = None;
        loop {
            match x.next().await? {
                Event::Data { tag, offset, .. }
                    if xchg::one_frame(index.is_some(), tag, offset) =>
                {
                    index = Some(x.payload().await?)
                }
                Event::Data { .. } => return Err(worker_failed("more than one answer")),
                Event::Reply(r) => {
                    let r: crate::net::proto::ReferrersReply = parse(&r).map_err(lost)?;
                    return match (r.served, index) {
                        (true, Some(index)) => Ok(Some(index)),
                        (false, None) => Ok(None),
                        _ => Err(worker_failed("the listing does not match its reply")),
                    };
                }
            }
        }
    }

    /// A search of the registry of the pool: whether the body is the v1
    /// answer, and the body.
    pub async fn search(
        self: &Arc<Self>,
        needle: &str,
        n: usize,
        docker: bool,
        limit: u64,
    ) -> ImageResult<(bool, Bytes)> {
        let request = Request::Search {
            needle: needle.to_string(),
            n,
            docker,
            limit,
        };
        let mut x = self.begin(&request, limit as usize, limit).await?;
        let mut body = None;
        loop {
            match x.next().await? {
                Event::Data { tag, offset, .. } if xchg::one_frame(body.is_some(), tag, offset) => {
                    body = Some(x.payload().await?);
                }
                Event::Data { .. } => return Err(worker_failed("more than one answer")),
                Event::Reply(r) => {
                    let r: crate::net::proto::SearchReply = parse(&r).map_err(lost)?;
                    let body = body.ok_or_else(|| worker_failed("no answer"))?;
                    return Ok((r.v1, Bytes::from(body)));
                }
            }
        }
    }

    /// Send REQUEST and then SIZE bytes that NEXT gives (from the offset it
    /// is given, at most MAX_PIECE bytes a call), and the worker's reply.
    /// The worker may answer before the bytes ended only with an error;
    /// it is never reused after an error here (it ends).
    async fn push_exchange(
        self: &Arc<Self>,
        request: &Request,
        size: u64,
        max_piece: usize,
        next: &mut (dyn FnMut(u64) -> futures::future::BoxFuture<'static, std::io::Result<Bytes>>
                  + Send),
        plain: Option<Denied>,
    ) -> ImageResult<Pushed> {
        let mut x = match plain {
            Some(denied) => self.begin_plain(request, 0, 0, denied).await?,
            None => self.begin(request, 0, 0).await?,
        };
        let (answer, all_sent) = {
            let stream = x.stream()?;
            let (mut rd, mut wr) = stream.split();
            let send = async {
                let mut at = 0u64;
                while at < size {
                    let piece = next(at).await.map_err(ImageError::Io)?;
                    let Some(after) = xchg::push_piece(at, size, piece.len(), max_piece) else {
                        return Err(ImageError::Layer(format!(
                            "the data to push is not the {size} bytes announced"
                        )));
                    };
                    write_data(&mut wr, Kind::Data, &[], 0, at, &piece)
                        .await
                        .map_err(lost)?;
                    at = after;
                }
                Ok::<(), ImageError>(())
            };
            let recv = async {
                let header = read_header(&mut rd, 0).await.map_err(lost)?;
                let body =
                    tokio::time::timeout(PAYLOAD_TIMEOUT, read_bytes(&mut rd, header.json_len))
                        .await
                        .map_err(|_| worker_failed("it stopped in the middle of a message"))?
                        .map_err(lost)?;
                Ok::<_, ImageError>((header, body))
            };
            tokio::pin!(send, recv);
            tokio::select! {
                r = &mut recv => (r, false),
                s = &mut send => {
                    if let Err(e) = s {
                        // A worker that failed says why before it goes.
                        match tokio::time::timeout(std::time::Duration::from_secs(5), &mut recv)
                            .await
                        {
                            Ok(Ok(answer)) => (Ok(answer), false),
                            _ => return Err(e),
                        }
                    } else {
                    let r = tokio::time::timeout(MESSAGE_TIMEOUT, &mut recv)
                        .await
                        .map_err(|_| worker_failed("it does not answer"))?;
                    (r, true)
                    }
                }
            }
        };
        let (header, body) = answer?;
        let (state, verdict) = xchg::admit(x.state, header.kind.into(), header.payload_len);
        match verdict {
            xchg::Verdict::Reply if all_sent => {
                x.state = state;
                Ok(Pushed::Reply(body))
            }
            xchg::Verdict::Reply => Err(worker_failed("it answered before the data ended")),
            xchg::Verdict::Error => match parse::<crate::net::proto::ErrorMsg>(&body) {
                Ok(crate::net::proto::ErrorMsg {
                    kind: crate::net::proto::ErrorKind::Port,
                    port: Some(port),
                    endpoint,
                    message,
                    ..
                }) => Ok(Pushed::Refused {
                    port,
                    endpoint: endpoint.unwrap_or(0),
                    had: x.had_port(port),
                    why: worker_failed(printable(&message)),
                }),
                Ok(crate::net::proto::ErrorMsg { confined: true, .. }) => {
                    Ok(Pushed::Confined(error_of(&body)))
                }
                _ => Err(error_of(&body)),
            },
            xchg::Verdict::Data | xchg::Verdict::Auth => {
                Err(worker_failed("unexpected answer to a push"))
            }
            refused => Err(worker_failed(refusal(refused))),
        }
    }

    /// Whether the registry of the pool has the blob DIGEST.
    pub async fn blob_exists(self: &Arc<Self>, digest: &Digest) -> ImageResult<bool> {
        let request = Request::BlobExists { digest: *digest };
        let mut x = self.begin(&request, 0, 0).await?;
        match x.next().await? {
            Event::Reply(body) => Ok(parse::<crate::net::proto::ExistsReply>(&body)
                .map_err(lost)?
                .exists),
            Event::Data { .. } => Err(worker_failed("data for a blob check")),
        }
    }

    /// Mount the blob DIGEST from the repository FROM of the registry:
    /// false when the registry did not.
    pub async fn mount(self: &Arc<Self>, digest: &Digest, from: &str) -> ImageResult<bool> {
        let request = Request::Mount {
            digest: *digest,
            from: from.to_string(),
        };
        let mut x = self.begin(&request, 0, 0).await?;
        match x.next().await? {
            Event::Reply(body) => Ok(parse::<crate::net::proto::MountReply>(&body)
                .map_err(lost)?
                .mounted),
            Event::Data { .. } => Err(worker_failed("data for a mount")),
        }
    }

    /// Upload the blob DIGEST of SIZE bytes that NEXT gives, in pieces of
    /// CHUNK bytes to the registry.
    pub async fn upload(
        self: &Arc<Self>,
        digest: &Digest,
        size: u64,
        chunk: u64,
        next: &mut (dyn FnMut(u64) -> futures::future::BoxFuture<'static, std::io::Result<Bytes>>
                  + Send),
    ) -> ImageResult<()> {
        let request = Request::Upload {
            digest: *digest,
            size,
            chunk: chunk.clamp(1, crate::net::proto::MAX_UPLOAD_CHUNK),
        };
        match self
            .push_exchange(
                &request,
                size,
                velarx_content::pull::stream::FRAME_SIZE,
                next,
                None,
            )
            .await?
        {
            Pushed::Reply(_) => Ok(()),
            Pushed::Confined(e) => Err(e),
            // (the data of an upload was read: it is not sent again)
            Pushed::Refused { why, .. } => Err(worker_failed(refusal_text(&why.to_string()))),
        }
    }

    /// Put the manifest BODY as REFERENCE: the digest of what was put,
    /// checked to be the one of BODY, and the subject the registry says it
    /// indexed it under.
    pub async fn put_manifest(
        self: &Arc<Self>,
        reference: &str,
        media_type: &str,
        body: Bytes,
        alg: Algorithm,
    ) -> ImageResult<(Digest, Option<Digest>)> {
        let size = body.len() as u64;
        if size > crate::net::proto::MAX_PUT_MANIFEST {
            return Err(ImageError::Manifest(format!(
                "a manifest of {size} bytes is too large to push"
            )));
        }
        let request = Request::PutManifest {
            reference: reference.to_string(),
            media_type: media_type.to_string(),
            size,
            alg,
        };
        // (the body is held: a worker that was refused a port is replaced,
        // as for the other requests)
        let mut plain: Option<Denied> = None;
        let reply = loop {
            let mut once = Some(body.clone());
            let mut next = move |_at: u64| {
                let piece = once.take().unwrap_or_default();
                Box::pin(async move { Ok(piece) })
                    as futures::future::BoxFuture<'static, std::io::Result<Bytes>>
            };
            let pushed = self
                .push_exchange(&request, size, size as usize, &mut next, plain.clone())
                .await;
            match (pushed, &plain) {
                (Ok(Pushed::Reply(reply)), _) => break reply,
                (
                    Ok(Pushed::Refused {
                        port,
                        endpoint,
                        had,
                        why,
                    }),
                    _,
                ) => {
                    if self.open_port(port, had, endpoint) == xchg::Port::Refused {
                        Denied::add(&mut plain, port, &why.to_string());
                    }
                }
                // (a worker that asks for none of the ports that were
                // refused failed on a connection the kernel refuses: the
                // user is told the rule)
                (Ok(Pushed::Confined(_)), Some(denied)) => {
                    return Err(worker_failed(refusal_text(&denied.why)))
                }
                (Ok(Pushed::Confined(e)), None) | (Err(e), _) => return Err(e),
            }
        };
        let r: crate::net::proto::ManifestReply = parse(&reply).map_err(lost)?;
        let ours = Digest::of(alg, &body);
        if !(r.digest == ours || (r.digest.alg() != alg && r.digest.verify(&body))) {
            return Err(ImageError::DigestMismatch {
                expected: ours.to_string(),
                actual: r.digest.to_string(),
            });
        }
        Ok((ours, r.subject))
    }

    /// The blob DIGEST of SIZE bytes as the registry has it, given to SINK
    /// in order.
    pub async fn blob(
        self: &Arc<Self>,
        digest: &Digest,
        size: u64,
        sink: &mut (dyn FnMut(&[u8]) -> std::io::Result<()> + Send),
    ) -> ImageResult<()> {
        let request = Request::Blob {
            digest: *digest,
            size,
        };
        let mut x = self
            .begin(&request, velarx_content::pull::stream::FRAME_SIZE, size)
            .await?;
        let mut at = 0u64;
        loop {
            match x.next().await? {
                Event::Data { tag, offset, len } => {
                    let Some(next) = xchg::stream_next(at, tag, offset, len) else {
                        return Err(worker_failed("data out of order"));
                    };
                    let data = x.payload().await?;
                    sink(&data).map_err(ImageError::Io)?;
                    at = next;
                }
                Event::Reply(_) if xchg::stream_done(at, size) => return Ok(()),
                Event::Reply(_) => return Err(worker_failed("the blob is short")),
            }
        }
    }

    /// Whether the registry HOST accepts the credentials of ACCESS: why
    /// not (`Unauthorized`: it refused them) if not.
    pub async fn login(
        self: &Arc<Self>,
        host: &str,
        access: &velarx_registry::auth::RegistryAccess,
        tls_verify: bool,
    ) -> ImageResult<()> {
        let request = Request::Login {
            host: host.to_string(),
            tls_verify,
            access: access.clone(),
        };
        let mut x = self.begin(&request, 0, 0).await?;
        match x.next().await? {
            Event::Reply(body) => {
                let r: crate::net::proto::LoginReply = parse(&body).map_err(lost)?;
                match r.failure {
                    None => Ok(()),
                    Some(why) if r.unauthorized => Err(ImageError::Unauthorized(why)),
                    // (the port of its token service was refused)
                    Some(why) if r.confined => Err(ImageError::Registry(refusal_text(&why))),
                    Some(why) => Err(ImageError::Registry(why)),
                }
            }
            Event::Data { .. } => Err(worker_failed("data for a login")),
        }
    }

    /// A manifest by tag or digest, and the digest of its bytes.
    pub async fn manifest(
        self: &Arc<Self>,
        reference: &str,
        max: u64,
    ) -> ImageResult<(Bytes, Digest)> {
        let mut x = self
            .begin(
                &Request::Manifest {
                    reference: reference.to_string(),
                },
                max as usize,
                max,
            )
            .await?;
        let body = x.one_blob().await?;
        let manifest = velarx_registry::target::checked_manifest(reference, body)?;
        Ok((manifest.bytes().clone(), manifest.digest()))
    }

    /// `manifest`, None when the registry does not have it (404).
    pub async fn manifest_opt(
        self: &Arc<Self>,
        reference: &str,
        max: u64,
    ) -> ImageResult<Option<(Bytes, Digest)>> {
        let mut x = self
            .begin(
                &Request::Manifest {
                    reference: reference.to_string(),
                },
                max as usize,
                max,
            )
            .await?;
        let mut body = None;
        loop {
            let event = match x.next().await {
                Ok(e) => e,
                Err(Failure::Missing(_)) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            match event {
                Event::Data { tag, offset, .. }
                    if !xchg::one_frame(body.is_some(), tag, offset) =>
                {
                    return Err(worker_failed("more data than expected"))
                }
                Event::Data { .. } => body = Some(x.payload().await?),
                Event::Reply(_) => break,
            }
        }
        let body = body.ok_or_else(|| worker_failed("it sent nothing"))?;
        let manifest = velarx_registry::target::checked_manifest(reference, body)?;
        Ok(Some((manifest.bytes().clone(), manifest.digest())))
    }

    /// Ranges of a blob, handed to `sink` as they arrive.
    pub async fn ranges(
        self: &Arc<Self>,
        digest: &Digest,
        ranges: &[Range<u64>],
        file: Option<&std::fs::File>,
        sink: &mut PieceSink<'_>,
    ) -> Result<(), RangesError> {
        let asked: Vec<(u64, u64)> = ranges.iter().map(|r| (r.start, r.end)).collect();
        let budget = xchg::ranges_budget(&asked);
        let request = Request::Ranges {
            digest: *digest,
            ranges: asked.clone(),
            file: file.is_some(),
        };
        let mut x = self
            .begin_with(
                &request,
                file.map(AsFd::as_fd),
                crate::net::proto::MAX_JSON,
                budget,
            )
            .await
            .map_err(RangesError::Other)?;
        loop {
            match x.next().await? {
                Event::Data { tag, offset, len } => {
                    match xchg::range_place(&asked, tag, offset, len) {
                        xchg::Place::Inside => {}
                        xchg::Place::NotAsked => {
                            return Err(RangesError::Other(worker_failed(
                                "data for a range that was not asked",
                            )))
                        }
                        xchg::Place::Outside => {
                            return Err(RangesError::Other(worker_failed(
                                "data out of the range asked",
                            )))
                        }
                    }
                    let data = x.payload().await?;
                    sink(Piece {
                        range: tag,
                        offset,
                        data: Bytes::from(data),
                    })
                    .await?;
                }
                Event::Reply(_) => return Ok(()),
            }
        }
    }

    /// The chunks of ranges of a blob, decompressed, as they come.
    pub async fn chunks(
        self: &Arc<Self>,
        digest: &Digest,
        ranges: &[Range<u64>],
        members: &[Vec<ChunkSpec>],
        max_chunk: usize,
        file: Option<&std::fs::File>,
    ) -> ImageResult<ChunkStream> {
        let mut asked: Vec<xchg::Chunk> = members
            .iter()
            .flatten()
            .map(|c| xchg::Chunk {
                idx: c.idx,
                size: c.size,
                seen: false,
            })
            .collect();
        asked.sort_by_key(|c| c.idx);
        asked.dedup_by_key(|c| c.idx);
        let budget = xchg::chunks_budget(&asked);
        let request = Request::Chunks {
            digest: *digest,
            ranges: ranges.iter().map(|r| (r.start, r.end)).collect(),
            chunks: members.to_vec(),
            file: file.is_some(),
        };
        Ok(ChunkStream {
            exchange: self
                .begin_with(&request, file.map(AsFd::as_fd), max_chunk, budget)
                .await?,
            chunks: asked,
        })
    }

    /// A layer, decompressed: the frames and then what the compressed bytes
    /// were.
    pub async fn layer(
        self: &Arc<Self>,
        digest: &Digest,
        size: i64,
        max_uncompressed: u64,
        urls: &str,
    ) -> ImageResult<LayerFrames> {
        let x = self
            .begin(
                &Request::Layer {
                    digest: *digest,
                    size,
                    max_uncompressed,
                    urls: urls.to_string(),
                },
                velarx_content::pull::stream::FRAME_SIZE,
                max_uncompressed,
            )
            .await?;
        Ok(LayerFrames {
            exchange: Some(x),
            trailer: None,
            progress: 0,
        })
    }
}
