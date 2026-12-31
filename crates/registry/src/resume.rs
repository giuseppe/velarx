// SPDX-License-Identifier: Apache-2.0
//! A blob whose download breaks on the way goes on from the byte where it
//! broke (`Range: bytes=N-`), as containers/image does, when the registry
//! agrees to give the rest of the same blob.
//!
//! This reads bytes and nothing else: the hasher, the counter and the
//! decompressor of the caller see one body, so the digest and the size that
//! are checked at the end are those of the whole blob. A server that gives
//! other bytes for the rest is caught there: the layer is refused.

use crate::body::Body;
use crate::client::RegistryClient;
use crate::target::Target;
use bytes::Bytes;
use reqwest::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE};
use reqwest::{Response, StatusCode};
use std::time::Duration;
use tokio::time::Instant;
use tracing::debug;
use velarx_types::digest::Digest;
use velarx_types::{ImageError, ImageResult};

/// The bytes that must have come since the last break for another to be
/// worth a new request.
const PROGRESS: u64 = 1024 * 1024;
/// The time after which a new request is made when some byte came.
const SINCE: Duration = Duration::from_secs(60);

/// Whether a break at byte `at` is resumed, given the byte and the time
/// since the last break (none: it is the first).
pub(crate) fn may_resume(at: u64, last: Option<(u64, Duration)>) -> bool {
    match last {
        None => true,
        // (a server that stalls gives no byte between the breaks: asking it
        // again a minute later is no progress)
        Some((then, ago)) => at > then && (at - then >= PROGRESS || ago >= SINCE),
    }
}

/// `bytes A-B/T` (`T` may be `*`) as the first and the last byte and the
/// total.
pub(crate) fn parse_content_range(value: &str) -> Option<(u64, u64, Option<u64>)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let first: u64 = first.trim().parse().ok()?;
    let last: u64 = last.trim().parse().ok()?;
    let total = match total.trim() {
        "*" => None,
        t => Some(t.parse::<u64>().ok()?),
    };
    let ends_inside = total.is_none_or(|t| last < t);
    (first <= last && ends_inside).then_some((first, last, total))
}

/// The body of a blob that goes on where it broke.
pub struct Resumed {
    client: RegistryClient,
    target: Target,
    digest: Digest,
    body: Body,
    /// The bytes given so far.
    at: u64,
    /// The length of the blob, as the first answer or the first range said.
    size: Option<u64>,
    /// The byte and the time of the last break.
    last: Option<(u64, Instant)>,
    /// The wait before a request that follows a break that is not the
    /// first.
    pub pause: Duration,
}

impl Resumed {
    /// The blob `digest` of `target`, from the first of `urls` that serves
    /// it (a foreign layer: [`RegistryClient::get_external`]), else from the
    /// first endpoint that has it;
    /// the answer itself when its status is not a success, for the caller
    /// to tell in its own words.
    pub async fn open(
        client: &RegistryClient,
        target: &Target,
        digest: &Digest,
        urls: &str,
    ) -> ImageResult<Result<Self, Response>> {
        let resp = match client.get_external(target, urls).await? {
            Some(resp) => resp,
            None => client.get_blob(target, digest, None).await?,
        };
        if !resp.status().is_success() {
            return Ok(Err(resp));
        }
        // (a length that is of the encoded bytes is not the blob's)
        let size = (!resp.headers().contains_key(CONTENT_ENCODING))
            .then(|| header_number(&resp, CONTENT_LENGTH))
            .flatten();
        Ok(Ok(Self {
            client: client.clone(),
            target: target.clone(),
            digest: *digest,
            body: client.body(resp),
            at: 0,
            size,
            last: None,
            pause: Duration::from_secs(1),
        }))
    }

    /// The next bytes of the blob; after a break of the connection, the
    /// bytes that follow the last ones given, when the registry gives
    /// them, else the error of the break.
    pub async fn chunk(&mut self) -> ImageResult<Option<Bytes>> {
        loop {
            match self.body.chunk().await {
                Ok(Some(bytes)) => {
                    self.at += bytes.len() as u64;
                    return Ok(Some(bytes));
                }
                Ok(None) => return Ok(None),
                // (what the user limits, the speed, is not a break)
                Err(e @ ImageError::Http(_)) => {
                    let now = Instant::now();
                    let ago = self.last.map(|(at, when)| (at, now - when));
                    if !may_resume(self.at, ago) {
                        debug!(
                            "{}: broke at byte {} again with little progress: not resumed",
                            self.digest, self.at
                        );
                        return Err(e);
                    }
                    if self.last.is_some() {
                        tokio::time::sleep(self.pause).await;
                    }
                    self.last = Some((self.at, now));
                    match self.reopen().await {
                        Ok(()) => debug!("{}: resumed at byte {}: {e}", self.digest, self.at),
                        Err(why) => {
                            debug!(
                                "{}: broke at byte {}, not resumed: {why}",
                                self.digest, self.at
                            );
                            return Err(e);
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// A new body that starts at the byte `at`, or why there is none.
    async fn reopen(&mut self) -> Result<(), String> {
        let range = format!("bytes={}-", self.at);
        let resp = self
            .client
            .get_blob(&self.target, &self.digest, Some(&range))
            .await
            .map_err(|e| e.to_string())?;
        if resp.status() != StatusCode::PARTIAL_CONTENT {
            return Err(format!("the registry answered {}", resp.status()));
        }
        let said = resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range)
            .ok_or("no valid Content-Range")?;
        let (first, last, total) = said;
        let total = total
            .or(self.size)
            .ok_or("the length of the blob is unknown")?;
        if first != self.at {
            return Err(format!("it starts at byte {first}, not {}", self.at));
        }
        if last.checked_add(1) != Some(total) {
            return Err(format!("it ends at byte {last} of {total}"));
        }
        if self.size.is_some_and(|size| size != total) {
            return Err(format!(
                "the blob has {total} bytes, it had {:?}",
                self.size
            ));
        }
        self.size = Some(total);
        self.body = self.client.body(resp).carrying(&self.body);
        Ok(())
    }
}

fn header_number(resp: &Response, name: reqwest::header::HeaderName) -> Option<u64> {
    resp.headers().get(name)?.to_str().ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When a break is resumed: the first one, one after a megabyte, one
    /// after a minute that gave a byte; not one at once after another, nor
    /// one after a minute of nothing.
    #[test]
    fn a_break_is_resumed_when_it_is_the_first_or_progress_was_made() {
        let secs = Duration::from_secs;
        let table = [
            (0, None, true),
            (10, None, true),
            (10, Some((10, secs(1))), false),
            (PROGRESS, Some((1, secs(1))), false),
            (PROGRESS + 1, Some((1, secs(1))), true),
            (10, Some((10, secs(60))), false),
            (11, Some((10, secs(60))), true),
            (11, Some((10, secs(59))), false),
            (5, Some((10, secs(0))), false),
        ];
        for (at, last, want) in table {
            assert_eq!(may_resume(at, last), want, "{at} {last:?}");
        }
    }

    #[test]
    fn a_content_range_is_read_with_its_total() {
        assert_eq!(parse_content_range("bytes 5-9/10"), Some((5, 9, Some(10))));
        assert_eq!(parse_content_range("bytes 5-9/*"), Some((5, 9, None)));
        for bad in [
            "",
            "bytes */10",
            "bytes 5-9",
            "bytes 9-5/10",
            "bytes 5-10/10",
            "bytes -5/10",
            "items 5-9/10",
            "bytes 5-18446744073709551616/*",
            "bytes 5-9/x",
        ] {
            assert_eq!(parse_content_range(bad), None, "{bad}");
        }
    }

    use crate::auth::AuthConfig;
    use crate::target::TransportConfig;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use velarx_types::ImageReference;

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn blob() -> Vec<u8> {
        (0..200u16).map(|i| (i % 251) as u8).collect()
    }

    /// An answer whose head says `length` bytes and whose body is `body`,
    /// which may be less: the connection ends after it.
    fn answer(status: &str, extra: &str, length: usize, body: &[u8]) -> Vec<u8> {
        let mut raw = format!(
            "HTTP/1.1 {status}\r\n{extra}Content-Length: {length}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    /// A registry that answers the blob requests as `plan` says for the
    /// request number and its `Range`, and the others as it should.  The
    /// `Range` of each blob request is kept.
    async fn registry(
        plan: impl Fn(usize, Option<&str>) -> Vec<u8> + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<Option<String>>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let (plan, kept) = (Arc::new(plan), ranges.clone());
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let (plan, kept) = (plan.clone(), kept.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if socket.read(&mut byte).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(byte[0]);
                        // (the probe of https: not a request, not waited for)
                        if head[0] != b'G' {
                            return;
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_string();
                    let path = head.split(' ').nth(1).unwrap_or("").to_string();
                    let raw = if path == "/v2/" {
                        answer("200 OK", "", 0, b"")
                    } else {
                        let range = head.lines().find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("range: ")
                                .map(str::to_string)
                        });
                        let n = {
                            let mut kept = kept.lock().unwrap();
                            kept.push(range.clone());
                            kept.len() - 1
                        };
                        plan(n, range.as_deref())
                    };
                    let _ = socket.write_all(&raw).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (host, ranges)
    }

    /// Everything the body of the blob of `host` gives, or its error.
    async fn read(host: &str) -> ImageResult<Vec<u8>> {
        let conf = format!("[[registry]]\nlocation = \"{host}\"\ninsecure = true\n");
        let client = RegistryClient::with_config(
            TransportConfig {
                registries: crate::config::RegistriesConfig::parse(&conf).unwrap(),
                certs_dirs: vec![],
                tls_verify: true,
            },
            AuthConfig::default(),
        );
        let target = client
            .target(&ImageReference::parse(&format!("{host}/r:latest")).unwrap())
            .unwrap();
        let digest: Digest = DIGEST.parse().unwrap();
        let Ok(mut body) = Resumed::open(&client, &target, &digest, "").await? else {
            panic!("the first answer is no success")
        };
        body.pause = Duration::ZERO;
        let mut got = Vec::new();
        while let Some(chunk) = body.chunk().await? {
            got.extend_from_slice(&chunk);
        }
        Ok(got)
    }

    /// The first answer breaks after half of the blob, which it said to be
    /// whole: the second request asks for the rest by its byte, and the
    /// bytes are those of the blob.
    #[tokio::test]
    async fn a_broken_body_goes_on_with_the_range_of_the_rest() {
        let whole = blob();
        let rest = whole.clone();
        let (host, ranges) = registry(move |n, _| match n {
            0 => answer("200 OK", "", 200, &rest[..100]),
            _ => answer(
                "206 Partial Content",
                "Content-Range: bytes 100-199/200\r\n",
                100,
                &rest[100..],
            ),
        })
        .await;
        assert_eq!(read(&host).await.unwrap(), whole);
        assert_eq!(
            *ranges.lock().unwrap(),
            [None, Some("bytes=100-".to_string())]
        );
    }

    /// A server that does not give the rest of the same blob leaves the
    /// error of the break: a 200 for the range, another start, another
    /// total, no `Content-Range`, an end that cannot be added to.
    #[tokio::test]
    async fn a_rest_that_is_not_the_rest_is_the_first_error() {
        let whole = blob();
        for (status, extra, from) in [
            ("200 OK", "", 0),
            (
                "206 Partial Content",
                "Content-Range: bytes 50-199/200\r\n",
                50,
            ),
            (
                "206 Partial Content",
                "Content-Range: bytes 100-299/300\r\n",
                100,
            ),
            (
                "206 Partial Content",
                "Content-Range: bytes 100-198/200\r\n",
                100,
            ),
            (
                "206 Partial Content",
                "Content-Range: bytes 100-18446744073709551615/*\r\n",
                100,
            ),
            ("206 Partial Content", "", 100),
            ("416 Range Not Satisfiable", "", 100),
        ] {
            let data = whole.clone();
            let (host, ranges) = registry(move |n, _| match n {
                0 => answer("200 OK", "", 200, &data[..100]),
                _ => answer(status, extra, data.len() - from, &data[from..]),
            })
            .await;
            let err = read(&host).await.unwrap_err();
            assert!(
                matches!(err, ImageError::Http(_)),
                "{status} {extra}: {err}"
            );
            assert_eq!(ranges.lock().unwrap().len(), 2, "{status} {extra}");
        }
    }

    /// A body that breaks again where it broke, with no byte more, ends
    /// there: one request for the rest, not an endless one.
    #[tokio::test]
    async fn breaks_without_progress_end_after_the_second() {
        let whole = blob();
        let (host, ranges) = registry(move |n, _| match n {
            0 => answer("200 OK", "", 200, &whole[..100]),
            _ => answer(
                "206 Partial Content",
                "Content-Range: bytes 100-199/200\r\n",
                100,
                b"",
            ),
        })
        .await;
        assert!(read(&host).await.is_err());
        assert_eq!(ranges.lock().unwrap().len(), 2);
    }
}
