// SPDX-License-Identifier: Apache-2.0
//! The pipes and the sealed files the calls carry: reading what a frontend
//! sends, writing what it reads.

use super::*;

/// The most bytes of the credentials of a call (certificates included).
pub(super) const MAX_ACCESS: usize = 1 << 20;

/// The bytes of the secret a call names by the position `at` among its
/// descriptors, a sealed memory file of at most `max` bytes: a pipe, or a
/// file that can still change, is refused.  The error says nothing of what
/// the bytes are.
pub(super) fn take_sealed(
    fds: &mut Descriptors,
    at: Option<u32>,
    max: usize,
    what: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, EngineError> {
    let Some(file) = fds.take_opt(what, at).map_err(EngineError::invalid)? else {
        return Ok(None);
    };
    let bytes = velarx_base::sealed::read_sealed_whole(&std::fs::File::from(file), max as u64)
        .map_err(|why| EngineError::invalid(format!("{what} {why}")))?;
    Ok(Some(zeroize::Zeroizing::new(bytes)))
}

/// The credentials a call names as `access`: the JSON of a `RegistryAccess`
/// in a sealed memory file, none without one.
pub(super) fn registry_access_in(
    fds: &mut Descriptors,
    access: Option<u32>,
) -> Result<velarx_registry::auth::RegistryAccess, EngineError> {
    let Some(bytes) = take_sealed(fds, access, MAX_ACCESS, "the credentials")? else {
        return Ok(Default::default());
    };
    // (the error says nothing of what the credentials are)
    serde_json::from_slice(&bytes)
        .map_err(|_| EngineError::invalid("the credentials are not a registry access".into()))
}

/// The key a push signs with: the JSON of a [`SigningKey`] in the sealed
/// memory file named at `at`.
pub(super) fn signing_key_in(
    fds: &mut Descriptors,
    at: Option<u32>,
) -> Result<Option<velarx_proto::workload::SigningKey>, EngineError> {
    let Some(bytes) = take_sealed(fds, at, MAX_ACCESS, "the signing key")? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| EngineError::invalid("the signing key is not a key and a passphrase".into()))
}

/// [`registry_access_in`] of a call whose only descriptor is that.
pub(super) fn registry_access_of(
    fds: Vec<OwnedFd>,
    access: Option<u32>,
) -> Result<velarx_registry::auth::RegistryAccess, EngineError> {
    let mut fds = Descriptors::new(fds);
    let access = registry_access_in(&mut fds, access)?;
    fds.finish().map_err(EngineError::invalid)?;
    Ok(access)
}

/// The document the pipe a call names by the position `at` carries, read to
/// its end: at most `max` bytes (no more is read or allocated whatever the
/// caller writes), within [`PIPE_TIMEOUT`].  Any other descriptor is refused.
pub(super) async fn document_of(
    fds: Vec<OwnedFd>,
    at: u32,
    max: usize,
    what: &str,
) -> Result<Vec<u8>, EngineError> {
    let mut fds = Descriptors::new(fds);
    let fd = fds.take(what, at).map_err(EngineError::invalid)?;
    fds.finish().map_err(EngineError::invalid)?;
    read_pipe(fd, max, what).await
}

/// What the pipe `fd` carries, to its end: at most `max` bytes (no more is
/// read or allocated whatever the caller writes), within [`PIPE_TIMEOUT`].
pub(super) async fn read_pipe(fd: OwnedFd, max: usize, what: &str) -> Result<Vec<u8>, EngineError> {
    read_pipe_within(fd, max, what, PIPE_TIMEOUT).await
}

pub(super) async fn read_pipe_within(
    fd: OwnedFd,
    max: usize,
    what: &str,
    within: std::time::Duration,
) -> Result<Vec<u8>, EngineError> {
    use tokio::io::AsyncReadExt;
    let bad = EngineError::invalid;
    let mut reader = tokio::net::unix::pipe::Receiver::from_owned_fd(fd)
        .map_err(|e| bad(format!("{what}: {e}")))?;
    let mut bytes = Vec::new();
    tokio::time::timeout(
        within,
        (&mut reader).take(max as u64 + 1).read_to_end(&mut bytes),
    )
    .await
    .map_err(|_| bad(format!("{what} did not arrive in time")))?
    .map_err(|e| bad(format!("{what}: {e}")))?;
    if bytes.len() > max {
        return Err(bad(format!("{what} is at most {max} bytes")));
    }
    Ok(bytes)
}

/// The JSON document of a client the pipe of a call carries (none without
/// one), as the API server read a request body.
pub(super) async fn json_document(
    fds: Vec<OwnedFd>,
    at: Option<u32>,
) -> Result<Option<Value>, EngineError> {
    let Some(at) = at else {
        Descriptors::new(fds)
            .finish()
            .map_err(EngineError::invalid)?;
        return Ok(None);
    };
    let bytes = document_of(
        fds,
        at,
        podman::call::MAX_JSON_BODY,
        "the document of the request",
    )
    .await?;
    // (a request without a body is an empty document)
    if bytes.is_empty() {
        return Ok(None);
    }
    podman::call::json_value_of(&bytes).map_err(|e| api_error(e, ErrorKind::None))
}

/// The bytes of a download as frames, ended by the empty frame: a download
/// that stopped has no end, and the reader takes it for cut; one that failed
/// ends with a frame of length 0xFFFFFFFF, the length of the text of the error
/// and the text.
pub(super) async fn write_frames(mut stream: crate::api::ops::ByteStream, mut sink: PipeSink) {
    use futures::StreamExt;
    use podman::stream::Sink;
    use tokio::io::AsyncWriteExt;
    loop {
        let next = tokio::select! {
            next = stream.next() => next,
            () = sink.gone() => return,
        };
        match next {
            Some(Ok(chunk)) => {
                for part in chunk.chunks(MAX_FRAME) {
                    let mut frame = Vec::with_capacity(4 + part.len());
                    frame.extend_from_slice(&(part.len() as u32).to_be_bytes());
                    frame.extend_from_slice(part);
                    if sink.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            }
            Some(Err(e)) => {
                debug!("a download ended with an error: {e}");
                // (the reader is told why: the frame that is no length)
                let text = e.to_string();
                let text = &text.as_bytes()[..text.len().min(MAX_FRAME)];
                let mut frame = Vec::with_capacity(8 + text.len());
                frame.extend_from_slice(&u32::MAX.to_be_bytes());
                frame.extend_from_slice(&(text.len() as u32).to_be_bytes());
                frame.extend_from_slice(text);
                let _ = sink.write_all(&frame).await;
                return;
            }
            None => {
                let _ = sink.write_all(&0u32.to_be_bytes()).await;
                return;
            }
        }
    }
}

/// The upload a pipe carries, in the frames the frontends write
/// ([`velarx_proto::build::MAX_CONTEXT_FRAME`]): no time limit as such, but
/// nothing for [`velarx_proto::build::CONTEXT_STALL`] gives it up, and a
/// pipe that ends before the end frame is an upload the client did not
/// finish (an error, not a shorter upload).  `what` names it in the errors.
pub(super) fn upload_frames(
    pipe: tokio::net::unix::pipe::Receiver,
    what: String,
) -> crate::api::ops::ByteStream {
    Box::pin(futures::stream::unfold(Some(pipe), move |pipe| {
        let what = what.clone();
        async move {
            let mut pipe = pipe?;
            match next_frame(&mut pipe, &what).await {
                Ok(Some(chunk)) => Some((Ok(chunk), Some(pipe))),
                Ok(None) => None,
                Err(e) => Some((Err(e), None)),
            }
        }
    }))
}

/// The next frame of an upload, none at the empty one.  A frame of the
/// length `FRAME_ABORT` is the frontend giving the upload up, with its
/// reason.
async fn next_frame(
    pipe: &mut tokio::net::unix::pipe::Receiver,
    what: &str,
) -> std::io::Result<Option<bytes::Bytes>> {
    use velarx_proto::build::{FRAME_ABORT, MAX_ABORT_REASON, MAX_CONTEXT_FRAME};
    let mut head = [0u8; 4];
    fill(pipe, &mut head, what).await?;
    let n = u32::from_be_bytes(head);
    if n == FRAME_ABORT {
        fill(pipe, &mut head, what).await?;
        let len = (u32::from_be_bytes(head) as usize).min(MAX_ABORT_REASON);
        let mut reason = vec![0u8; len];
        fill(pipe, &mut reason, what).await?;
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&reason).into_owned(),
        ));
    }
    let n = n as usize;
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_CONTEXT_FRAME {
        return Err(std::io::Error::other(format!(
            "a frame of {what} is {n} bytes"
        )));
    }
    let mut buf = bytes::BytesMut::zeroed(n);
    fill(pipe, &mut buf, what).await?;
    Ok(Some(buf.freeze()))
}

async fn fill(
    pipe: &mut tokio::net::unix::pipe::Receiver,
    buf: &mut [u8],
    what: &str,
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let stall = velarx_proto::build::CONTEXT_STALL;
    let mut done = 0;
    while done < buf.len() {
        let n = tokio::time::timeout(stall, pipe.read(&mut buf[done..]))
            .await
            .map_err(|_| {
                std::io::Error::other(format!(
                    "{what} stalled: nothing came for {} s",
                    stall.as_secs()
                ))
            })?
            .map_err(|e| std::io::Error::other(format!("read {what}: {e}")))?;
        if n == 0 {
            return Err(std::io::Error::other(format!(
                "{what} ended early: the upload was not finished"
            )));
        }
        done += n;
    }
    Ok(())
}

/// The most seconds the content of a pipe a call carries takes to arrive.
pub(super) const PIPE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The data of a secret from the sealed memory file of the call: its size
/// is checked before anything is read (no more than a secret is allocated),
/// and the data never goes into an error.
pub(super) fn secret_data(
    fds: Vec<OwnedFd>,
    at: u32,
) -> Result<zeroize::Zeroizing<Vec<u8>>, EngineError> {
    use velarx_wire::wire::SECRET_MAX_SIZE;
    let mut fds = Descriptors::new(fds);
    let file = std::fs::File::from(
        fds.take("the secret data", at)
            .map_err(EngineError::invalid)?,
    );
    fds.finish().map_err(EngineError::invalid)?;
    let size = file.metadata().map_or(0, |m| m.len());
    if size > SECRET_MAX_SIZE as u64 {
        return Err(api_error(
            ApiError::new(
                413,
                format!("the secret is larger than {SECRET_MAX_SIZE} bytes"),
            ),
            ErrorKind::Secret,
        ));
    }
    velarx_base::sealed::read_sealed_whole(&file, SECRET_MAX_SIZE as u64)
        .map(zeroize::Zeroizing::new)
        .map_err(|why| EngineError::invalid(format!("the secret data {why}")))
}

/// The reply that carries the JSON `bytes`: inline when small, else the
/// content of a pipe (the read end goes with the reply, the engine fills
/// the other end and closes it, so the reader sees the end of the
/// document).
pub(super) fn document_of_bytes(bytes: Vec<u8>) -> Result<(Document, Vec<OwnedFd>), EngineError> {
    let failed =
        |e: &dyn std::fmt::Display| EngineError::failed(format!("cannot encode the document: {e}"));
    if bytes.len() <= INLINE_MAX {
        let value = serde_json::from_slice(&bytes).map_err(|e| failed(&e))?;
        return Ok((
            Document {
                inline: Some(value),
                fd: None,
            },
            Vec::new(),
        ));
    }
    let (read, write) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(|e| failed(&e))?;
    let _ = rustix::pipe::fcntl_setpipe_size(&write, 1 << 20);
    fill_pipe(write, bytes).map_err(|e| failed(&e))?;
    Ok((
        Document {
            inline: None,
            fd: Some(0),
        },
        vec![read],
    ))
}

/// How long a client may stop reading a document from its pipe: the engine
/// holds the whole document in memory until it is written, so one that stops
/// reading would pin it for ever.  It is the time without progress, not the
/// time of the whole document: a slow reader that reads gets all of it.
pub(super) const DOCUMENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Write `bytes` to the pipe `write` from a task, and close it; when the
/// reader takes nothing for [`DOCUMENT_TIMEOUT`] the document is dropped (the
/// reader sees the pipe end before its length).
pub(super) fn fill_pipe(write: OwnedFd, bytes: Vec<u8>) -> io::Result<()> {
    fill_pipe_within(write, bytes, DOCUMENT_TIMEOUT)
}

pub(super) fn fill_pipe_within(
    write: OwnedFd,
    bytes: Vec<u8>,
    stall: std::time::Duration,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut sender = tokio::net::unix::pipe::Sender::from_owned_fd(write)?;
    tokio::spawn(async move {
        // (a reader that went away or does not read is not a failure of the
        // engine)
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            match tokio::time::timeout(stall, sender.write(rest)).await {
                Ok(Ok(n)) => rest = &rest[n..],
                Ok(Err(e)) => {
                    debug!("a document was not read to the end: {e}");
                    return;
                }
                Err(_) => {
                    debug!("a document was not read for {stall:?}: dropped");
                    return;
                }
            }
        }
    });
    Ok(())
}
