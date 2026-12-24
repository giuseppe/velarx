// SPDX-License-Identifier: Apache-2.0
//! The upload of a build (its context, a named one) from a pipe of the
//! frontend, in frames.

use super::{FrontError, FrontResult};

/// The context from a pipe, in the frames the frontend writes
/// ([`velarx_proto::build::MAX_CONTEXT_FRAME`]): the upload as such has
/// no time limit (a client sends as it can), but nothing for
/// [`velarx_proto::build::CONTEXT_STALL`] gives it up
/// ([`FrontError::Stalled`]), and a pipe that ends before the end frame is
/// an upload the client did not finish ([`FrontError::Invalid`]): a tar cut
/// between two entries would build from fewer files.
pub struct PipeSource(pub Option<tokio::net::unix::pipe::Receiver>);

impl PipeSource {
    /// The upload as the bytes an operation reads (`what` names it in the
    /// errors): an error ends it.
    pub fn into_stream(self, what: String) -> crate::services::ByteStream {
        Box::pin(futures::stream::unfold(Some((self, what)), |state| async {
            let (mut source, what) = state?;
            match source
                .next_of(velarx_proto::build::CONTEXT_STALL, &what)
                .await
            {
                Ok(Some(chunk)) => Some((Ok(chunk), Some((source, what)))),
                Ok(None) => None,
                Err(e) => Some((Err(std::io::Error::other(e.to_string())), None)),
            }
        }))
    }

    async fn fill(
        pipe: &mut tokio::net::unix::pipe::Receiver,
        buf: &mut [u8],
        stall: std::time::Duration,
        what: &str,
    ) -> FrontResult<()> {
        use tokio::io::AsyncReadExt;
        let mut done = 0;
        while done < buf.len() {
            let n = tokio::time::timeout(stall, pipe.read(&mut buf[done..]))
                .await
                .map_err(|_| {
                    FrontError::Stalled(format!(
                        "{what} stalled: nothing came for {} s",
                        stall.as_secs()
                    ))
                })?
                .map_err(|e| FrontError::invalid(format!("read {what}: {e}")))?;
            if n == 0 {
                return Err(FrontError::invalid(format!(
                    "{what} ended early: the upload was not finished"
                )));
            }
            done += n;
        }
        Ok(())
    }

    async fn next_within(
        &mut self,
        stall: std::time::Duration,
    ) -> FrontResult<Option<bytes::Bytes>> {
        self.next_of(stall, "the build context").await
    }

    async fn next_of(
        &mut self,
        stall: std::time::Duration,
        what: &str,
    ) -> FrontResult<Option<bytes::Bytes>> {
        let chunk = self.frame(stall, what).await?;
        if chunk.is_none() {
            self.0 = None;
        }
        Ok(chunk)
    }

    /// The next frame, none at the empty one.  A frame of the length
    /// `u32::MAX` is the frontend giving the upload up, with its reason.
    async fn frame(
        &mut self,
        stall: std::time::Duration,
        what: &str,
    ) -> FrontResult<Option<bytes::Bytes>> {
        let Some(pipe) = self.0.as_mut() else {
            return Ok(None);
        };
        let mut head = [0u8; 4];
        Self::fill(pipe, &mut head, stall, what).await?;
        let n = u32::from_be_bytes(head);
        if n == velarx_proto::build::FRAME_ABORT {
            Self::fill(pipe, &mut head, stall, what).await?;
            let len =
                (u32::from_be_bytes(head) as usize).min(velarx_proto::build::MAX_ABORT_REASON);
            let mut reason = vec![0u8; len];
            Self::fill(pipe, &mut reason, stall, what).await?;
            self.0 = None;
            return Err(FrontError::invalid(
                String::from_utf8_lossy(&reason).into_owned(),
            ));
        }
        let n = n as usize;
        if n == 0 {
            return Ok(None);
        }
        if n > velarx_proto::build::MAX_CONTEXT_FRAME {
            return Err(FrontError::invalid(format!(
                "a frame of {what} is {n} bytes"
            )));
        }
        let mut buf = bytes::BytesMut::zeroed(n);
        Self::fill(pipe, &mut buf, stall, what).await?;
        Ok(Some(buf.freeze()))
    }

    /// The name of the next section of an upload of sections, none at its
    /// end; the content of the section is [`Self::next_in_section`].
    pub async fn next_section(&mut self) -> FrontResult<Option<String>> {
        let name = self
            .frame(velarx_proto::build::CONTEXT_STALL, "the build context")
            .await?;
        match name {
            Some(n) => Ok(Some(String::from_utf8_lossy(&n).into_owned())),
            None => {
                self.0 = None;
                Ok(None)
            }
        }
    }

    /// The next piece of the tar, none at its end.
    pub async fn next(&mut self) -> FrontResult<Option<bytes::Bytes>> {
        self.next_within(velarx_proto::build::CONTEXT_STALL).await
    }

    /// The next piece of the section, none at its end.
    pub async fn next_in_section(&mut self) -> FrontResult<Option<bytes::Bytes>> {
        self.frame(velarx_proto::build::CONTEXT_STALL, "the build context")
            .await
    }
}

#[cfg(test)]
mod pipe_source_tests {
    use super::{FrontError, PipeSource};
    use std::io::Write;
    use std::time::Duration;

    fn source(bytes: &[u8], keep_open: bool) -> (PipeSource, Option<std::fs::File>) {
        let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let mut w = std::fs::File::from(write);
        w.write_all(bytes).unwrap();
        let r = tokio::net::unix::pipe::Receiver::from_owned_fd(read).unwrap();
        (PipeSource(Some(r)), keep_open.then_some(w))
    }

    fn frame(data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(data);
        v
    }

    const LONG: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn the_frames_are_the_context_up_to_the_end_frame() {
        let mut bytes = frame(b"abc");
        bytes.extend(frame(b"de"));
        bytes.extend(frame(b""));
        let (mut s, _) = source(&bytes, false);
        let mut got = Vec::new();
        while let Some(c) = s.next_within(LONG).await.unwrap() {
            got.extend_from_slice(&c);
        }
        assert_eq!(got, b"abcde");
        assert!(s.next_within(LONG).await.unwrap().is_none());
    }

    /// A tar cut between two entries is a valid tar: the missing end
    /// frame is what says the upload was not finished.
    #[tokio::test]
    async fn a_pipe_that_ends_before_the_end_frame_is_an_error() {
        for bytes in [frame(b"abc"), frame(b"abc")[..5].to_vec(), vec![0, 0]] {
            let (mut s, _) = source(&bytes, false);
            let mut r = s.next_within(LONG).await;
            while let Ok(Some(_)) = r {
                r = s.next_within(LONG).await;
            }
            let e = r.unwrap_err();
            assert!(matches!(e, FrontError::Invalid(_)), "{bytes:?}");
        }
    }

    #[tokio::test]
    async fn a_stalled_upload_is_given_up_and_a_huge_frame_refused() {
        let (mut s, _w) = source(&frame(b"x")[..3], true);
        let e = s.next_within(Duration::from_millis(50)).await.unwrap_err();
        assert!(matches!(e, FrontError::Stalled(_)), "{e}");
        let huge = ((velarx_proto::build::MAX_CONTEXT_FRAME + 1) as u32).to_be_bytes();
        let (mut s, _w) = source(&huge, true);
        assert!(matches!(
            s.next_within(LONG).await.unwrap_err(),
            FrontError::Invalid(_)
        ));
    }
}
