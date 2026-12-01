// SPDX-License-Identifier: Apache-2.0
//! The parsers of what a client of the streaming server sends, each behind a
//! function of a byte slice, for the fuzz targets of `fuzz/` and the replay of
//! their corpora (`tests/cri/fuzz_corpus.rs`).  Like `velarx::fuzzing`: a
//! function never panics.

use crate::spdy::{self, Decoder, Handle};
use crate::stream;
use tokio::sync::mpsc;

/// The names of the targets, as `fuzz/fuzz_targets/NAME.rs` and the
/// directories of `fuzz/corpus/` name them.
pub const TARGETS: [&str; 3] = ["cri_websocket", "cri_spdy", "cri_spdy_headers"];

/// Run the target `name` on `data`; false for a name that is no target.
pub fn run(name: &str, data: &[u8]) -> bool {
    match name {
        "cri_websocket" => websocket(data),
        "cri_spdy" => spdy_frames(data),
        "cri_spdy_headers" => spdy_headers(data),
        _ => return false,
    }
    true
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
        .block_on(f)
}

/// The bytes of a WebSocket client: the frames one by one, then as the
/// messages of the stream (pieces of 7 bytes, as a slow connection brings
/// them).  A frame that is read is taken as a whole, never more than the
/// bytes there are, and is encoded again to the same frame.
pub fn websocket(data: &[u8]) {
    let mut at = 0;
    while let Ok(Some((frame, used))) = stream::parse_frame(&data[at..]) {
        assert!(0 < used && used <= data.len() - at);
        at += used;
        let again = stream::encode_frame(frame.opcode, &frame.payload);
        assert_eq!(
            stream::parse_frame(&again),
            Ok(Some((stream::Frame { fin: true, ..frame }, again.len())))
        );
    }
    block_on(async {
        let (tx, rx) = mpsc::channel(1);
        let (pong, pongs) = mpsc::channel(1);
        tokio::join!(
            stream::read_messages(slow(data), tx, pong),
            drain(rx),
            drain(pongs)
        );
    });
}

/// What a channel gets, until its senders are gone.
async fn drain<T>(mut rx: mpsc::Receiver<T>) {
    while rx.recv().await.is_some() {}
}

/// `data` read in pieces of 7 bytes.
fn slow(data: &[u8]) -> impl tokio::io::AsyncRead + Unpin + '_ {
    struct Slow<'a>(&'a [u8]);
    impl tokio::io::AsyncRead for Slow<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let n = self.0.len().min(7).min(buf.remaining());
            buf.put_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }
    Slow(data)
}

/// The frames of a SPDY/3.1 client, as the reader of the server takes them:
/// the streams it opens, their data, the pings it gets answered.
pub fn spdy_frames(data: &[u8]) {
    block_on(async {
        let (events, rx) = mpsc::channel(1);
        let (tx, out) = mpsc::channel(1);
        tokio::join!(
            spdy::reader(slow(data), events, Handle { tx }),
            drain(rx),
            drain(out)
        );
    });
}

/// The header blocks of a SPDY/3.1 client: one zlib stream, with the
/// dictionary of SPDY/3, the blocks of the input one after the other, each
/// as long as the byte before it says.
pub fn spdy_headers(data: &[u8]) {
    let mut dec = Decoder::new();
    let mut rest = data;
    while let Some((&n, tail)) = rest.split_first() {
        let (block, tail) = tail.split_at(usize::from(n).min(tail.len()));
        if dec.block(block).is_err() {
            return;
        }
        rest = tail;
    }
}
