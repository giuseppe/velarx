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
pub const TARGETS: [&str; 4] = [
    "cri_websocket",
    "cri_spdy",
    "cri_spdy_headers",
    "nri_message",
];

/// Run the target `name` on `data`; false for a name that is no target.
pub fn run(name: &str, data: &[u8]) -> bool {
    match name {
        "cri_websocket" => websocket(data),
        "cri_spdy" => spdy_frames(data),
        "cri_spdy_headers" => spdy_headers(data),
        "nri_message" => nri_message(data),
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

/// What a plugin of NRI sends, as bytes of the message the first byte
/// names (modulo the number of messages): decoded, converted to the model
/// of `velarx-nri-core`, merged as the answer of a plugin, and converted
/// back to what a validator is shown, which is the same adjustment.
pub fn nri_message(data: &[u8]) {
    use crate::nri::convert;
    use prost::Message;
    use velarx_nri_core::{Merged, Updates};
    use velarx_nri_proto as p;
    let Some((&which, bytes)) = data.split_first() else {
        return;
    };
    let mut updates = Updates::new(Some("c0"));
    let mut merged = Merged::new();
    match which % 8 {
        0 => {
            // (the count of the entries, which walks the wire format before
            // anything is decoded, never panics, and a message that has
            // more than the most is not one the engine would take)
            let crowded = crate::nri::adaptation::crowded::<p::CreateContainerResponse>(bytes);
            if let (false, Ok(m)) = (crowded, p::CreateContainerResponse::decode(bytes)) {
                let adj = convert::adjustment(m.adjust.as_ref());
                assert_eq!(
                    convert::adjustment(Some(&convert::adjustment_to(&adj))),
                    adj
                );
                let _ = merged.merge("10-fuzz", &adj);
                let _ = updates.merge("10-fuzz", &convert::updates(&m.update));
                let _ = merged.adjustment();
                let _ = merged.owners();
            }
        }
        1 => {
            if let Ok(m) = p::UpdateContainerResponse::decode(bytes) {
                let _ = updates.merge("10-fuzz", &convert::updates(&m.update));
            }
        }
        2 => {
            if let Ok(m) = p::StopContainerResponse::decode(bytes) {
                let _ = updates.merge("10-fuzz", &convert::updates(&m.update));
            }
        }
        3 => {
            if let Ok(m) = p::SynchronizeResponse::decode(bytes) {
                let list = convert::updates(&m.update);
                for u in &list {
                    assert_eq!(convert::update(&convert::update_to(u)), *u);
                }
                let _ = Updates::new(None).merge("10-fuzz", &list);
            }
        }
        4 => {
            if let Ok(m) = p::UpdateContainersRequest::decode(bytes) {
                let _ = Updates::new(None).merge("10-fuzz", &convert::updates(&m.update));
            }
        }
        5 => {
            if let Ok(m) = p::ConfigureResponse::decode(bytes) {
                let _ = (m.events, m.failure_policy);
            }
        }
        6 => {
            let _ = p::RegisterPluginRequest::decode(bytes);
            let _ = p::ValidateContainerAdjustmentResponse::decode(bytes);
        }
        _ => {
            if let Ok(r) = p::LinuxResources::decode(bytes) {
                let m = convert::resources(&r);
                assert_eq!(convert::resources(&convert::resources_to(&m)), m);
            }
        }
    }
}
