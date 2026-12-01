// SPDX-License-Identifier: Apache-2.0
//! The parsers of what a plugin sends, each behind a function of a byte
//! slice, for the fuzz targets of `fuzz/` and the replay of their corpora
//! (`tests/fuzz_corpus.rs`).  Like `velarx::fuzzing`: a function never
//! panics, and never waits for what the bytes do not say.

use std::sync::Arc;

use prost::Message;
use velarx_ttrpc_core as framing;

use crate::message::{Request, Response};
use crate::{serve, Answer, BoxFuture, Call, Client, Handler, Mux};

/// The names of the targets, as `fuzz/fuzz_targets/NAME.rs` and the
/// directories of `fuzz/corpus/` name them.
pub const TARGETS: &[&str] = &["ttrpc_frame", "ttrpc_trunk"];

/// Run the target `name` on `data`; false for a name that is no target.
pub fn run(name: &str, data: &[u8]) -> bool {
    match name {
        "ttrpc_frame" => frame(data),
        "ttrpc_trunk" => trunk(data),
        _ => return false,
    }
    true
}

/// The two heads of `velarx-ttrpc-core` on any bytes: what is read is
/// within the limits and is written back to the bytes it was read from,
/// and what is not all there is not read.
pub fn frame(data: &[u8]) {
    match framing::mux_head(data) {
        framing::Mux::Need => assert!(data.len() < framing::MUX_HEADER_LEN),
        framing::Mux::TooLarge => {
            assert!(data.len() >= framing::MUX_HEADER_LEN);
            assert!(framing::encode_mux_head(0, data.len()).is_some());
        }
        framing::Mux::Ready { conn, len } => {
            assert!(len <= framing::MAX_MUX_PAYLOAD);
            let head = framing::encode_mux_head(conn, len).expect("a head that was read");
            assert_eq!(head[..], data[..framing::MUX_HEADER_LEN]);
        }
    }
    match framing::head(data) {
        None => assert!(data.len() < framing::HEADER_LEN),
        Some(h) => {
            assert_eq!(framing::encode_head(&h)[..], data[..framing::HEADER_LEN]);
            assert_eq!(h.is_oversize(), h.len as usize > framing::MAX_MESSAGE);
        }
    }
}

struct Echo;

impl Handler for Echo {
    fn call(&self, call: Call) -> BoxFuture<'_, Answer> {
        Box::pin(async move { Ok(call.payload) })
    }
}

/// Bytes as the other end of a trunk writes them, and then closes it: the
/// connection 1 is served, on the connection 2 a call is made.  The
/// trunk ends and every task with it.
pub fn trunk(data: &[u8]) {
    use tokio::io::AsyncWriteExt;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    rt.block_on(async {
        let (mut raw, ours) = tokio::io::duplex(1 << 16);
        let mux = Mux::new(ours);
        let served = mux.open(1).expect("a fresh connection");
        let client = Client::new(mux.open(2).expect("a fresh connection"));
        tokio::spawn(serve(served, Arc::new(Echo)));
        tokio::spawn(async move {
            let _ = client.call_raw("s", "m", vec![1], None).await;
        });
        let _ = raw.write_all(data).await;
        let _ = raw.shutdown().await;
        mux.ended().await;
    });
}

/// A trunk that carries the call of a client: what the fuzz seeds are made
/// of.
pub fn seed_trunk(method: &str, payload: &[u8]) -> Vec<u8> {
    let request = Request {
        service: "s".into(),
        method: method.into(),
        payload: payload.to_vec(),
        timeout_nano: 0,
        metadata: vec![],
    }
    .encode_to_vec();
    let head = framing::encode_head(&framing::Header {
        len: request.len() as u32,
        stream: 1,
        kind: framing::KIND_REQUEST,
        flags: 0,
    });
    let mut out = Vec::new();
    out.extend(framing::encode_mux_head(1, head.len()).expect("small"));
    out.extend(head);
    out.extend(framing::encode_mux_head(1, request.len()).expect("small"));
    out.extend(request);
    out
}

/// A trunk that carries the answer to the first call of the client.
pub fn seed_answer(payload: &[u8]) -> Vec<u8> {
    let response = Response {
        status: None,
        payload: payload.to_vec(),
    }
    .encode_to_vec();
    let head = framing::encode_head(&framing::Header {
        len: response.len() as u32,
        stream: 1,
        kind: framing::KIND_RESPONSE,
        flags: 0,
    });
    let mut out = Vec::new();
    out.extend(framing::encode_mux_head(2, head.len() + response.len()).expect("small"));
    out.extend(head);
    out.extend(response);
    out
}
