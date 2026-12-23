// SPDX-License-Identifier: Apache-2.0
//! The transport against a peer written by hand on the other end of the
//! trunk (the bytes of the Go implementation) and against itself.

use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use velarx_ttrpc::message::{Request, Response};
use velarx_ttrpc::{
    serve, Answer, BoxFuture, Call, CallError, Client, Code, Handler, Incoming, Mux, MuxError,
    OpenError, ServeError, Status, PLUGIN_CONN, RUNTIME_CONN,
};
use velarx_ttrpc_core as framing;

/// Answers `Echo` with what it got, `Grow` with it twice, `Slow` after an
/// hour, `Fail` with an error, anything else with `Unimplemented`.
struct Echo;

impl Handler for Echo {
    fn call(&self, call: Call) -> BoxFuture<'_, Answer> {
        Box::pin(async move {
            match call.method.as_str() {
                "Echo" => Ok(call.payload),
                "Slow" => {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    Ok(call.payload)
                }
                "Grow" => Ok(call.payload.repeat(2)),
                "Fail" => Err(Status::new(Code::FailedPrecondition, "no, because")),
                m => Err(Status::new(Code::Unimplemented, format!("no method {m}"))),
            }
        })
    }
}

fn pair() -> (Mux, Mux) {
    let (a, b) = tokio::io::duplex(1 << 16);
    (Mux::new(a), Mux::new(b))
}

/// What the trunk of a hand-made peer looks like.
struct Raw(DuplexStream);

impl Raw {
    async fn frame(&mut self, conn: u32, bytes: &[u8]) {
        self.0
            .write_all(&framing::encode_mux_head(conn, bytes.len()).unwrap())
            .await
            .unwrap();
        self.0.write_all(bytes).await.unwrap();
    }

    fn message(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = framing::encode_head(&framing::Header {
            len: payload.len() as u32,
            stream,
            kind,
            flags: 0,
        })
        .to_vec();
        v.extend_from_slice(payload);
        v
    }

    fn request(method: &str, payload: &[u8]) -> Vec<u8> {
        Request {
            service: "s".into(),
            method: method.into(),
            payload: payload.to_vec(),
            timeout_nano: 0,
            metadata: vec![],
        }
        .encode_to_vec()
    }

    async fn call(&mut self, conn: u32, stream: u32, method: &str, payload: &[u8]) {
        let m = Self::message(
            framing::KIND_REQUEST,
            stream,
            &Self::request(method, payload),
        );
        self.frame(conn, &m).await;
    }

    /// The next frame of the trunk.
    async fn read_frame(&mut self) -> (u32, Vec<u8>) {
        let mut head = [0u8; 8];
        self.0.read_exact(&mut head).await.unwrap();
        let framing::Mux::Ready { conn, len } = framing::mux_head(&head) else {
            panic!("a bad mux head");
        };
        let mut payload = vec![0; len];
        self.0.read_exact(&mut payload).await.unwrap();
        (conn, payload)
    }

    /// The next message of the connection `conn`, from however many frames.
    async fn read_message(&mut self, conn: u32) -> (framing::Header, Response) {
        let mut buf = Vec::new();
        loop {
            if let Some(h) = framing::head(&buf) {
                if buf.len() >= framing::HEADER_LEN + h.len as usize {
                    let r = Response::decode(&buf[framing::HEADER_LEN..]).unwrap();
                    return (h, r);
                }
            }
            let (c, p) = self.read_frame().await;
            assert_eq!(c, conn);
            buf.extend_from_slice(&p);
        }
    }
}

fn server_on_raw() -> (Raw, Mux) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let mux = Mux::new(b);
    let conn = mux.open(PLUGIN_CONN).unwrap();
    tokio::spawn(serve(conn, Arc::new(Echo)));
    (Raw(a), mux)
}

#[tokio::test]
async fn a_call_goes_both_ways_on_one_trunk() {
    let (runtime, plugin) = pair();
    // the runtime calls the plugin on 1 and serves the plugin on 2
    let to_plugin = Client::new(runtime.open(PLUGIN_CONN).unwrap());
    tokio::spawn(serve(runtime.open(RUNTIME_CONN).unwrap(), Arc::new(Echo)));
    let to_runtime = Client::new(plugin.open(RUNTIME_CONN).unwrap());
    tokio::spawn(serve(plugin.open(PLUGIN_CONN).unwrap(), Arc::new(Echo)));

    let req = Request {
        service: "a".into(),
        method: "b".into(),
        payload: vec![1, 2, 3],
        timeout_nano: 0,
        metadata: vec![],
    };
    for client in [&to_plugin, &to_runtime] {
        let got: Request = client.call("s", "Echo", &req, None).await.unwrap();
        assert_eq!(got, req);
    }
}

#[tokio::test]
async fn many_calls_at_once_each_get_their_own_answer() {
    let (a, b) = pair();
    let client = Client::new(a.open(1).unwrap());
    tokio::spawn(serve(b.open(1).unwrap(), Arc::new(Echo)));
    let mut tasks = Vec::new();
    for i in 0..300u32 {
        let c = client.clone();
        tasks.push(tokio::spawn(async move {
            let payload = i.to_be_bytes().repeat(1 + (i as usize % 50));
            let got = c
                .call_raw("s", "Echo", payload.clone(), None)
                .await
                .unwrap();
            assert_eq!(got, payload);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test]
async fn an_error_of_the_handler_reaches_the_caller() {
    let (a, b) = pair();
    let client = Client::new(a.open(1).unwrap());
    tokio::spawn(serve(b.open(1).unwrap(), Arc::new(Echo)));
    let e = client
        .call_raw("s", "Fail", vec![], None)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        CallError::Status(Status::new(Code::FailedPrecondition, "no, because"))
    );
    let e = client
        .call_raw("s", "Nope", vec![], None)
        .await
        .unwrap_err();
    assert!(matches!(e, CallError::Status(s) if s.code == Code::Unimplemented));
}

/// A server that does not answer: the call gives up, and the answer that
/// comes later is dropped, not given to the call that follows.
#[tokio::test(start_paused = true)]
async fn a_call_gives_up_at_its_timeout_and_a_late_answer_is_dropped() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let mux = Mux::new(b);
    let client = Client::new(mux.open(1).unwrap());
    let mut raw = Raw(a);
    let t = Duration::from_secs(2);
    let e = client
        .call_raw("s", "Echo", vec![], Some(t))
        .await
        .unwrap_err();
    assert_eq!(e, CallError::Timeout(t));
    let (_, first) = raw.read_frame().await;
    let h = framing::head(&first).unwrap();
    assert_eq!((h.kind, h.stream), (framing::KIND_REQUEST, 1));
    raw.read_frame().await;

    let next = tokio::spawn({
        let c = client.clone();
        async move { c.call_raw("s", "Echo", vec![2], None).await }
    });
    // the second call is 3; the late answer to 1 comes first
    raw.read_frame().await;
    raw.read_frame().await;
    let late = Response {
        status: None,
        payload: b"late".to_vec(),
    };
    raw.frame(
        1,
        &Raw::message(framing::KIND_RESPONSE, 1, &late.encode_to_vec()),
    )
    .await;
    let answer = Response {
        status: None,
        payload: b"fresh".to_vec(),
    };
    raw.frame(
        1,
        &Raw::message(framing::KIND_RESPONSE, 3, &answer.encode_to_vec()),
    )
    .await;
    assert_eq!(next.await.unwrap().unwrap(), b"fresh");
}

#[tokio::test(start_paused = true)]
async fn the_server_stops_a_call_at_the_timeout_the_request_carries() {
    let (mut raw, _mux) = server_on_raw();
    let req = Request {
        service: "s".into(),
        method: "Slow".into(),
        payload: vec![],
        timeout_nano: 1_000_000_000,
        metadata: vec![],
    };
    let m = Raw::message(framing::KIND_REQUEST, 1, &req.encode_to_vec());
    raw.frame(PLUGIN_CONN, &m).await;
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!((h.kind, h.stream), (framing::KIND_RESPONSE, 1));
    assert_eq!(r.status.unwrap().code, Code::DeadlineExceeded.as_i32());
}

#[tokio::test]
async fn a_message_is_written_as_a_head_frame_and_a_payload_frame() {
    let (mut raw, _mux) = server_on_raw();
    let big = vec![9u8; 100_000];
    raw.call(PLUGIN_CONN, 1, "Echo", &big).await;
    let (c, first) = raw.read_frame().await;
    assert_eq!((c, first.len()), (PLUGIN_CONN, framing::HEADER_LEN));
    let h = framing::head(&first).unwrap();
    assert_eq!((h.kind, h.stream), (framing::KIND_RESPONSE, 1));
    let (c, second) = raw.read_frame().await;
    assert_eq!((c, second.len()), (PLUGIN_CONN, h.len as usize));
    assert!(h.len as usize > 100_000);
    assert_eq!(Response::decode(&second[..]).unwrap().payload, big);
}

#[tokio::test]
async fn a_message_cut_in_single_bytes_and_two_in_one_frame_are_read() {
    let (mut raw, _mux) = server_on_raw();
    let m = Raw::message(framing::KIND_REQUEST, 1, &Raw::request("Echo", b"cut"));
    for b in &m {
        raw.frame(PLUGIN_CONN, &[*b]).await;
    }
    let (_, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(r.payload, b"cut");
    let mut two = Raw::message(framing::KIND_REQUEST, 3, &Raw::request("Echo", b"one"));
    two.extend(Raw::message(
        framing::KIND_REQUEST,
        5,
        &Raw::request("Echo", b"two"),
    ));
    raw.frame(PLUGIN_CONN, &two).await;
    let mut got = Vec::new();
    for _ in 0..2 {
        let (h, r) = raw.read_message(PLUGIN_CONN).await;
        got.push((h.stream, r.payload));
    }
    got.sort();
    assert_eq!(got, vec![(3, b"one".to_vec()), (5, b"two".to_vec())]);
}

#[tokio::test]
async fn a_request_over_the_limit_is_answered_and_not_kept() {
    let (mut raw, _mux) = server_on_raw();
    let over = framing::MAX_MESSAGE + 1;
    let head = framing::encode_head(&framing::Header {
        len: over as u32,
        stream: 1,
        kind: framing::KIND_REQUEST,
        flags: 0,
    });
    raw.frame(PLUGIN_CONN, &head).await;
    // the answer comes before the payload does
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(h.stream, 1);
    assert_eq!(r.status.unwrap().code, Code::ResourceExhausted.as_i32());
    let zeros = vec![0u8; 1 << 20];
    let mut sent = 0;
    while sent < over {
        let n = zeros.len().min(over - sent);
        raw.frame(PLUGIN_CONN, &zeros[..n]).await;
        sent += n;
    }
    // the next call is read where the payload ended
    raw.call(PLUGIN_CONN, 3, "Echo", b"after").await;
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!((h.stream, r.payload.as_slice()), (3, &b"after"[..]));
}

#[tokio::test(start_paused = true)]
async fn a_request_that_is_over_the_limit_is_not_sent() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let _mux = Mux::new(b);
    let mut raw = Raw(a);
    let client = Client::new(_mux.open(1).unwrap());
    let e = client
        .call_raw("s", "Echo", vec![0; framing::MAX_MESSAGE], None)
        .await
        .unwrap_err();
    assert!(matches!(e, CallError::TooLarge { len } if len > framing::MAX_MESSAGE));
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(1), raw.0.read(&mut byte)).await;
    assert!(read.is_err(), "bytes were sent");
}

#[tokio::test]
async fn the_largest_message_goes_through() {
    let (a, b) = pair();
    let client = Client::new(a.open(1).unwrap());
    tokio::spawn(serve(b.open(1).unwrap(), Arc::new(Echo)));
    // the response adds its head fields: stay under by a margin
    let payload = vec![5u8; framing::MAX_MESSAGE - 100];
    let got = client
        .call_raw("s", "Echo", payload.clone(), None)
        .await
        .unwrap();
    assert_eq!(got.len(), payload.len());
}

#[tokio::test]
async fn an_answer_over_the_limit_is_an_error_not_a_dead_trunk() {
    let (a, b) = pair();
    let client = Client::new(a.open(1).unwrap());
    tokio::spawn(serve(b.open(1).unwrap(), Arc::new(Echo)));
    let payload = vec![5u8; framing::MAX_MESSAGE * 3 / 4];
    let e = client
        .call_raw("s", "Grow", payload, None)
        .await
        .unwrap_err();
    assert!(matches!(e, CallError::Status(s) if s.code == Code::ResourceExhausted));
    assert_eq!(
        client.call_raw("s", "Echo", vec![1], None).await.unwrap(),
        vec![1]
    );
}

#[tokio::test]
async fn a_request_with_a_stream_flag_or_a_bad_body_is_refused_and_the_next_works() {
    let (mut raw, _mux) = server_on_raw();
    let mut m = Raw::message(framing::KIND_REQUEST, 1, &Raw::request("Echo", b""));
    m[9] = 2;
    raw.frame(PLUGIN_CONN, &m).await;
    let (_, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(r.status.unwrap().code, Code::Unimplemented.as_i32());
    let m = Raw::message(framing::KIND_REQUEST, 3, &[0xff, 0xff, 0xff]);
    raw.frame(PLUGIN_CONN, &m).await;
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(h.stream, 3);
    assert_eq!(r.status.unwrap().code, Code::InvalidArgument.as_i32());
    raw.call(PLUGIN_CONN, 5, "Echo", b"ok").await;
    let (_, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(r.payload, b"ok");
}

#[tokio::test]
async fn a_message_that_is_no_request_is_ignored() {
    let (mut raw, _mux) = server_on_raw();
    let m = Raw::message(framing::KIND_DATA, 1, b"x");
    raw.frame(PLUGIN_CONN, &m).await;
    let m = Raw::message(framing::KIND_RESPONSE, 1, b"");
    raw.frame(PLUGIN_CONN, &m).await;
    raw.call(PLUGIN_CONN, 1, "Echo", b"ok").await;
    let (_, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(r.payload, b"ok");
}

#[tokio::test(start_paused = true)]
async fn a_call_with_an_even_id_or_a_running_id_ends_the_connection() {
    for (first, second) in [(1u32, 1u32), (2, 2)] {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut raw = Raw(a);
        let mux = Mux::new(b);
        let server = tokio::spawn(serve(mux.open(1).unwrap(), Arc::new(Echo)));
        raw.call(1, first, "Slow", b"").await;
        raw.call(1, second, "Slow", b"").await;
        let e = server.await.unwrap();
        assert!(
            matches!(e, ServeError::Protocol(_)),
            "{first} {second}: {e:?}"
        );
    }
}

#[tokio::test]
async fn frames_of_nobody_are_dropped() {
    let (mut raw, _mux) = server_on_raw();
    raw.frame(0, b"reserved").await;
    raw.frame(77, b"nobody has it").await;
    raw.call(PLUGIN_CONN, 1, "Echo", b"ok").await;
    let (_, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(r.payload, b"ok");
}

/// A peer that writes at once: its call is in the socket before the mux is
/// made, and another thread may read the trunk as soon as it starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_is_in_the_socket_before_the_mux_is_not_lost() {
    for round in 0..2000 {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut raw = Raw(a);
        raw.call(RUNTIME_CONN, 1, "Echo", b"first").await;
        let (_mux, [mut runtime, _plugin]) =
            Mux::with_conns(b, [RUNTIME_CONN, PLUGIN_CONN]).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), runtime.reader.recv()).await;
        assert!(
            matches!(got, Ok(Ok(Incoming::Message { .. }))),
            "{round}: {got:?}"
        );
    }
}

#[tokio::test]
async fn a_connection_is_opened_once_and_not_as_zero() {
    let (a, _b) = pair();
    let _c = a.open(1).unwrap();
    assert!(matches!(a.open(1), Err(OpenError::InUse(1))));
    assert!(matches!(a.open(0), Err(OpenError::Reserved)));
    a.close();
    assert!(matches!(
        a.open(5),
        Err(OpenError::Closed(MuxError::Closed))
    ));
}

#[tokio::test]
async fn a_trunk_that_ends_fails_the_calls_that_wait() {
    let (a, b) = pair();
    let client = Client::new(a.open(1).unwrap());
    let _server = b.open(1).unwrap();
    let c2 = client.clone();
    let waiting = tokio::spawn(async move { c2.call_raw("s", "Echo", vec![], None).await });
    tokio::task::yield_now().await;
    b.close();
    let e = waiting.await.unwrap().unwrap_err();
    assert!(matches!(e, CallError::Closed(_)), "{e:?}");
    assert_eq!(a.ended().await, MuxError::Closed);
    let e = client
        .call_raw("s", "Echo", vec![], None)
        .await
        .unwrap_err();
    assert!(matches!(e, CallError::Closed(_)), "{e:?}");
}

#[tokio::test]
async fn a_frame_over_the_limit_ends_the_trunk() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let mux = Mux::new(b);
    let _c = mux.open(1).unwrap();
    let mut raw = Raw(a);
    let mut head = [0u8; 8];
    head[3] = 1;
    head[4..].copy_from_slice(&(framing::MAX_MUX_PAYLOAD as u32 + 1).to_be_bytes());
    raw.0.write_all(&head).await.unwrap();
    assert_eq!(
        mux.ended().await,
        MuxError::TooLarge(framing::MAX_MUX_PAYLOAD + 1)
    );
}

#[tokio::test]
async fn a_connection_that_does_not_read_ends_the_trunk() {
    let (a, b) = tokio::io::duplex(1 << 20);
    let mux = Mux::new(b);
    let _never_read = mux.open(1).unwrap();
    let mut raw = Raw(a);
    // (the writes fail once the trunk has ended)
    let frame = framing::encode_mux_head(1, 1).unwrap();
    for _ in 0..200 {
        let _ = raw.0.write_all(&frame).await;
        let _ = raw.0.write_all(b"x").await;
    }
    assert_eq!(mux.ended().await, MuxError::QueueFull(1));
}

#[tokio::test]
async fn a_trunk_that_the_peer_closes_ends_closed() {
    let (a, b) = tokio::io::duplex(1 << 10);
    let mux = Mux::new(b);
    drop(a);
    assert_eq!(mux.ended().await, MuxError::Closed);
}

#[tokio::test]
async fn a_dropped_connection_does_not_end_the_trunk() {
    let (mut raw, mux) = server_on_raw();
    drop(mux.open(7));
    for _ in 0..200 {
        raw.frame(7, b"x").await;
    }
    raw.call(PLUGIN_CONN, 1, "Echo", b"ok").await;
    let (_, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(r.payload, b"ok");
}

/// Large requests that wait are limited by their bytes too: 16 of
/// nearly 4 MiB, and the next large one is refused, a small one is not.
#[tokio::test(start_paused = true)]
async fn large_calls_that_wait_are_refused_at_a_limit_of_bytes() {
    let (mut raw, _mux) = server_on_raw();
    let big = vec![7u8; 4_000_000];
    for i in 0..16u32 {
        raw.call(PLUGIN_CONN, 2 * i + 1, "Slow", &big).await;
    }
    raw.call(PLUGIN_CONN, 33, "Echo", &big).await;
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(h.stream, 33);
    assert_eq!(r.status.unwrap().code, Code::ResourceExhausted.as_i32());
    raw.call(PLUGIN_CONN, 35, "Echo", b"small").await;
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(h.stream, 35);
    assert_eq!(r.payload, b"small");
}

#[tokio::test(start_paused = true)]
async fn a_client_that_does_not_wait_for_its_answers_is_refused_at_a_limit() {
    use velarx_ttrpc::server::MAX_IN_FLIGHT;
    let (mut raw, _mux) = server_on_raw();
    for i in 0..MAX_IN_FLIGHT as u32 {
        raw.call(PLUGIN_CONN, 2 * i + 1, "Slow", b"").await;
    }
    let next = 2 * MAX_IN_FLIGHT as u32 + 1;
    raw.call(PLUGIN_CONN, next, "Echo", b"over").await;
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert_eq!(h.stream, next);
    assert_eq!(r.status.unwrap().code, Code::ResourceExhausted.as_i32());
    // the others are still running: a call that finishes frees a place
    tokio::time::sleep(Duration::from_secs(3601)).await;
    let (h, r) = raw.read_message(PLUGIN_CONN).await;
    assert!(r.status.is_none(), "{h:?}");
    raw.call(PLUGIN_CONN, next + 2, "Echo", b"again").await;
    loop {
        let (h, r) = raw.read_message(PLUGIN_CONN).await;
        if h.stream == next + 2 {
            assert_eq!(r.payload, b"again");
            break;
        }
    }
}
