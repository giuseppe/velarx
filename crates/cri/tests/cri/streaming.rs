// SPDX-License-Identifier: Apache-2.0
//! The WebSocket exec stream, over an in-memory connection.

use crate::mock::Mock;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use velarx_cri::engine::{Engine, ExecSpec, ExecStream, StreamOf};
use velarx_cri::stream::{encode_frame, parse_frame, run_exec, run_exec_wire, Channels, Wire};

fn masked(payload: &[u8]) -> Vec<u8> {
    let key = [9u8, 8, 7, 6];
    let mut out = vec![0x82];
    match u16::try_from(payload.len()) {
        Ok(n) if n < 126 => out.push(0x80 | n as u8),
        Ok(n) => {
            out.push(0x80 | 126);
            out.extend_from_slice(&n.to_be_bytes());
        }
        Err(_) => panic!("a message of a test is less than 64 KiB"),
    }
    out.extend_from_slice(&key);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    out
}

/// The binary messages the server sends until it closes.
async fn collect(mut rd: impl AsyncReadExt + Unpin) -> Vec<Vec<u8>> {
    let mut buf = Vec::new();
    let mut msgs = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        while let Some((f, used)) = parse_frame(&buf).unwrap() {
            buf.drain(..used);
            if f.opcode == 0x8 {
                return msgs;
            }
            msgs.push(f.payload);
        }
        match rd.read(&mut chunk).await {
            Ok(0) | Err(_) => return msgs,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

#[tokio::test]
async fn exec_echo_and_status() {
    let (mock, cri) = Mock::cri();
    drop(cri);
    mock.st
        .lock()
        .unwrap()
        .containers
        .push(velarx_proto::workload::ContainerRecord {
            id: "c".into(),
            ..Default::default()
        });
    mock.st.lock().unwrap().exec_exit = 3;
    let es = mock
        .exec_open(
            "c",
            &ExecSpec {
                cmd: vec!["cat".into()],
                stdin: true,
                stdout: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (server, mut client) = tokio::io::duplex(8192);
    let task = tokio::spawn(run_exec(
        mock.clone(),
        server,
        es,
        Channels {
            stdin: true,
            stdout: true,
            stderr: false,
            input_ends: false,
        },
        true,
    ));
    // stdin data, a resize, then the close of stdin
    client.write_all(&masked(b"\x00hello")).await.unwrap();
    client
        .write_all(&masked(b"\x04{\"Width\":80,\"Height\":24}"))
        .await
        .unwrap();
    client.write_all(&masked(b"\xff\x00")).await.unwrap();
    let (rd, _wr) = tokio::io::split(client);
    // the mock echoes stdin as output and ends when its stdin is closed
    let msgs = tokio::time::timeout(std::time::Duration::from_secs(10), collect(rd))
        .await
        .unwrap();
    task.await.unwrap();
    assert!(
        msgs.contains(&vec![1, b'h', b'e', b'l', b'l', b'o']),
        "{msgs:?}"
    );
    let status = msgs
        .iter()
        .find(|m| m[0] == 3 && m.len() > 1)
        .expect("a status");
    let text = String::from_utf8_lossy(&status[1..]);
    assert!(
        text.contains("NonZeroExitCode") && text.contains("\"message\":\"3\""),
        "{text}"
    );
    let resizes: Vec<_> = mock.calls();
    assert_eq!(resizes, ["resize 80x24"], "the exec's terminal, no other");
}

/// A size that cannot be applied does not end the session, and is not
/// dropped without a word: the log says why.
#[tokio::test]
async fn a_resize_that_fails_is_logged_and_the_session_goes_on() {
    let log = velarx_wire::logcapture::capture(tracing::Level::WARN);
    let (mock, cri) = Mock::cri();
    drop(cri);
    {
        let mut s = mock.st.lock().unwrap();
        s.containers.push(velarx_proto::workload::ContainerRecord {
            id: "c".into(),
            ..Default::default()
        });
        s.resize_fails = Some(crate::mock::Fail::Unavailable);
    }
    let es = mock
        .exec_open(
            "c",
            &ExecSpec {
                cmd: vec!["cat".into()],
                stdin: true,
                stdout: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (server, mut client) = tokio::io::duplex(8192);
    let task = tokio::spawn(run_exec(
        mock.clone(),
        server,
        es,
        Channels {
            stdin: true,
            stdout: true,
            stderr: false,
            input_ends: false,
        },
        true,
    ));
    client.write_all(&masked(b"\x00hi")).await.unwrap();
    client
        .write_all(&masked(b"\x04{\"Width\":80,\"Height\":24}"))
        .await
        .unwrap();
    client.write_all(&masked(b"\x04not a size")).await.unwrap();
    client.write_all(&masked(b"\xff\x00")).await.unwrap();
    let (rd, _wr) = tokio::io::split(client);
    let msgs = tokio::time::timeout(std::time::Duration::from_secs(10), collect(rd))
        .await
        .unwrap();
    task.await.unwrap();
    assert!(msgs.contains(&vec![1, b'h', b'i']), "{msgs:?}");
    let text = log.text();
    assert!(
        text.contains("cannot resize the terminal") && text.contains("engine is gone"),
        "{text}"
    );
    assert!(text.contains("terminal size"), "{text}");
}

/// A client that sends much more input than the pipes hold while it reads
/// the output: the command (the mock: a `cat` behind buffers of 4 KiB) takes
/// its input only as its output is read, so the output goes on while the
/// input waits, and every byte comes back once, in order.
#[tokio::test]
async fn a_large_input_and_its_output_go_together() {
    let (mock, cri) = Mock::cri();
    drop(cri);
    mock.st
        .lock()
        .unwrap()
        .containers
        .push(velarx_proto::workload::ContainerRecord {
            id: "c".into(),
            ..Default::default()
        });
    let spec = ExecSpec {
        cmd: vec!["cat".into()],
        stdin: true,
        stdout: true,
        ..Default::default()
    };
    let es = mock.exec_open("c", &spec).await.unwrap();
    let (server, client) = tokio::io::duplex(8192);
    let channels = Channels {
        stdin: true,
        stdout: true,
        stderr: false,
        input_ends: false,
    };
    let task = tokio::spawn(run_exec(mock.clone(), server, es, channels, true));
    // (a counter, so that a stream gone wrong shows where)
    let want: Vec<u8> = (0..1u32 << 20).map(|i| (i / 7 % 251) as u8).collect();
    let (rd, mut wr) = tokio::io::split(client);
    let sent = want.clone();
    let feeder = tokio::spawn(async move {
        for piece in sent.chunks(16 * 1024) {
            let mut msg = vec![0u8];
            msg.extend_from_slice(piece);
            wr.write_all(&masked(&msg)).await.unwrap();
        }
        wr.write_all(&masked(b"\xff\x00")).await.unwrap();
        wr
    });
    // (an upper bound: a relay that waits to pass the input before it reads
    // the output waits for ever)
    let msgs = tokio::time::timeout(Duration::from_secs(20), collect(rd))
        .await
        .expect("the input and the output waited for each other");
    let got: Vec<u8> = msgs
        .iter()
        .filter(|m| m.first() == Some(&1))
        .flat_map(|m| m[1..].to_vec())
        .collect();
    let at = got.iter().zip(&want).position(|(a, b)| a != b);
    assert_eq!((at, got.len()), (None, want.len()), "first difference");
    let _wr = feeder.await.unwrap();
    task.await.unwrap();
}

/// A command without a terminal whose client goes away is killed, and its
/// stream ends; one that ended by itself is not.
#[tokio::test]
async fn an_exec_is_killed_when_its_client_goes_away() {
    let (mock, cri) = Mock::cri();
    drop(cri);
    mock.st
        .lock()
        .unwrap()
        .containers
        .push(velarx_proto::workload::ContainerRecord {
            id: "c".into(),
            ..Default::default()
        });
    let channels = Channels {
        stdin: true,
        stdout: true,
        stderr: false,
        input_ends: false,
    };
    let spec = ExecSpec {
        cmd: vec!["cat".into()],
        stdin: true,
        stdout: true,
        ..Default::default()
    };
    let es = mock.exec_open("c", &spec).await.unwrap();
    let (server, client) = tokio::io::duplex(8192);
    let task = tokio::spawn(run_exec(mock.clone(), server, es, channels, true));
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        mock.calls().contains(&"exec kill exec1".to_string()),
        "{:?}",
        mock.calls()
    );

    let es = mock.exec_open("c", &spec).await.unwrap();
    let (server, mut client) = tokio::io::duplex(8192);
    let task = tokio::spawn(run_exec(mock.clone(), server, es, channels, true));
    let before = mock.calls().len();
    client.write_all(&masked(b"\xff\x00")).await.unwrap();
    let (rd, _wr) = tokio::io::split(client);
    tokio::time::timeout(Duration::from_secs(10), collect(rd))
        .await
        .unwrap();
    task.await.unwrap();
    assert!(
        !mock.calls()[before..]
            .iter()
            .any(|c| c.starts_with("exec kill")),
        "{:?}",
        mock.calls()
    );
}

#[tokio::test]
async fn frames_roundtrip() {
    let f = encode_frame(0x2, &[1, 2, 3]);
    assert_eq!(parse_frame(&f).unwrap().unwrap().0.payload, [1, 2, 3]);
}

/// The data frames the server sends on SPDY, by stream, until it closes.
async fn spdy_data(
    mut rd: impl AsyncReadExt + Unpin,
    until: impl Fn(&std::collections::HashMap<u32, Vec<u8>>, usize) -> bool,
) -> (std::collections::HashMap<u32, Vec<u8>>, usize) {
    let mut data: std::collections::HashMap<u32, Vec<u8>> = Default::default();
    let mut resets = 0;
    while !until(&data, resets) {
        let mut head = [0u8; 8];
        if rd.read_exact(&mut head).await.is_err() {
            break;
        }
        let len = u32::from_be_bytes([0, head[5], head[6], head[7]]) as usize;
        let mut payload = vec![0u8; len];
        rd.read_exact(&mut payload).await.unwrap();
        if head[0] & 0x80 == 0 {
            let id = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
            data.entry(id).or_default().extend_from_slice(&payload);
        } else if head[3] == 3 {
            resets += 1;
        }
    }
    (data, resets)
}

fn pf_headers(kind: &str, request: usize) -> Vec<(String, String)> {
    vec![
        ("streamtype".into(), kind.into()),
        ("port".into(), "80".into()),
        ("requestid".into(), request.to_string()),
    ]
}

#[tokio::test]
async fn port_forward_spdy_counts_the_connections_open_not_all_of_them() {
    use velarx_cri::spdy::{syn_stream, Encoder};
    use velarx_cri::stream::{run_ports_spdy, MAX_FORWARDS};
    let (mock, cri) = Mock::cri();
    drop(cri);
    let (server, client) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(run_ports_spdy(
        mock.clone(),
        server,
        "p".into(),
        vec![],
        Duration::ZERO,
    ));
    let (crd, mut cwr) = tokio::io::split(client);
    let mut enc = Encoder::new();
    // more requests than the cap, one after the other: each one ends (the mock
    // refuses to dial) and gives its place back
    let n = MAX_FORWARDS + 6;
    for r in 0..n {
        let id = 1 + 4 * r as u32;
        cwr.write_all(&syn_stream(&mut enc, id, &pf_headers("error", r), false))
            .await
            .unwrap();
        cwr.write_all(&syn_stream(&mut enc, id + 2, &pf_headers("data", r), false))
            .await
            .unwrap();
    }
    let (data, _) = spdy_data(crd, |d, _| {
        (0..n).all(|r| d.get(&(1 + 4 * r as u32)).is_some_and(|e| !e.is_empty()))
    })
    .await;
    for r in 0..n {
        let err = String::from_utf8_lossy(&data[&(1 + 4 * r as u32)]).into_owned();
        assert!(err.contains("connecting to port 80"), "request {r}: {err}");
    }
    cwr.shutdown().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn port_forward_spdy_refuses_too_many_half_open_requests() {
    use velarx_cri::spdy::{syn_stream, Encoder};
    use velarx_cri::stream::{run_ports_spdy, MAX_HALF_OPEN};
    let (mock, cri) = Mock::cri();
    drop(cri);
    let (server, client) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(run_ports_spdy(
        mock.clone(),
        server,
        "p".into(),
        vec![],
        Duration::ZERO,
    ));
    let (crd, mut cwr) = tokio::io::split(client);
    let mut enc = Encoder::new();
    // only the error stream of each request: the ones past the cap are reset
    for r in 0..MAX_HALF_OPEN + 3 {
        cwr.write_all(&syn_stream(
            &mut enc,
            1 + 2 * r as u32,
            &pf_headers("error", r),
            false,
        ))
        .await
        .unwrap();
    }
    let (_, resets) = spdy_data(crd, |_, resets| resets == 3).await;
    assert_eq!(resets, 3);
    cwr.shutdown().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn port_forward_spdy_refuses_stream_ids_that_are_not_the_clients() {
    use velarx_cri::spdy::{syn_stream, Encoder};
    use velarx_cri::stream::run_ports_spdy;
    let (mock, cri) = Mock::cri();
    drop(cri);
    let (server, client) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(run_ports_spdy(
        mock.clone(),
        server,
        "p".into(),
        vec![],
        Duration::ZERO,
    ));
    let (crd, mut cwr) = tokio::io::split(client);
    let mut enc = Encoder::new();
    // an even id, then 1 and 3 as they should be, then 3 again and 1 (not higher)
    for (id, request) in [(2, 0), (1, 1), (3, 1), (3, 2), (1, 2), (5, 3)] {
        let kind = if id % 2 == 1 && request == 1 && id == 3 {
            "data"
        } else {
            "error"
        };
        cwr.write_all(&syn_stream(&mut enc, id, &pf_headers(kind, request), false))
            .await
            .unwrap();
    }
    // the three that are not the client's are reset (status 1 each time), and
    // the pair of the request 1 is dialed and refused by the mock
    let (data, resets) = spdy_data(crd, |d, r| r >= 3 && d.contains_key(&1)).await;
    assert_eq!(resets, 3);
    assert!(String::from_utf8_lossy(&data[&1]).contains("connecting to port 80"));
    cwr.shutdown().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn spdy_data_frames_are_at_most_a_mebibyte() {
    use velarx_cri::spdy::serve;
    let (server, mut client) = tokio::io::duplex(1 << 16);
    let (_handle, mut events) = serve(server);
    // a data frame that says 2 MiB: the session ends, nothing is allocated
    let mut f = vec![0, 0, 0, 1, 0];
    f.extend_from_slice(&(2u32 << 20).to_be_bytes()[1..]);
    client.write_all(&f).await.unwrap();
    let ev = tokio::time::timeout(std::time::Duration::from_secs(10), events.recv())
        .await
        .unwrap();
    assert!(matches!(ev, Some(velarx_cri::spdy::Event::Closed)));
}

#[tokio::test]
async fn a_connection_that_does_not_drain_does_not_hold_up_the_others() {
    use velarx_cri::spdy::{data_frame, syn_stream, Encoder};
    use velarx_cri::stream::run_ports_spdy;
    let (mock, cri) = Mock::cri();
    drop(cri);
    mock.st.lock().unwrap().dial_stuck = true;
    let (server, client) = tokio::io::duplex(1 << 22);
    let task = tokio::spawn(run_ports_spdy(
        mock.clone(),
        server,
        "p".into(),
        vec![],
        Duration::ZERO,
    ));
    let (crd, mut cwr) = tokio::io::split(client);
    let mut enc = Encoder::new();
    cwr.write_all(&syn_stream(&mut enc, 1, &pf_headers("error", 0), false))
        .await
        .unwrap();
    cwr.write_all(&syn_stream(&mut enc, 3, &pf_headers("data", 0), false))
        .await
        .unwrap();
    // the pod end reads nothing: its buffer is 64 bytes, then the queue of the
    // connection (256 messages) fills and the stream is reset
    let chunk = [7u8; 1024];
    for _ in 0..400 {
        cwr.write_all(&data_frame(3, false, &chunk)).await.unwrap();
    }
    let (_, resets) = spdy_data(crd, |_, r| r >= 1).await;
    assert!(resets >= 1);
    cwr.shutdown().await.unwrap();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_idle_port_forward_session_ends() {
    use velarx_cri::stream::run_ports_spdy;
    let (mock, cri) = Mock::cri();
    drop(cri);
    let (server, _client) = tokio::io::duplex(1 << 16);
    let idle = Duration::from_secs(600);
    let task = tokio::spawn(run_ports_spdy(
        mock.clone(),
        server,
        "p".into(),
        vec![],
        idle,
    ));
    // (the session has started: its idle time counts from here)
    tokio::task::yield_now().await;
    tokio::time::advance(idle - Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the idle session ends")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_port_forward_session_with_a_connection_open_is_not_idle() {
    use velarx_cri::spdy::{syn_stream, Encoder};
    use velarx_cri::stream::run_ports_spdy;
    let (mock, cri) = Mock::cri();
    drop(cri);
    mock.st.lock().unwrap().dial_stuck = true;
    let (server, client) = tokio::io::duplex(1 << 20);
    let idle = Duration::from_secs(600);
    let task = tokio::spawn(run_ports_spdy(
        mock.clone(),
        server,
        "p".into(),
        vec![],
        idle,
    ));
    let (_crd, mut cwr) = tokio::io::split(client);
    let mut enc = Encoder::new();
    cwr.write_all(&syn_stream(&mut enc, 1, &pf_headers("error", 0), false))
        .await
        .unwrap();
    cwr.write_all(&syn_stream(&mut enc, 3, &pf_headers("data", 0), false))
        .await
        .unwrap();
    // the connection is open for ten times the idle time
    for _ in 0..10 {
        tokio::time::advance(idle).await;
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished());
    // the pod end closes: the idle time counts from there
    mock.st.lock().unwrap().dial_peers.clear();
    tokio::time::timeout(idle * 2, task)
        .await
        .expect("the session ends once idle")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_port_forward_session_without_an_idle_timeout_does_not_end() {
    use velarx_cri::stream::run_ports_spdy;
    // zero, and a timeout too far to be an instant
    for idle in [Duration::ZERO, Duration::MAX] {
        let (mock, cri) = Mock::cri();
        drop(cri);
        let (server, client) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(run_ports_spdy(
            mock.clone(),
            server,
            "p".into(),
            vec![],
            idle,
        ));
        let mut task = std::pin::pin!(task);
        assert!(
            tokio::time::timeout(Duration::from_secs(1 << 30), &mut task)
                .await
                .is_err(),
            "{idle:?}"
        );
        drop(client);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn the_streaming_server_holds_a_limited_number_of_connections() {
    use velarx_cri::stream::{Sessions, StreamServer};
    let (mock, cri) = Mock::cri();
    drop(cri);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let slots = Arc::new(tokio::sync::Semaphore::new(2));
    let server = Arc::new(StreamServer {
        engine: mock,
        sessions: Arc::new(Sessions::default()),
        idle_timeout: Duration::ZERO,
    });
    let task = tokio::spawn(server.serve_limited(listener, slots.clone(), None));
    // a request for a session that does not exist is answered 404
    let ask = |mut c: tokio::net::TcpStream| async move {
        c.write_all(b"GET /exec/none HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 12];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"HTTP/1.1 404", "{}", String::from_utf8_lossy(&buf));
        c
    };
    let c1 = ask(tokio::net::TcpStream::connect(addr).await.unwrap()).await;
    let c2 = ask(tokio::net::TcpStream::connect(addr).await.unwrap()).await;
    // both places are taken while the two connections stay open
    assert_eq!(slots.available_permits(), 0);
    let third = tokio::spawn(ask(tokio::net::TcpStream::connect(addr).await.unwrap()));
    // the third is served once a place is given back
    drop(c1);
    let c3 = third.await.unwrap();
    drop((c2, c3));
    task.abort();
}

/// With a certificate the streaming server speaks TLS 1.3 and a client
/// that trusts the certificate is served; with a client CA a client with
/// no certificate is not.
#[tokio::test]
async fn the_streaming_server_speaks_tls() {
    use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
    use velarx_cri::stream::{Sessions, StreamServer};
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let made = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
        ])
        .args(["-nodes", "-days", "1", "-subj", "/CN=localhost"])
        .args(["-addext", "subjectAltName=DNS:localhost"])
        .args(["-addext", "basicConstraints=CA:FALSE"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output();
    if !matches!(made, Ok(ref o) if o.status.success()) {
        eprintln!("skipped: openssl cannot make a certificate");
        return;
    }
    let (mock, cri) = Mock::cri();
    drop(cri);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let connect = |config: rustls::ClientConfig| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (
            tokio_rustls::TlsConnector::from(Arc::new(config)),
            addr,
            listener,
        )
    };
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(&cert).unwrap())
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (connector, addr, listener) = connect(client).await;
    let acceptor = velarx_cri::tls::Tls::load(&cert, &key, None).unwrap();
    let server = Arc::new(StreamServer {
        engine: mock.clone(),
        sessions: Arc::new(Sessions::default()),
        idle_timeout: Duration::ZERO,
    });
    let task = tokio::spawn(server.serve(listener, Some(acceptor)));
    let mut c = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            tokio::net::TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    c.write_all(b"GET /exec/none HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 12];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 404", "{}", String::from_utf8_lossy(&buf));
    task.abort();

    // with a client CA, a client with no certificate is refused
    let acceptor = velarx_cri::tls::Tls::load(&cert, &key, Some(&cert)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(StreamServer {
        engine: mock,
        sessions: Arc::new(Sessions::default()),
        idle_timeout: Duration::ZERO,
    });
    let task = tokio::spawn(server.serve(listener, Some(acceptor)));
    let mut c = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            tokio::net::TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    // (TLS 1.3 completes the handshake of the client before the server
    // judges its certificate: the refusal comes on the first read)
    c.write_all(b"GET /exec/none HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 12];
    assert!(c.read_exact(&mut buf).await.is_err());
    task.abort();
}

/// The size that the client of an attach with a terminal sends is that of the
/// terminal of the container, over WebSocket and SPDY; an exec session has a
/// terminal of its own.
#[tokio::test]
async fn an_attach_resizes_the_terminal_of_its_container() {
    use velarx_cri::spdy::{data_frame, syn_stream, Encoder};
    use velarx_cri::stream::{Session, Sessions, StreamServer};
    let (mock, cri) = Mock::cri();
    drop(cri);
    let container = velarx_proto::workload::ContainerRecord {
        id: "c".into(),
        ..Default::default()
    };
    mock.st.lock().unwrap().containers.push(container);
    let sessions = Arc::new(Sessions::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(StreamServer {
        engine: mock.clone(),
        sessions: sessions.clone(),
        idle_timeout: Duration::ZERO,
    });
    let task = tokio::spawn(server.serve(listener, None));

    let size = b"{\"Width\":100,\"Height\":30}\n";
    let websocket = masked(&[&[4u8], &size[..]].concat());
    let mut spdy = Vec::new();
    let mut enc = Encoder::new();
    for (id, kind) in [(1, "error"), (3, "stdin"), (5, "stdout"), (7, "resize")] {
        let headers = [("streamtype".to_string(), kind.to_string())];
        spdy.extend(syn_stream(&mut enc, id, &headers, false));
    }
    spdy.extend(data_frame(7, false, size));
    for (upgrade, frames) in [
        (
            "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v5.channel.k8s.io",
            websocket,
        ),
        (
            "Upgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io",
            spdy,
        ),
    ] {
        let token = sessions.add(Session::Attach {
            container: "c".into(),
            stdin: true,
            stdin_once: false,
            tty: true,
            stdout: true,
            stderr: false,
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ask = format!(
            "GET /attach/{token} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n{upgrade}\r\n\r\n"
        );
        client.write_all(ask.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 101"), "{upgrade}");
        client.write_all(&frames).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), mock.resized.notified())
            .await
            .unwrap_or_else(|_| panic!("no resize: {upgrade}"));
    }
    assert_eq!(mock.calls(), ["resize container c 100x30"; 2]);
    task.abort();
}

/// An empty size, one of zero, and one that comes as the container ends are
/// nothing to warn of; the ones of zero are not asked of the engine.
#[tokio::test]
async fn a_size_that_is_none_is_no_warning() {
    let log = velarx_wire::logcapture::capture(tracing::Level::WARN);
    let (mock, cri) = Mock::cri();
    drop(cri);
    mock.st.lock().unwrap().resize_fails = Some(crate::mock::Fail::Precondition);
    let (ours, _container) = tokio::io::duplex(4096);
    let es = ExecStream {
        of: StreamOf::Container("c".into()),
        framed: false,
        io: Box::new(ours),
    };
    let channels = Channels {
        stdin: true,
        stdout: true,
        stderr: false,
        input_ends: false,
    };
    let (server, mut client) = tokio::io::duplex(8192);
    let task = tokio::spawn(run_exec(mock.clone(), server, es, channels, false));
    for size in [
        "",
        r#"{"Width":0,"Height":0}"#,
        r#"{"Width":80,"Height":24}"#,
    ] {
        let message = [b"\x04", size.as_bytes()].concat();
        client.write_all(&masked(&message)).await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(10), mock.resized.notified())
        .await
        .expect("the size that is one is asked for");
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mock.calls(), ["resize container c 80x24"]);
    let text = log.text();
    assert!(!text.contains("terminal"), "{text}");
}

/// An attach without a terminal and without `stdin_once` ends with the
/// input of its client: what the client sent is passed on, the attach
/// stream of the engine gets the end of the input (the engine keeps the
/// input of the container open), and the session ends although the
/// container goes on.
#[tokio::test]
async fn an_attach_ends_with_the_input_of_its_client() {
    let (mock, cri) = Mock::cri();
    drop(cri);
    let (ours, mut container) = tokio::io::duplex(4096);
    let es = ExecStream {
        of: StreamOf::Container("c".into()),
        framed: false,
        io: Box::new(ours),
    };
    let (server, mut client) = tokio::io::duplex(8192);
    let task = tokio::spawn(run_exec(
        mock,
        server,
        es,
        Channels {
            stdin: true,
            stdout: true,
            stderr: false,
            input_ends: true,
        },
        false,
    ));
    client.write_all(&masked(b"\x00hello")).await.unwrap();
    client.write_all(&masked(b"\xff\x00")).await.unwrap();
    let mut input = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), container.read_to_end(&mut input))
        .await
        .expect("the attach stream gets the end of the input")
        .unwrap();
    assert_eq!(input, b"hello");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the attach ends with the input of its client")
        .unwrap();
}

/// The first protocols: `channel.k8s.io` writes no status for a success and
/// the message alone for a failure; `base64.channel.k8s.io` has text
/// messages, the digit of the channel and the data in base64.
#[tokio::test]
async fn the_first_websocket_protocols() {
    let (mock, cri) = Mock::cri();
    drop(cri);
    mock.st
        .lock()
        .unwrap()
        .containers
        .push(velarx_proto::workload::ContainerRecord {
            id: "c".into(),
            ..Default::default()
        });
    let spec = ExecSpec {
        cmd: vec!["cat".into()],
        stdin: true,
        stdout: true,
        ..Default::default()
    };
    let channels = Channels {
        stdin: true,
        stdout: true,
        stderr: false,
        input_ends: false,
    };
    let run = |wire: Wire, exit: i32, input: Vec<Vec<u8>>| {
        let mock = mock.clone();
        let spec = spec.clone();
        async move {
            mock.st.lock().unwrap().exec_exit = exit;
            let es = mock.exec_open("c", &spec).await.unwrap();
            let (server, mut client) = tokio::io::duplex(8192);
            let task = tokio::spawn(run_exec_wire(
                wire,
                mock.clone(),
                server,
                es,
                channels,
                true,
            ));
            for m in input {
                client.write_all(&m).await.unwrap();
            }
            let (rd, _wr) = tokio::io::split(client);
            let msgs = tokio::time::timeout(Duration::from_secs(10), collect(rd))
                .await
                .unwrap();
            task.await.unwrap();
            msgs
        }
    };
    let binary = || vec![masked(b"\x00hello"), masked(b"\xff\x00")];
    let msgs = run(Wire::V1, 0, binary()).await;
    assert!(msgs.contains(&b"\x01hello".to_vec()), "{msgs:?}");
    assert!(!msgs.iter().any(|m| m[0] == 3 && m.len() > 1), "{msgs:?}");
    let msgs = run(Wire::V1, 3, binary()).await;
    let status = msgs
        .iter()
        .find(|m| m[0] == 3 && m.len() > 1)
        .expect("a message");
    assert!(
        String::from_utf8_lossy(&status[1..]).ends_with("exit code 3"),
        "{msgs:?}"
    );
    // (a text message: the opcode 0x81; the output is read before the
    // close, which this protocol has no other way to end the input with)
    let mut text = masked(b"0aGVsbG8=");
    text[0] = 0x81;
    let es = mock.exec_open("c", &spec).await.unwrap();
    let (server, client) = tokio::io::duplex(8192);
    let task = tokio::spawn(run_exec_wire(
        Wire::V1Base64,
        mock.clone(),
        server,
        es,
        channels,
        true,
    ));
    let (mut rd, mut wr) = tokio::io::split(client);
    wr.write_all(&text).await.unwrap();
    let (mut buf, mut chunk, mut seen) = (Vec::new(), [0u8; 1024], Vec::new());
    while !seen.contains(&b"1aGVsbG8=".to_vec()) {
        let n = tokio::time::timeout(Duration::from_secs(10), rd.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "{seen:?}");
        buf.extend_from_slice(&chunk[..n]);
        while let Some((f, used)) = parse_frame(&buf).unwrap() {
            buf.drain(..used);
            assert_eq!(f.opcode, 0x1, "a text message");
            seen.push(f.payload);
        }
    }
    wr.write_all(&[0x88, 0x80, 1, 2, 3, 4]).await.unwrap();
    task.await.unwrap();
}
