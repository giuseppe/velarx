// SPDX-License-Identifier: Apache-2.0
//! The gRPC server of the CRI socket, over a connection as a client makes
//! it (HTTP/2 on a unix socket).

use crate::mock::Mock;
use crate::runtime::sandbox_config;
use prost::Message;
use std::sync::Arc;
use std::time::Duration;
use velarx_cri::api::{RunPodSandboxRequest, VersionRequest};

/// The answer to a call: the content type and the `grpc-status`.
struct Answer {
    content_type: String,
    status: String,
}

async fn call(
    sock: &std::path::Path,
    method: &str,
    msg: impl Message,
    timeout: Option<&str>,
) -> Answer {
    let io = tokio::net::UnixStream::connect(sock).await.unwrap();
    let (client, conn) = h2::client::handshake(io).await.unwrap();
    tokio::spawn(conn);
    let mut req = hyper::Request::post(format!("http://localhost/{method}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(t) = timeout {
        req = req.header("grpc-timeout", t);
    }
    let (answer, mut send) = client
        .ready()
        .await
        .unwrap()
        .send_request(req.body(()).unwrap(), false)
        .unwrap();
    let body = msg.encode_to_vec();
    let mut framed = vec![0u8];
    framed.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&body);
    send.send_data(framed.into(), true).unwrap();
    let (parts, mut body) = answer.await.unwrap().into_parts();
    while let Some(d) = body.data().await {
        let d = d.unwrap();
        let _ = body.flow_control().release_capacity(d.len());
    }
    let trailers = body.trailers().await.unwrap().unwrap_or_default();
    let header = |name: &str| {
        trailers
            .get(name)
            .or_else(|| parts.headers.get(name))
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default()
    };
    Answer {
        content_type: header("content-type"),
        status: header("grpc-status"),
    }
}

/// A call answers with the gRPC content type and status; one past the
/// deadline its client gave is `DEADLINE_EXCEEDED` (4), a gRPC answer too
/// (tonic's own server answered `CANCELLED` without a content type, which a
/// Go client reads as no gRPC answer: critest's PullImage with a deadline of
/// a millisecond failed with `Unknown` when the server was the faster one);
/// a deadline that cannot be read is `INVALID_ARGUMENT` (3).  The end of the
/// server waits for the connections it serves.
#[tokio::test]
async fn deadlines_are_grpc_answers() {
    let (mock, cri) = Mock::cri();
    // (a sandbox that is never started: its call waits)
    mock.st.lock().unwrap().start_gate = Some(Arc::new(tokio::sync::Notify::new()));
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("cri.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
    let routes = tonic::service::Routes::new(cri.runtime_server()).add_service(cri.image_server());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(velarx_cri::server::serve(
        routes,
        Default::default(),
        incoming,
        async {
            let _ = stopped.await;
        },
    ));

    let a = call(
        &sock,
        "runtime.v1.RuntimeService/Version",
        VersionRequest::default(),
        Some("10S"),
    )
    .await;
    assert_eq!(
        (a.content_type.as_str(), a.status.as_str()),
        ("application/grpc", "0")
    );

    let run = RunPodSandboxRequest {
        config: Some(sandbox_config()),
        runtime_handler: String::new(),
    };
    let a = call(
        &sock,
        "runtime.v1.RuntimeService/RunPodSandbox",
        run.clone(),
        Some("50m"),
    )
    .await;
    assert_eq!(
        (a.content_type.as_str(), a.status.as_str()),
        ("application/grpc", "4")
    );

    let a = call(
        &sock,
        "runtime.v1.RuntimeService/RunPodSandbox",
        run,
        Some("50x"),
    )
    .await;
    assert_eq!(
        (a.content_type.as_str(), a.status.as_str()),
        ("application/grpc", "3")
    );

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the server ends")
        .unwrap();
}

#[tokio::test]
async fn the_calls_are_counted_by_rpc_and_code() {
    let (mock, cri) = Mock::cri();
    mock.st.lock().unwrap().start_gate = Some(Arc::new(tokio::sync::Notify::new()));
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("cri.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
    let routes = tonic::service::Routes::new(cri.runtime_server()).add_service(cri.image_server());
    let metrics = Arc::new(velarx_cri::metrics::Metrics::default());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(velarx_cri::server::serve(
        routes,
        velarx_cri::server::Observe {
            metrics: Some(metrics.clone()),
            tracer: None,
        },
        incoming,
        async {
            let _ = stopped.await;
        },
    ));
    call(
        &sock,
        "runtime.v1.RuntimeService/Version",
        VersionRequest::default(),
        None,
    )
    .await;
    // (a call that is not answered in its deadline)
    let run = RunPodSandboxRequest {
        config: Some(sandbox_config()),
        runtime_handler: String::new(),
    };
    call(
        &sock,
        "runtime.v1.RuntimeService/RunPodSandbox",
        run,
        Some("50m"),
    )
    .await;
    let text = metrics.render();
    for line in [
        r#"velarx_cri_calls_total{operation="Version",code="Ok"} 1"#,
        r#"velarx_cri_calls_total{operation="RunPodSandbox",code="DeadlineExceeded"} 1"#,
        r#"velarx_cri_call_duration_seconds_count{operation="Version"} 1"#,
    ] {
        assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    }
    let _ = stop.send(());
    server.await.unwrap();
}

/// The answer of the metrics on `io` to `GET path`: its status line and body.
async fn scrape(
    mut io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    path: &str,
) -> (String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    io.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut answer = String::new();
    io.read_to_string(&mut answer).await.unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    (head.lines().next().unwrap().to_string(), body.to_string())
}

#[tokio::test]
async fn the_metrics_are_served_on_a_unix_socket_and_on_tcp() {
    let metrics = Arc::new(velarx_cri::metrics::Metrics::default());
    metrics.record("Version", tonic::Code::Ok, 0.001);
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("metrics.sock");
    tokio::spawn(velarx_cri::metrics::serve(
        tokio_stream::wrappers::UnixListenerStream::new(
            tokio::net::UnixListener::bind(&sock).unwrap(),
        ),
        metrics.clone(),
    ));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    tokio::spawn(velarx_cri::metrics::serve(
        tokio_stream::wrappers::TcpListenerStream::new(tcp),
        metrics.clone(),
    ));
    let line = r#"velarx_cri_operations_total{operation="Version"} 1"#;
    let (status, body) = scrape(
        tokio::net::UnixStream::connect(&sock).await.unwrap(),
        "/metrics",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(body.lines().any(|l| l == line), "{body}");
    let (status, body) = scrape(
        tokio::net::TcpStream::connect(address).await.unwrap(),
        "/metrics",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(body.lines().any(|l| l == line), "{body}");
    let (status, _) = scrape(
        tokio::net::UnixStream::connect(&sock).await.unwrap(),
        "/other",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 404 Not Found");
}

#[tokio::test]
async fn a_call_is_a_span_sent_to_the_collector() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let collector = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tracer = velarx_cri::tracing::Tracer::start_every(
        collector.local_addr().unwrap(),
        Duration::from_millis(20),
    );
    let (_mock, cri) = Mock::cri();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("cri.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
    let routes = tonic::service::Routes::new(cri.runtime_server()).add_service(cri.image_server());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(velarx_cri::server::serve(
        routes,
        velarx_cri::server::Observe {
            metrics: None,
            tracer: Some(Arc::new(tracer)),
        },
        incoming,
        async {
            let _ = stopped.await;
        },
    ));
    call(
        &sock,
        "runtime.v1.RuntimeService/Version",
        VersionRequest::default(),
        None,
    )
    .await;
    let (mut conn, _) = collector.accept().await.unwrap();
    let mut request = Vec::new();
    // (the request ends with its body: Content-Length is read from the head)
    let mut buf = [0u8; 4096];
    let body = loop {
        let n = conn.read(&mut buf).await.unwrap();
        request.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&request).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            if body.len() >= len {
                assert!(head.starts_with("POST /v1/traces HTTP/1.1"), "{head}");
                break body.to_string();
            }
        }
    };
    conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    let span = &doc["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["name"], "runtime.v1.RuntimeService/Version");
    assert_eq!(span["status"]["code"], 1);
    let _ = stop.send(());
    server.await.unwrap();
}
