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
    let server = tokio::spawn(velarx_cri::server::serve(routes, incoming, async {
        let _ = stopped.await;
    }));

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
