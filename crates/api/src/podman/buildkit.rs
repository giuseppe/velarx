// SPDX-License-Identifier: Apache-2.0
//! `POST /session` and `POST /grpc`: the routes of BuildKit that buildx's
//! `docker` driver opens, each an HTTP upgrade to HTTP/2 without TLS
//! (`Upgrade: h2c`).  This frontend speaks neither: it answers the upgrade
//! and relays the connection, byte for byte, to the builder
//! (`velarx-build service`), which it hands one end of a socket pair with
//! `Builder.Connect`.  The session's headers (`X-Docker-Expose-Session-*`:
//! its id, its name, its key and the gRPC methods it serves) go with it.

use super::call::Call;
use super::error::{ApiError, ApiResult};
use super::{route, Route};
use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::BTreeMap;
use velarx_proto::builder::{ENDPOINT_GRPC, ENDPOINT_SESSION};

/// Connections relayed to the builder at once.
const MAX_RELAYS: usize = 256;

static RELAYS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_RELAYS);

/// The headers of a session that the builder reads.
const SESSION_HEADERS: &str = "x-docker-expose-session-";

/// The headers of the request the builder is told of: those of the
/// session, by their names in lower case, each with its values.
fn session_headers(call: &Call) -> BTreeMap<String, Vec<String>> {
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in &call.headers {
        if !name.as_str().starts_with(SESSION_HEADERS) {
            continue;
        }
        if let Ok(v) = value.to_str() {
            headers
                .entry(name.as_str().to_string())
                .or_default()
                .push(v.to_string());
        }
    }
    headers
}

/// The upgrade asked for is to h2c, as Docker's routes take it.
fn check_upgrade(call: &Call) -> ApiResult<()> {
    let upgrade = call.header("connection").is_some_and(|v| {
        v.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
    });
    match call.header("upgrade").filter(|_| upgrade) {
        None | Some("") => Err(ApiError::bad_request("no upgrade proto in request")),
        Some(p) if p.eq_ignore_ascii_case("h2c") => Ok(()),
        Some(p) => Err(ApiError::bad_request(format!("protocol {p} not supported"))),
    }
}

/// Hand the connection to the builder, then answer `101 Switching
/// Protocols` and relay the upgraded connection to it both ways.
async fn relay(mut call: Call, endpoint: &'static str) -> ApiResult {
    check_upgrade(&call)?;
    let permit = RELAYS.try_acquire().map_err(|_| {
        ApiError::new(
            503,
            format!("too many connections to the builder at once (the limit is {MAX_RELAYS})"),
        )
    })?;
    let on_upgrade = call
        .take_upgrade()
        .ok_or_else(|| ApiError::internal("connection cannot be upgraded"))?;
    let mut builder = call
        .engine
        .builder_connect(endpoint, &session_headers(&call))
        .await?;
    let hold = call.take_hold();
    let mut res = axum::response::Response::new(Body::empty());
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = res.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static("h2c"));
    tokio::spawn(async move {
        // (the frontend does not leave while the connection is relayed)
        let _hold = hold;
        let _permit = permit;
        let upgraded = match on_upgrade.await {
            Ok(u) => u,
            Err(e) => {
                tracing::debug!("upgrade failed: {e}");
                return;
            }
        };
        let mut client = TokioIo::new(upgraded);
        if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut builder).await {
            tracing::debug!("the {endpoint} connection to the builder ended: {e}");
        }
    });
    Ok(res)
}

async fn session(call: Call) -> ApiResult {
    relay(call, ENDPOINT_SESSION).await
}

async fn grpc(call: Call) -> ApiResult {
    relay(call, ENDPOINT_GRPC).await
}

pub(super) static ROUTES: &[Route] = &[
    route!("POST", "/session", COMPAT, Image, session),
    route!("POST", "/grpc", COMPAT, Image, grpc),
];

#[cfg(test)]
mod tests {
    use crate::engine::Engine;
    use std::collections::BTreeMap;
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use velarx_proto::connect::Dial;
    use velarx_proto::engine::{Ack, EngineError};

    /// What the fake builder was handed: the endpoint and the headers of
    /// each connection.
    type Seen = Arc<Mutex<Vec<(String, BTreeMap<String, Vec<String>>)>>>;

    #[derive(Clone, Default)]
    struct FakeBuilder {
        seen: Seen,
    }

    mod service {
        use super::*;

        #[zlink::service(
            interface = "org.velarx.Builder",
            vendor = "org.velarx",
            product = "fake",
            version = "0",
            url = "https://example.org"
        )]
        impl FakeBuilder {
            /// Echo the connection, after a line with the endpoint.
            async fn connect(
                &self,
                endpoint: String,
                headers: BTreeMap<String, Vec<String>>,
                conn: u32,
                #[zlink(fds)] fds: Vec<OwnedFd>,
            ) -> Result<Ack, EngineError> {
                let fd = fds
                    .into_iter()
                    .nth(conn as usize)
                    .ok_or_else(|| EngineError::invalid("no connection".into()))?;
                self.seen.lock().unwrap().push((endpoint.clone(), headers));
                let socket = std::os::unix::net::UnixStream::from(fd);
                socket.set_nonblocking(true).unwrap();
                let mut socket = tokio::net::UnixStream::from_std(socket).unwrap();
                tokio::spawn(async move {
                    socket
                        .write_all(format!("{endpoint}\n").as_bytes())
                        .await
                        .unwrap();
                    let (mut r, mut w) = socket.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
                Ok(Ack {})
            }
        }
    }

    /// Serve `builder` on `socket` (in the `LocalSet` the test runs in).
    fn serve_builder(socket: &Path, builder: FakeBuilder) {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::task::spawn_local(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let stream = zlink::tokio::unix::Stream::try_from(stream).unwrap();
                let server = zlink::Server::new(zlink::ReadyListener::new(stream), builder.clone());
                tokio::task::spawn_local(async move {
                    let _ = server.run().await;
                });
            }
        });
    }

    /// The API on a socket of `dir`, its builder on `build.sock` there.
    fn serve_api(dir: &Path, version: u32) -> std::path::PathBuf {
        let socket = dir.join("api.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let engine = Engine::new(&dir.join("engine.sock"))
            .with_builder(Dial::Path(dir.join("build.sock")), version);
        tokio::spawn(crate::serve::serve(
            vec![crate::serve::Listener::Unix(listener)],
            engine,
            velarx_proto::serving::Peers::Any,
            None,
            None,
        ));
        socket
    }

    /// Send `request` on a new connection: the head of the answer, and
    /// the connection.
    async fn ask(socket: &Path, request: &str) -> (String, tokio::net::UnixStream) {
        let mut conn = tokio::net::UnixStream::connect(socket).await.unwrap();
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            if conn.read(&mut byte).await.unwrap() == 0 {
                break;
            }
            head.push(byte[0]);
        }
        (String::from_utf8(head).unwrap(), conn)
    }

    #[tokio::test]
    async fn an_upgraded_session_is_relayed_to_the_builder() {
        tokio::task::LocalSet::new().run_until(relayed()).await;
    }

    async fn relayed() {
        let dir = tempfile::tempdir().unwrap();
        let builder = FakeBuilder::default();
        serve_builder(&dir.path().join("build.sock"), builder.clone());
        let api = serve_api(dir.path(), 2);
        for (path, endpoint) in [("/session", "session"), ("/v1.47/grpc", "grpc")] {
            let (head, mut conn) = ask(
                &api,
                &format!(
                    "POST {path} HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\
                     X-Docker-Expose-Session-Uuid: u1\r\n\
                     X-Docker-Expose-Session-Grpc-Method: /a\r\n\
                     X-Docker-Expose-Session-Grpc-Method: /b\r\n\
                     X-Other: o\r\n\r\n"
                ),
            )
            .await;
            assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
            assert!(head.to_ascii_lowercase().contains("upgrade: h2c"), "{head}");
            let mut line = vec![0u8; endpoint.len() + 1];
            conn.read_exact(&mut line).await.unwrap();
            assert_eq!(line, format!("{endpoint}\n").as_bytes());
            conn.write_all(b"PRI * HTTP/2.0").await.unwrap();
            let mut echo = [0u8; 14];
            conn.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"PRI * HTTP/2.0");
        }
        let seen = builder.seen.lock().unwrap().clone();
        let headers = BTreeMap::from([
            (
                "x-docker-expose-session-grpc-method".to_string(),
                vec!["/a".to_string(), "/b".to_string()],
            ),
            (
                "x-docker-expose-session-uuid".to_string(),
                vec!["u1".to_string()],
            ),
        ]);
        assert_eq!(
            seen,
            [
                ("session".to_string(), headers.clone()),
                ("grpc".to_string(), headers)
            ]
        );
    }

    #[tokio::test]
    async fn without_a_builder_or_an_upgrade_the_routes_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let api = serve_api(dir.path(), 1);
        let (head, mut conn) = ask(
            &api,
            "POST /grpc HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 501 "), "{head}");
        let mut body = vec![0u8; 4096];
        let n = conn.read(&mut body).await.unwrap();
        let body = String::from_utf8_lossy(&body[..n]).to_string();
        assert!(body.contains("velarx-build"), "{body}");
        for (upgrade, want) in [
            ("", "no upgrade proto in request"),
            (
                "Connection: Upgrade\r\nUpgrade: tcp\r\n",
                "protocol tcp not supported",
            ),
        ] {
            let (head, mut conn) = ask(
                &api,
                &format!("POST /session HTTP/1.1\r\nHost: d\r\n{upgrade}Content-Length: 0\r\n\r\n"),
            )
            .await;
            assert!(head.starts_with("HTTP/1.1 400 "), "{head}");
            let mut body = vec![0u8; 4096];
            let n = conn.read(&mut body).await.unwrap();
            assert!(String::from_utf8_lossy(&body[..n]).contains(want), "{want}");
        }
        // the libpod routes have none of them
        let (head, _) = ask(
            &api,
            "POST /libpod/session HTTP/1.1\r\nHost: d\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 404 "), "{head}");
    }
}
