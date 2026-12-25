// SPDX-License-Identifier: Apache-2.0
//! HTTP/2 without TLS on a connection that is already open (the upgraded
//! connection a client opened on the REST API): the client end of it, a
//! channel the generated gRPC clients call through, and the server end,
//! which serves gRPC routes until the connection ends.

use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};
use tonic::body::Body;
use tonic::codegen::Service;

/// The origin of the calls made on a connection: HTTP/2 wants a scheme and
/// an authority, which nothing reads.
pub(crate) const ORIGIN: &str = "http://buildkit";

/// The client end of an HTTP/2 connection, as a gRPC client calls it.
#[derive(Clone)]
pub struct Channel(hyper::client::conn::http2::SendRequest<Body>);

impl Service<http::Request<Body>> for Channel {
    type Response = http::Response<Incoming>;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        Box::pin(self.0.send_request(req))
    }
}

/// Start the client end of HTTP/2 on `io`: the channel, and the future
/// that runs the connection until it ends.
pub async fn client<I>(
    io: I,
) -> Result<
    (
        Channel,
        impl Future<Output = Result<(), hyper::Error>> + Send,
    ),
    hyper::Error,
>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await?;
    Ok((Channel(send), conn))
}

/// Serve `routes` with HTTP/2 on `io` until the connection ends.
pub async fn serve<I>(io: I, routes: tonic::service::Routes) -> Result<(), hyper::Error>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |req: http::Request<Incoming>| {
        let mut routes = routes.clone();
        async move {
            let Ok(answer) = routes.call(req.map(Body::new)).await;
            Ok::<_, Infallible>(answer)
        }
    });
    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(io), svc)
        .await
}
