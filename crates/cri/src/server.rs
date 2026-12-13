// SPDX-License-Identifier: Apache-2.0
//! The gRPC server of the CRI socket: the services of tonic on the HTTP/2 of
//! hyper.  The deadline a client gives a call (`grpc-timeout`) ends it with
//! `DEADLINE_EXCEEDED`, as the gRPC protocol says.  (The server of tonic
//! answered a call past its deadline with `CANCELLED`, in a response
//! without a content type, which a Go client reads as no gRPC answer at
//! all: the error of a kubelet or of critest was `Unknown`.)

use futures::{Stream, StreamExt};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tonic::body::Body;
use tonic::codegen::Service;
use tonic::service::Routes;
use tonic::Status;

use crate::metrics::{operation_of, Metrics};
use crate::tracing::Tracer;

/// What looks at the calls: the counts and the spans, either or none.
#[derive(Clone, Default)]
pub struct Observe {
    pub metrics: Option<Arc<Metrics>>,
    pub tracer: Option<Arc<Tracer>>,
}

/// The time a call may take, from its `grpc-timeout` header: one to eight
/// digits and a unit (`H`, `M`, `S`, `m`, `u`, `n`), as the gRPC protocol
/// over HTTP/2 writes it.  `Ok(None)`: no header, the call has no deadline.
pub fn deadline(headers: &hyper::HeaderMap) -> Result<Option<Duration>, Status> {
    let Some(value) = headers.get("grpc-timeout") else {
        return Ok(None);
    };
    let malformed = || Status::invalid_argument(format!("malformed grpc-timeout {value:?}"));
    let v = value.to_str().map_err(|_| malformed())?;
    let (digits, unit) = v.split_at(v.len().saturating_sub(1));
    if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let n: u64 = digits.parse().map_err(|_| malformed())?;
    Ok(Some(match unit {
        "H" => Duration::from_secs(n * 3600),
        "M" => Duration::from_secs(n * 60),
        "S" => Duration::from_secs(n),
        "m" => Duration::from_millis(n),
        "u" => Duration::from_micros(n),
        "n" => Duration::from_nanos(n),
        _ => return Err(malformed()),
    }))
}

/// The gRPC code of an answer: the header of a call that failed before its
/// body (a unary call has no other way to fail), else the call went well.
fn code_of(answer: &Response<Body>) -> tonic::Code {
    answer
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<i32>().ok())
        .map_or(tonic::Code::Ok, tonic::Code::from_i32)
}

/// One call: `routes` answer it, or its deadline does; `observe` counts and traces it.
async fn call(routes: Routes, observe: Observe, req: Request<Incoming>) -> Response<Body> {
    let started = Instant::now();
    let path = req.uri().path().to_string();
    let span = observe.tracer.as_ref().and_then(|t| t.begin(req.headers()));
    let answer = answer(routes, req).await;
    let code = code_of(&answer);
    if let Some(m) = &observe.metrics {
        m.record(operation_of(&path), code, started.elapsed().as_secs_f64());
    }
    if let (Some(t), Some(span)) = (&observe.tracer, span) {
        t.end(span, &path, code);
    }
    answer
}

/// One call: `routes` answer it, or its deadline does.
async fn answer(mut routes: Routes, req: Request<Incoming>) -> Response<Body> {
    let limit = match deadline(req.headers()) {
        Ok(d) => d,
        Err(status) => return status.into_http(),
    };
    let answer = routes.call(req.map(Body::new));
    let answer = match limit {
        Some(d) => match tokio::time::timeout(d, answer).await {
            Ok(a) => a,
            Err(_) => {
                return Status::deadline_exceeded("the deadline of the call passed").into_http()
            }
        },
        None => answer.await,
    };
    let Ok(answer) = answer;
    answer
}

/// Serve `routes` on the connections of `incoming` until `shutdown`; then no
/// connection is accepted, the open ones end once their calls are answered,
/// and this returns when they all have.
pub async fn serve<S, IO>(
    routes: Routes,
    observe: Observe,
    incoming: S,
    shutdown: impl Future<Output = ()>,
) where
    S: Stream<Item = std::io::Result<IO>>,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (stop, stopped) = tokio::sync::watch::channel(());
    let mut incoming = std::pin::pin!(incoming);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let io = tokio::select! {
            () = &mut shutdown => break,
            io = incoming.next() => match io {
                Some(Ok(io)) => io,
                Some(Err(e)) => {
                    use velarx_base::ipc::{accept_failure, AcceptFailure, ACCEPT_WAIT};
                    match accept_failure(&e) {
                        AcceptFailure::Retry => tracing::debug!("a connection went away before it was accepted: {e}"),
                        // (out of descriptors: the connection stays queued)
                        AcceptFailure::Wait => {
                            tracing::warn!("cannot accept a connection: {e}");
                            tokio::time::sleep(ACCEPT_WAIT).await;
                        }
                        AcceptFailure::Broken => {
                            tracing::warn!("cannot accept a connection: {e}");
                            break;
                        }
                    }
                    continue;
                }
                None => break,
            },
        };
        let routes = routes.clone();
        let observe = observe.clone();
        let mut stopped = stopped.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let (routes, observe) = (routes.clone(), observe.clone());
                async move { Ok::<_, Infallible>(call(routes, observe, req).await) }
            });
            let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(io), svc);
            let mut conn = std::pin::pin!(conn);
            let ended = tokio::select! {
                r = &mut conn => r,
                _ = stopped.changed() => {
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
            };
            if let Err(e) = ended {
                tracing::debug!("a connection to the CRI socket failed: {e}");
            }
        });
    }
    // (every connection holds a receiver until it ends)
    drop(stopped);
    let _ = stop.send(());
    stop.closed().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(v: &str) -> Result<Option<Duration>, Status> {
        let mut h = hyper::HeaderMap::new();
        h.insert(
            "grpc-timeout",
            hyper::header::HeaderValue::from_bytes(v.as_bytes()).unwrap(),
        );
        deadline(&h)
    }

    #[test]
    fn the_deadline_of_a_call() {
        assert_eq!(deadline(&hyper::HeaderMap::new()).unwrap(), None);
        assert_eq!(of("1m").unwrap(), Some(Duration::from_millis(1)));
        assert_eq!(
            of("99999999H").unwrap(),
            Some(Duration::from_secs(99999999 * 3600))
        );
        assert_eq!(of("2M").unwrap(), Some(Duration::from_secs(120)));
        assert_eq!(of("3S").unwrap(), Some(Duration::from_secs(3)));
        assert_eq!(of("4u").unwrap(), Some(Duration::from_micros(4)));
        assert_eq!(of("5n").unwrap(), Some(Duration::from_nanos(5)));
        for bad in ["", "m", "1", "1x", "123456789S", "-1S", "1.5S", " 1S", "1é"] {
            let e = of(bad).map(|_| ()).unwrap_err();
            assert_eq!(e.code(), tonic::Code::InvalidArgument, "{bad:?}");
        }
    }
}
