// SPDX-License-Identifier: Apache-2.0
//! The metrics of the CRI in the text format of Prometheus: how many calls
//! of each RPC ended with each gRPC code, and how long they took.  The
//! frontend counts a call when its answer starts (for a streaming RPC, when
//! the stream is open); the engine's own metrics are not here.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

/// The upper bounds of the buckets of the duration of a call, in seconds.
const BOUNDS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 60.0,
];

#[derive(Default)]
struct Duration {
    /// The calls up to each bound (not cumulative), then the rest
    buckets: [u64; BOUNDS.len() + 1],
    sum: f64,
    count: u64,
}

#[derive(Default)]
pub struct Metrics {
    /// The calls by RPC and code
    calls: Mutex<BTreeMap<(String, String), u64>>,
    durations: Mutex<BTreeMap<String, Duration>>,
}

impl Metrics {
    /// A call of the RPC `operation` ended with `code` after `seconds`.
    pub fn record(&self, operation: &str, code: tonic::Code, seconds: f64) {
        *self
            .calls
            .lock()
            .expect("the metrics")
            .entry((operation.to_string(), format!("{code:?}")))
            .or_default() += 1;
        let mut durations = self.durations.lock().expect("the metrics");
        let d = durations.entry(operation.to_string()).or_default();
        let slot = BOUNDS
            .iter()
            .position(|b| seconds <= *b)
            .unwrap_or(BOUNDS.len());
        d.buckets[slot] += 1;
        d.sum += seconds;
        d.count += 1;
    }

    /// The metrics as Prometheus reads them.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP velarx_cri_calls_total Calls of the CRI by RPC and gRPC code.\n");
        out.push_str("# TYPE velarx_cri_calls_total counter\n");
        for ((operation, code), n) in self.calls.lock().expect("the metrics").iter() {
            let _ = writeln!(
                out,
                "velarx_cri_calls_total{{operation=\"{operation}\",code=\"{code}\"}} {n}"
            );
        }
        out.push_str(
            "# HELP velarx_cri_call_duration_seconds Time from a call to the start of its answer.\n",
        );
        out.push_str("# TYPE velarx_cri_call_duration_seconds histogram\n");
        for (operation, d) in self.durations.lock().expect("the metrics").iter() {
            let mut seen = 0;
            for (bound, n) in BOUNDS.iter().zip(&d.buckets) {
                seen += n;
                let _ = writeln!(
                    out,
                    "velarx_cri_call_duration_seconds_bucket{{operation=\"{operation}\",le=\"{bound}\"}} {seen}"
                );
            }
            let _ = writeln!(
                out,
                "velarx_cri_call_duration_seconds_bucket{{operation=\"{operation}\",le=\"+Inf\"}} {}\n\
                 velarx_cri_call_duration_seconds_sum{{operation=\"{operation}\"}} {}\n\
                 velarx_cri_call_duration_seconds_count{{operation=\"{operation}\"}} {}",
                d.count, d.sum, d.count
            );
        }
        out
    }
}

/// Answer `GET /metrics` on the connections of `listener`, one task each; any
/// other request is a 404.  A connection that sends no request in the header
/// timeout of hyper (30 seconds) ends.
pub async fn serve(listener: tokio::net::TcpListener, metrics: std::sync::Arc<Metrics>) {
    use http_body_util::Full;
    use hyper::{body::Bytes, Response, StatusCode};
    loop {
        let conn = match listener.accept().await {
            Ok((conn, _)) => conn,
            Err(e) => {
                use velarx_base::ipc::{accept_failure, AcceptFailure, ACCEPT_WAIT};
                match accept_failure(&e) {
                    AcceptFailure::Retry => continue,
                    AcceptFailure::Wait => tokio::time::sleep(ACCEPT_WAIT).await,
                    AcceptFailure::Broken => {
                        tracing::warn!("the metrics cannot accept a connection: {e}");
                        return;
                    }
                }
                continue;
            }
        };
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let metrics = metrics.clone();
                    async move {
                        let (status, body) = if req.uri().path() == "/metrics" {
                            (StatusCode::OK, metrics.render())
                        } else {
                            (StatusCode::NOT_FOUND, "only /metrics\n".to_string())
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "text/plain; version=0.0.4")
                                .body(Full::new(Bytes::from(body)))
                                .expect("a response"),
                        )
                    }
                });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .serve_connection(hyper_util::rt::TokioIo::new(conn), svc)
                .await;
        });
    }
}

/// The name of the RPC of a gRPC path (`/runtime.v1.RuntimeService/RunPodSandbox`).
pub fn operation_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_and_durations_are_counted_by_rpc() {
        let m = Metrics::default();
        m.record("Version", tonic::Code::Ok, 0.001);
        m.record("Version", tonic::Code::Ok, 0.2);
        m.record("Version", tonic::Code::NotFound, 100.0);
        let text = m.render();
        for line in [
            r#"velarx_cri_calls_total{operation="Version",code="Ok"} 2"#,
            r#"velarx_cri_calls_total{operation="Version",code="NotFound"} 1"#,
            r#"velarx_cri_call_duration_seconds_bucket{operation="Version",le="0.005"} 1"#,
            r#"velarx_cri_call_duration_seconds_bucket{operation="Version",le="0.25"} 2"#,
            r#"velarx_cri_call_duration_seconds_bucket{operation="Version",le="60"} 2"#,
            r#"velarx_cri_call_duration_seconds_bucket{operation="Version",le="+Inf"} 3"#,
            r#"velarx_cri_call_duration_seconds_count{operation="Version"} 3"#,
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
    }

    #[test]
    fn the_operation_is_the_last_part_of_the_path() {
        assert_eq!(
            operation_of("/runtime.v1.RuntimeService/RunPodSandbox"),
            "RunPodSandbox"
        );
    }
}
