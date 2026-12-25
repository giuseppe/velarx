// SPDX-License-Identifier: Apache-2.0
//! The metrics of the CRI in the text format of Prometheus: how many calls
//! of each RPC ended with each gRPC code, and how long they took.  The
//! frontend counts a call when its answer starts (for a streaming RPC, when
//! the stream is open); the engine's own metrics are not here.
//!
//! The series CRI-O has (`server/metrics/metrics.go`) are made of the same
//! counts, named `velarx_cri_*`, and with [`Metrics::with_crio_names`] also
//! `container_runtime_crio_*`, so that the dashboards and alerts made for
//! CRI-O read them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use velarx_base::sync::Locked;

/// The upper bounds of the buckets of the duration of a call, in seconds.
const BOUNDS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 60.0,
];

/// The prefix of the series of velarx, and the one of CRI-O's.
const PREFIX: &str = "velarx_cri_";
const CRIO_PREFIX: &str = "container_runtime_crio_";

/// The calls of one RPC.
#[derive(Default)]
struct Calls {
    /// By gRPC code (its number)
    codes: [u64; 17],
    /// Up to each bound of the duration (not cumulative), then the rest
    buckets: [u64; BOUNDS.len() + 1],
    sum: f64,
    count: u64,
    /// The time of the last one
    last: f64,
}

#[derive(Default)]
pub struct Metrics {
    /// The calls by RPC
    calls: Mutex<BTreeMap<String, Calls>>,
    /// The series of CRI-O are given under its names too
    crio_names: bool,
}

impl Metrics {
    /// Give the series of CRI-O under its names (`container_runtime_crio_*`)
    /// too.
    pub fn with_crio_names(mut self) -> Self {
        self.crio_names = true;
        self
    }

    /// A call of the RPC `operation` ended with `code` after `seconds`.
    pub fn record(&self, operation: &str, code: tonic::Code, seconds: f64) {
        let slot = BOUNDS
            .iter()
            .position(|b| seconds <= *b)
            .unwrap_or(BOUNDS.len());
        let mut calls = self.calls.locked();
        let c = match calls.get_mut(operation) {
            Some(c) => c,
            None => calls.entry(operation.to_string()).or_default(),
        };
        if let Some(n) = c.codes.get_mut(code as usize) {
            *n += 1;
        }
        c.buckets[slot] += 1;
        c.sum += seconds;
        c.count += 1;
        c.last = seconds;
    }

    /// The metrics as Prometheus reads them.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let calls = self.calls.locked();
        out.push_str("# HELP velarx_cri_calls_total Calls of the CRI by RPC and gRPC code.\n");
        out.push_str("# TYPE velarx_cri_calls_total counter\n");
        for (operation, c) in calls.iter() {
            for (code, n) in c.codes.iter().enumerate().filter(|(_, n)| **n > 0) {
                let _ = writeln!(
                    out,
                    "velarx_cri_calls_total{{operation=\"{operation}\",code=\"{:?}\"}} {n}",
                    tonic::Code::from_i32(code as i32)
                );
            }
        }
        out.push_str(
            "# HELP velarx_cri_call_duration_seconds Time from a call to the start of its answer.\n",
        );
        out.push_str("# TYPE velarx_cri_call_duration_seconds histogram\n");
        for (operation, c) in calls.iter() {
            let mut seen = 0;
            for (bound, n) in BOUNDS.iter().zip(&c.buckets) {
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
                c.count, c.sum, c.count
            );
        }
        drop(calls);
        self.render_crio(&mut out, PREFIX);
        if self.crio_names {
            self.render_crio(&mut out, CRIO_PREFIX);
        }
        out
    }

    /// The series CRI-O has, their names starting with `prefix`.
    fn render_crio(&self, out: &mut String, prefix: &str) {
        let calls = self.calls.locked();
        header(
            out,
            prefix,
            "operations_total",
            "counter",
            "Calls of the CRI by RPC.",
        );
        for (operation, c) in calls.iter() {
            let _ = writeln!(
                out,
                "{prefix}operations_total{{operation=\"{operation}\"}} {}",
                c.count
            );
        }
        header(
            out,
            prefix,
            "operations_errors_total",
            "counter",
            "Calls of the CRI by RPC that ended with an error.",
        );
        for (operation, c) in calls.iter() {
            let _ = writeln!(
                out,
                "{prefix}operations_errors_total{{operation=\"{operation}\"}} {}",
                c.count - c.codes[tonic::Code::Ok as usize]
            );
        }
        header(
            out,
            prefix,
            "operations_latency_seconds",
            "gauge",
            "Time from the last call of the RPC to the start of its answer.",
        );
        for (operation, c) in calls.iter() {
            let _ = writeln!(
                out,
                "{prefix}operations_latency_seconds{{operation=\"{operation}\"}} {}",
                c.last
            );
        }
    }
}

fn header(out: &mut String, prefix: &str, name: &str, kind: &str, help: &str) {
    let _ = writeln!(
        out,
        "# HELP {prefix}{name} {help}\n# TYPE {prefix}{name} {kind}"
    );
}

/// Answer `GET /metrics` on the connections of `incoming` (of a TCP or a
/// unix socket), one task each; any other request is a 404.  A connection
/// that sends no request in the header timeout of hyper (30 seconds) ends.
pub async fn serve<S, IO>(incoming: S, metrics: std::sync::Arc<Metrics>)
where
    S: futures::Stream<Item = std::io::Result<IO>>,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use futures::StreamExt;
    use http_body_util::Full;
    use hyper::{body::Bytes, Response, StatusCode};
    let mut incoming = std::pin::pin!(incoming);
    while let Some(conn) = incoming.next().await {
        let conn = match conn {
            Ok(conn) => conn,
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

    /// The lines of `text` that start with `prefix`, in their order.
    fn lines_of<'a>(text: &'a str, prefix: &str) -> Vec<&'a str> {
        text.lines().filter(|l| l.starts_with(prefix)).collect()
    }

    #[test]
    fn the_series_of_crio_are_made_of_the_calls() {
        let m = Metrics::default();
        m.record("Version", tonic::Code::Ok, 0.5);
        m.record("Version", tonic::Code::Ok, 0.25);
        m.record("PullImage", tonic::Code::NotFound, 2.0);
        m.record("PullImage", tonic::Code::Ok, 3.0);
        m.record("PullImage", tonic::Code::Unavailable, 1.5);
        let text = m.render();
        assert_eq!(
            lines_of(&text, "velarx_cri_operations"),
            [
                r#"velarx_cri_operations_total{operation="PullImage"} 3"#,
                r#"velarx_cri_operations_total{operation="Version"} 2"#,
                r#"velarx_cri_operations_errors_total{operation="PullImage"} 2"#,
                r#"velarx_cri_operations_errors_total{operation="Version"} 0"#,
                r#"velarx_cri_operations_latency_seconds{operation="PullImage"} 1.5"#,
                r#"velarx_cri_operations_latency_seconds{operation="Version"} 0.25"#,
            ]
        );
        assert!(text.contains(
            "# HELP velarx_cri_operations_total Calls of the CRI by RPC.\n\
             # TYPE velarx_cri_operations_total counter\n"
        ));
        assert!(text.contains("# TYPE velarx_cri_operations_latency_seconds gauge\n"));
        // (CRI-O's names only when asked for)
        assert!(!text.contains("container_runtime_crio_"));
    }

    #[test]
    fn the_names_of_crio_give_the_same_series() {
        let m = Metrics::default().with_crio_names();
        m.record("Version", tonic::Code::Internal, 0.5);
        let text = m.render();
        let ours: Vec<String> = lines_of(&text, "velarx_cri_operations")
            .iter()
            .map(|l| l.replacen("velarx_cri_", "container_runtime_crio_", 1))
            .collect();
        assert_eq!(lines_of(&text, "container_runtime_crio_"), ours);
        assert_eq!(
            lines_of(&text, "container_runtime_crio_"),
            [
                r#"container_runtime_crio_operations_total{operation="Version"} 1"#,
                r#"container_runtime_crio_operations_errors_total{operation="Version"} 1"#,
                r#"container_runtime_crio_operations_latency_seconds{operation="Version"} 0.5"#,
            ]
        );
        assert!(text.contains("# TYPE container_runtime_crio_operations_errors_total counter\n"));
    }

    #[test]
    fn the_operation_is_the_last_part_of_the_path() {
        assert_eq!(
            operation_of("/runtime.v1.RuntimeService/RunPodSandbox"),
            "RunPodSandbox"
        );
    }
}
