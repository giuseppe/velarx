// SPDX-License-Identifier: Apache-2.0
//! The metrics of the CRI in the text format of Prometheus: how many calls
//! of each RPC ended with each gRPC code, and how long they took (the
//! frontend counts a call when its answer starts, for a streaming RPC when
//! the stream is open); the pulls of `PullImage`; and what the events of the
//! engine tell of the containers of the CRI (OOM kills, lost monitors, the
//! calls of the seccomp notifier, the events missed).  The engine's own
//! metrics are not here.
//!
//! The series CRI-O has (`server/metrics/metrics.go`) are made of the same
//! counts, named `velarx_cri_*`, and with [`Metrics::with_crio_names`] also
//! `container_runtime_crio_*`, so that the dashboards and alerts made for
//! CRI-O read them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use velarx_base::sync::Locked;
use velarx_proto::workload::{TransferStats, SOURCE_STORE};

/// The upper bounds of the buckets of the duration of a call, in seconds.
const BOUNDS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 60.0,
];

/// The upper bounds of the buckets of the size of a layer, in bytes
/// (CRI-O's).
const LAYER_BOUNDS: [u64; 11] = [
    1_000,
    1_000_000,
    10_000_000,
    50_000_000,
    100_000_000,
    200_000_000,
    300_000_000,
    400_000_000,
    500_000_000,
    1_000_000_000,
    10_000_000_000,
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

/// The pulls of `PullImage`.
#[derive(Default)]
struct Pulls {
    succeeded: u64,
    /// The pulls that failed by the gRPC code of their error
    failed: BTreeMap<String, u64>,
    /// The bytes fetched, and those the store had already
    bytes: u64,
    skipped_bytes: u64,
    /// The layers the store had already
    layers_reused: u64,
    /// The layers fetched, up to each bound of their size (not
    /// cumulative), then the rest
    layer_sizes: [u64; LAYER_BOUNDS.len() + 1],
    layer_bytes: u64,
    layers: u64,
}

/// What happened to the containers of the CRI.
#[derive(Default)]
struct Containers {
    /// Killed by the kernel for lack of memory
    oom: u64,
    /// The same by the name of the container, while it is there
    oom_by_name: BTreeMap<String, u64>,
    /// The events of the engine its follows missed
    events_dropped: u64,
    /// The monitors that were gone while their container ran, by the name
    /// of the container, while it is there
    monitors_lost: BTreeMap<String, u64>,
    /// The calls the seccomp notifier answered, by the name of the
    /// container and the call, while it is there
    seccomp: BTreeMap<(String, String), Notified>,
}

/// The calls of one name the seccomp notifier of a container answered.
#[derive(Default)]
struct Notified {
    /// The count its monitor told last
    told: u64,
    total: u64,
}

#[derive(Default)]
pub struct Metrics {
    /// The calls by RPC
    calls: Mutex<BTreeMap<String, Calls>>,
    pulls: Mutex<Pulls>,
    containers: Mutex<Containers>,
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

    /// A pull of `PullImage` gave an image; `stats`: what it fetched and
    /// what the store had already.
    pub fn pulled(&self, stats: &TransferStats) {
        let store = stats.from(SOURCE_STORE).0;
        let fetched = stats
            .by_source
            .iter()
            .filter(|s| s.name != SOURCE_STORE)
            .map(|s| s.bytes)
            .sum::<u64>();
        let mut p = self.pulls.locked();
        p.succeeded += 1;
        p.bytes += fetched;
        p.skipped_bytes += store;
        p.layers_reused += stats.layers_cached;
        for size in &stats.layer_sizes {
            let slot = LAYER_BOUNDS
                .iter()
                .position(|b| size <= b)
                .unwrap_or(LAYER_BOUNDS.len());
            p.layer_sizes[slot] += 1;
            p.layer_bytes += size;
            p.layers += 1;
        }
    }

    /// A pull of `PullImage` failed with `code`.
    pub fn pull_failed(&self, code: tonic::Code) {
        *self
            .pulls
            .locked()
            .failed
            .entry(format!("{code:?}"))
            .or_default() += 1;
    }

    /// The kernel killed the container `name` for lack of memory.
    pub fn oom_killed(&self, name: &str) {
        let mut c = self.containers.locked();
        c.oom += 1;
        *c.oom_by_name.entry(name.to_string()).or_default() += 1;
    }

    /// A follow of the events of the engine missed `n`.
    pub fn events_missed(&self, n: u64) {
        self.containers.locked().events_dropped += n;
    }

    /// The monitor of the container `name` was gone while it ran.
    pub fn monitor_lost(&self, name: &str) {
        *self
            .containers
            .locked()
            .monitors_lost
            .entry(name.to_string())
            .or_default() += 1;
    }

    /// The seccomp notifier of the container `name` answered the call
    /// `syscall`, `times` times so far as its monitor counts (a count lower
    /// than the last one told is of a new monitor, which counts from 1).
    pub fn seccomp_notified(&self, name: &str, syscall: &str, times: u64) {
        let mut c = self.containers.locked();
        let n = c
            .seccomp
            .entry((name.to_string(), syscall.to_string()))
            .or_default();
        n.total += if times > n.told {
            times - n.told
        } else {
            times
        };
        n.told = times;
    }

    /// The container `name` was removed: its series go.
    pub fn forget(&self, name: &str) {
        let mut c = self.containers.locked();
        c.oom_by_name.remove(name);
        c.monitors_lost.remove(name);
        c.seccomp.retain(|(n, _), _| n != name);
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
        drop(calls);
        let p = self.pulls.locked();
        counter(
            out,
            prefix,
            "image_pulls_success_total",
            "Pulls of PullImage that gave an image.",
            p.succeeded,
        );
        header(
            out,
            prefix,
            "image_pulls_failure_total",
            "counter",
            "Pulls of PullImage that failed, by the gRPC code of the error.",
        );
        for (error, n) in &p.failed {
            let _ = writeln!(
                out,
                "{prefix}image_pulls_failure_total{{error=\"{error}\"}} {n}"
            );
        }
        counter(
            out,
            prefix,
            "image_pulls_bytes_total",
            "Bytes the pulls of PullImage fetched.",
            p.bytes,
        );
        counter(
            out,
            prefix,
            "image_pulls_skipped_bytes_total",
            "Bytes of the pulls of PullImage that the store had already.",
            p.skipped_bytes,
        );
        counter(
            out,
            prefix,
            "image_layer_reuse_total",
            "Layers of the pulls of PullImage that the store had already.",
            p.layers_reused,
        );
        header(
            out,
            prefix,
            "image_pulls_layer_size",
            "histogram",
            "Sizes of the layers the pulls of PullImage fetched, in bytes.",
        );
        let mut seen = 0;
        for (bound, n) in LAYER_BOUNDS.iter().zip(&p.layer_sizes) {
            seen += n;
            let _ = writeln!(
                out,
                "{prefix}image_pulls_layer_size_bucket{{le=\"{bound}\"}} {seen}"
            );
        }
        let _ = writeln!(
            out,
            "{prefix}image_pulls_layer_size_bucket{{le=\"+Inf\"}} {}\n\
             {prefix}image_pulls_layer_size_sum {}\n\
             {prefix}image_pulls_layer_size_count {}",
            p.layers, p.layer_bytes, p.layers
        );
        drop(p);
        let c = self.containers.locked();
        counter(
            out,
            prefix,
            "containers_oom_total",
            "Containers the kernel killed for lack of memory.",
            c.oom,
        );
        header(
            out,
            prefix,
            "containers_oom_count_total",
            "counter",
            "Containers the kernel killed for lack of memory, by the name of the container.",
        );
        for (name, n) in &c.oom_by_name {
            let _ = writeln!(
                out,
                "{prefix}containers_oom_count_total{{name=\"{}\"}} {n}",
                escaped(name)
            );
        }
        counter(
            out,
            prefix,
            "containers_events_dropped_total",
            "Events of the engine that the follows of the frontend (GetContainerEvents, its own) were too slow to read.",
            c.events_dropped,
        );
        header(
            out,
            prefix,
            "containers_stopped_monitor_count",
            "counter",
            "Monitors that were gone while their container ran, by the name of the container.",
        );
        for (name, n) in &c.monitors_lost {
            let _ = writeln!(
                out,
                "{prefix}containers_stopped_monitor_count{{name=\"{}\"}} {n}",
                escaped(name)
            );
        }
        header(
            out,
            prefix,
            "containers_seccomp_notifier_count_total",
            "counter",
            "Calls the seccomp notifier answered (the profile denies them), by the name of the container and the call.",
        );
        for ((name, syscall), n) in &c.seccomp {
            let _ = writeln!(
                out,
                "{prefix}containers_seccomp_notifier_count_total{{name=\"{}\",syscall=\"{}\"}} {}",
                escaped(name),
                escaped(syscall),
                n.total
            );
        }
    }
}

/// `value` as the value of a label.
fn escaped(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// A counter without labels.
fn counter(out: &mut String, prefix: &str, name: &str, help: &str, n: u64) {
    header(out, prefix, name, "counter", help);
    let _ = writeln!(out, "{prefix}{name} {n}");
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
        assert_eq!(lines_of(&text, "container_runtime_crio_operations"), ours);
        assert_eq!(
            lines_of(&text, "container_runtime_crio_operations"),
            [
                r#"container_runtime_crio_operations_total{operation="Version"} 1"#,
                r#"container_runtime_crio_operations_errors_total{operation="Version"} 1"#,
                r#"container_runtime_crio_operations_latency_seconds{operation="Version"} 0.5"#,
            ]
        );
        assert!(text.contains("# TYPE container_runtime_crio_operations_errors_total counter\n"));
    }

    #[test]
    fn the_pulls_are_counted() {
        use velarx_proto::workload::BySource;
        let m = Metrics::default().with_crio_names();
        let text = m.render();
        // (the counters without labels are there before anything happens)
        assert_eq!(
            lines_of(&text, "velarx_cri_image_"),
            [
                "velarx_cri_image_pulls_success_total 0",
                "velarx_cri_image_pulls_bytes_total 0",
                "velarx_cri_image_pulls_skipped_bytes_total 0",
                "velarx_cri_image_layer_reuse_total 0",
                r#"velarx_cri_image_pulls_layer_size_bucket{le="1000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="1000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="10000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="50000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="100000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="200000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="300000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="400000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="500000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="1000000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="10000000000"} 0"#,
                r#"velarx_cri_image_pulls_layer_size_bucket{le="+Inf"} 0"#,
                "velarx_cri_image_pulls_layer_size_sum 0",
                "velarx_cri_image_pulls_layer_size_count 0",
            ]
        );
        let source = |name: &str, bytes| BySource {
            name: name.into(),
            bytes,
            files: 1,
        };
        m.pulled(&TransferStats {
            by_source: vec![
                source("registry", 1000),
                source(SOURCE_STORE, 300),
                source("mirror", 20),
            ],
            layers_cached: 2,
            duration_ms: 5,
            layer_sizes: vec![999, 1000, 1001, 50_000_000, 20_000_000_000],
        });
        m.pulled(&TransferStats {
            by_source: vec![source("registry", 5)],
            ..Default::default()
        });
        m.pull_failed(tonic::Code::NotFound);
        m.pull_failed(tonic::Code::Unauthenticated);
        m.pull_failed(tonic::Code::NotFound);
        let text = m.render();
        let lines = [
            "velarx_cri_image_pulls_success_total 2",
            r#"velarx_cri_image_pulls_failure_total{error="NotFound"} 2"#,
            r#"velarx_cri_image_pulls_failure_total{error="Unauthenticated"} 1"#,
            "velarx_cri_image_pulls_bytes_total 1025",
            "velarx_cri_image_pulls_skipped_bytes_total 300",
            "velarx_cri_image_layer_reuse_total 2",
            r#"velarx_cri_image_pulls_layer_size_bucket{le="1000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="1000000"} 3"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="10000000"} 3"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="50000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="100000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="200000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="300000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="400000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="500000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="1000000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="10000000000"} 4"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="+Inf"} 5"#,
            "velarx_cri_image_pulls_layer_size_sum 20050003000",
            "velarx_cri_image_pulls_layer_size_count 5",
        ];
        assert_eq!(lines_of(&text, "velarx_cri_image_"), lines);
        let crio: Vec<String> = lines
            .iter()
            .map(|l| l.replacen("velarx_cri_", "container_runtime_crio_", 1))
            .collect();
        assert_eq!(lines_of(&text, "container_runtime_crio_image_"), crio);
        assert!(text.contains(
            "# HELP velarx_cri_image_pulls_success_total Pulls of PullImage that gave an image.\n\
             # TYPE velarx_cri_image_pulls_success_total counter\n"
        ));
        assert!(text.contains("# TYPE velarx_cri_image_pulls_layer_size histogram\n"));
    }

    #[test]
    fn what_happens_to_the_containers_is_counted() {
        let m = Metrics::default().with_crio_names();
        m.oom_killed("k8s_web_p_ns_uid_0");
        m.oom_killed("k8s_web_p_ns_uid_0");
        m.oom_killed("k8s_db_p_ns_uid_1");
        m.oom_killed("a \"quoted\" \\ name\n");
        m.events_missed(3);
        m.events_missed(2);
        m.monitor_lost("k8s_web_p_ns_uid_0");
        m.monitor_lost("k8s_db_p_ns_uid_1");
        m.monitor_lost("k8s_web_p_ns_uid_0");
        // (the monitor tells the first call and each power of two; a new
        // monitor counts from 1 again)
        for times in [1, 2, 4, 8, 1, 2] {
            m.seccomp_notified("k8s_web_p_ns_uid_0", "mkdir", times);
        }
        m.seccomp_notified("k8s_web_p_ns_uid_0", "syscall 999", 1);
        m.seccomp_notified("k8s_db_p_ns_uid_1", "mkdir", 1);
        let text = m.render();
        let lines = [
            "velarx_cri_containers_oom_total 4",
            r#"velarx_cri_containers_oom_count_total{name="a \"quoted\" \\ name\n"} 1"#,
            r#"velarx_cri_containers_oom_count_total{name="k8s_db_p_ns_uid_1"} 1"#,
            r#"velarx_cri_containers_oom_count_total{name="k8s_web_p_ns_uid_0"} 2"#,
            "velarx_cri_containers_events_dropped_total 5",
            r#"velarx_cri_containers_stopped_monitor_count{name="k8s_db_p_ns_uid_1"} 1"#,
            r#"velarx_cri_containers_stopped_monitor_count{name="k8s_web_p_ns_uid_0"} 2"#,
            r#"velarx_cri_containers_seccomp_notifier_count_total{name="k8s_db_p_ns_uid_1",syscall="mkdir"} 1"#,
            r#"velarx_cri_containers_seccomp_notifier_count_total{name="k8s_web_p_ns_uid_0",syscall="mkdir"} 10"#,
            r#"velarx_cri_containers_seccomp_notifier_count_total{name="k8s_web_p_ns_uid_0",syscall="syscall 999"} 1"#,
        ];
        assert_eq!(lines_of(&text, "velarx_cri_containers_"), lines);
        let crio: Vec<String> = lines
            .iter()
            .map(|l| l.replacen("velarx_cri_", "container_runtime_crio_", 1))
            .collect();
        assert_eq!(lines_of(&text, "container_runtime_crio_containers_"), crio);
        // (a container that is removed takes its series, not the total)
        m.forget("k8s_web_p_ns_uid_0");
        m.forget("a \"quoted\" \\ name\n");
        assert_eq!(
            lines_of(&m.render(), "velarx_cri_containers_"),
            [
                "velarx_cri_containers_oom_total 4",
                r#"velarx_cri_containers_oom_count_total{name="k8s_db_p_ns_uid_1"} 1"#,
                "velarx_cri_containers_events_dropped_total 5",
                r#"velarx_cri_containers_stopped_monitor_count{name="k8s_db_p_ns_uid_1"} 1"#,
                r#"velarx_cri_containers_seccomp_notifier_count_total{name="k8s_db_p_ns_uid_1",syscall="mkdir"} 1"#,
            ]
        );
    }

    #[test]
    fn the_operation_is_the_last_part_of_the_path() {
        assert_eq!(
            operation_of("/runtime.v1.RuntimeService/RunPodSandbox"),
            "RunPodSandbox"
        );
    }
}
