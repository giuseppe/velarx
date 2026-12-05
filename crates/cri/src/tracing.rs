// SPDX-License-Identifier: Apache-2.0
//! Traces of the calls of the CRI, exported as OTLP over HTTP with JSON
//! (`POST /v1/traces`), as the kubelet's tracing (KubeletTracing) sends its
//! own: one span for each call, a child of the span the caller gave in the
//! `traceparent` header (W3C Trace Context).  A call whose caller says it is
//! not sampled leaves no span.  There is no client library: the spans are
//! written as JSON by hand and posted over a TCP connection per batch, so the
//! binary grows by this file only.  A collector that cannot be reached loses
//! the batch (debug log), the CRI is never slowed by it.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// Spans are sent when this many are waiting, or after the interval.
const BATCH: usize = 128;
const INTERVAL: Duration = Duration::from_secs(5);
/// Spans waiting for the exporter: past it they are dropped.
const QUEUE: usize = 4096;

pub struct Span {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    parent: Option<[u8; 8]>,
    name: String,
    start_ns: u64,
    end_ns: u64,
    code: tonic::Code,
}

/// The place spans are handed to.
pub struct Tracer {
    tx: mpsc::Sender<Span>,
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

fn random<const N: usize>() -> [u8; N] {
    let mut raw = [0u8; N];
    rustix::rand::getrandom(&mut raw, rustix::rand::GetRandomFlags::empty()).expect("getrandom");
    raw
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A call in progress: its place in the trace, from the `traceparent` header
/// of the request.
pub struct Started {
    trace_id: [u8; 16],
    parent: Option<[u8; 8]>,
    start_ns: u64,
}

impl Tracer {
    /// Start exporting to the collector at `address` (an IP and a port).
    pub fn start(address: std::net::SocketAddr) -> Tracer {
        Self::start_every(address, INTERVAL)
    }

    /// `start`, sending what is waiting every `interval`.
    pub fn start_every(address: std::net::SocketAddr, interval: Duration) -> Tracer {
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(export(address, interval, rx));
        Tracer { tx }
    }

    /// The call whose headers are `headers` starts; none when its caller
    /// says it is not sampled.
    pub fn begin(&self, headers: &hyper::HeaderMap) -> Option<Started> {
        let mut trace_id = None;
        let mut parent = None;
        if let Some(v) = headers.get("traceparent").and_then(|v| v.to_str().ok()) {
            let mut parts = v.split('-');
            if let (Some("00"), Some(t), Some(p), Some(f)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            {
                if let (Some(t), Some(p), Some(f)) = (unhex::<16>(t), unhex::<8>(p), unhex::<1>(f))
                {
                    if f[0] & 1 == 0 {
                        return None;
                    }
                    (trace_id, parent) = (Some(t), Some(p));
                }
            }
        }
        Some(Started {
            trace_id: trace_id.unwrap_or_else(random),
            parent,
            start_ns: now_ns(),
        })
    }

    /// The call `started` ended on the RPC at `path` with `code`.
    pub fn end(&self, started: Started, path: &str, code: tonic::Code) {
        // (a full queue loses the span: the exporter is behind)
        let _ = self.tx.try_send(Span {
            trace_id: started.trace_id,
            span_id: random(),
            parent: started.parent,
            name: path.trim_start_matches('/').to_string(),
            start_ns: started.start_ns,
            end_ns: now_ns(),
            code,
        });
    }
}

/// The OTLP document of `spans`.
fn document(spans: &[Span]) -> String {
    let mut out = String::from(
        r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"velarx-cri"}}]},"scopeSpans":[{"scope":{"name":"velarx-cri"},"spans":["#,
    );
    for (i, s) in spans.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            r#"{{"traceId":"{}","spanId":"{}","#,
            hex(&s.trace_id),
            hex(&s.span_id)
        );
        if let Some(p) = &s.parent {
            let _ = write!(out, r#""parentSpanId":"{}","#, hex(p));
        }
        let failed = s.code != tonic::Code::Ok;
        let _ = write!(
            out,
            r#""name":{},"kind":2,"startTimeUnixNano":"{}","endTimeUnixNano":"{}","attributes":[{{"key":"rpc.system","value":{{"stringValue":"grpc"}}}},{{"key":"rpc.grpc.status_code","value":{{"intValue":"{}"}}}}],"status":{{"code":{}}}}}"#,
            serde_json::Value::String(s.name.clone()),
            s.start_ns,
            s.end_ns,
            s.code as i32,
            if failed { 2 } else { 1 }
        );
    }
    out.push_str("]}]}]}");
    out
}

/// Post `body` to `/v1/traces` of the collector and read the status line.
async fn post(address: std::net::SocketAddr, body: &str) -> std::io::Result<String> {
    let mut conn = tokio::net::TcpStream::connect(address).await?;
    let request = format!(
        "POST /v1/traces HTTP/1.1\r\nhost: {address}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    conn.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    conn.take(512).read_to_end(&mut answer).await?;
    Ok(String::from_utf8_lossy(&answer)
        .lines()
        .next()
        .unwrap_or("")
        .to_string())
}

async fn export(address: std::net::SocketAddr, every: Duration, mut rx: mpsc::Receiver<Span>) {
    let mut waiting = Vec::new();
    let mut tick = tokio::time::interval(every);
    loop {
        let full = tokio::select! {
            span = rx.recv() => match span {
                Some(s) => { waiting.push(s); waiting.len() >= BATCH }
                None => return,
            },
            _ = tick.tick() => !waiting.is_empty(),
        };
        if !full {
            continue;
        }
        let spans = std::mem::take(&mut waiting);
        match tokio::time::timeout(INTERVAL, post(address, &document(&spans))).await {
            Ok(Ok(status)) if status.contains(" 200") => {}
            Ok(Ok(status)) => tracing::debug!("the trace collector answered {status:?}"),
            Ok(Err(e)) => tracing::debug!("cannot send the traces to {address}: {e}"),
            Err(_) => tracing::debug!("the trace collector at {address} did not answer in time"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_span_is_an_otlp_json_document() {
        let s = Span {
            trace_id: [1; 16],
            span_id: [2; 8],
            parent: Some([3; 8]),
            name: "runtime.v1.RuntimeService/Version".into(),
            start_ns: 10,
            end_ns: 20,
            code: tonic::Code::NotFound,
        };
        let doc: serde_json::Value = serde_json::from_str(&document(&[s])).unwrap();
        let span = &doc["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"], "01".repeat(16));
        assert_eq!(span["parentSpanId"], "03".repeat(8));
        assert_eq!(span["name"], "runtime.v1.RuntimeService/Version");
        assert_eq!(span["status"]["code"], 2);
        assert_eq!(span["startTimeUnixNano"], "10");
    }

    #[test]
    fn the_traceparent_of_a_caller_decides() {
        let (tx, _rx) = mpsc::channel(1);
        let t = Tracer { tx };
        let with = |v: &str| {
            let mut h = hyper::HeaderMap::new();
            h.insert("traceparent", v.parse().unwrap());
            t.begin(&h)
        };
        let ids = "0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331";
        let s = with(&format!("00-{ids}-01")).unwrap();
        assert_eq!(hex(&s.trace_id), "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(
            s.parent.map(|p| hex(&p)).as_deref(),
            Some("b7ad6b7169203331")
        );
        assert!(with(&format!("00-{ids}-00")).is_none());
        // (a header that is not one: a trace of its own)
        let s = with("garbage").unwrap();
        assert!(s.parent.is_none());
        assert!(t.begin(&hyper::HeaderMap::new()).unwrap().parent.is_none());
    }
}
