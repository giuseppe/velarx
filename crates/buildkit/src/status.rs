// SPDX-License-Identifier: Apache-2.0
//! The progress of a build as BuildKit's clients show it: the events of a
//! velarx build ([`BuildEvent`]) as `StatusResponse`s, a vertex for each
//! step (named `[N/TOTAL] INSTRUCTION`), the output of a step as its logs,
//! the blobs that move as the statuses of the step.

use crate::proto::moby::buildkit::v1::{StatusResponse, Vertex, VertexLog, VertexStatus};
use prost_types::Timestamp;
use sha2::Digest;
use std::collections::HashMap;
use velarx_proto::buildspec::{BuildEvent, BuildEventKind, BuildStream};

/// The time now, as the messages carry it.
pub(crate) fn now() -> Timestamp {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    Timestamp {
        seconds: t.as_secs() as i64,
        nanos: t.subsec_nanos() as i32,
    }
}

/// The vertexes of one build.
pub(crate) struct Progress {
    /// The ref of the build: the digests of its vertexes are of it
    job: String,
    /// The number of steps, once the build told it
    total: u64,
    /// The vertex that runs, and its number (0: the build before its
    /// first step)
    current: Option<(u64, Vertex)>,
    /// When each blob of a step started to move
    started: HashMap<String, Timestamp>,
}

impl Progress {
    pub(crate) fn new(job: &str) -> Self {
        Self {
            job: job.to_string(),
            total: 0,
            current: None,
            started: HashMap::new(),
        }
    }

    fn digest(&self, n: u64) -> String {
        let sum = sha2::Sha256::digest(format!("velarx build {} step {n}", self.job));
        format!("sha256:{}", hex::encode(sum))
    }

    /// Start the vertex `n` named `name`: the vertex that ran before it,
    /// completed, then it.
    fn start(&mut self, n: u64, name: String, at: Timestamp) -> Vec<Vertex> {
        let mut out: Vec<Vertex> = self.complete(None, at).into_iter().collect();
        let v = Vertex {
            digest: self.digest(n),
            name,
            started: Some(at),
            ..Default::default()
        };
        out.push(v.clone());
        self.current = Some((n, v));
        self.started.clear();
        out
    }

    /// The vertex that runs, completed (with `error`).
    fn complete(&mut self, error: Option<&str>, at: Timestamp) -> Option<Vertex> {
        let (_, mut v) = self.current.take()?;
        v.completed = Some(at);
        v.error = error.unwrap_or_default().to_string();
        Some(v)
    }

    /// The vertex output goes to: the one that runs, else one for what
    /// the build says before its first step.
    fn vertex(&mut self, at: Timestamp, out: &mut StatusResponse) -> String {
        if let Some((_, v)) = &self.current {
            return v.digest.clone();
        }
        out.vertexes
            .extend(self.start(0, "[internal] build".to_string(), at));
        self.digest(0)
    }

    /// What a client is told of `ev` at the time `at`: nothing for an
    /// event it does not show.
    pub(crate) fn event(&mut self, ev: &BuildEvent, at: Timestamp) -> Option<StatusResponse> {
        let mut out = StatusResponse::default();
        match ev.kind {
            BuildEventKind::Started => {
                self.total = ev.step;
                return None;
            }
            BuildEventKind::Step => {
                let name = if self.total > 0 {
                    format!("[{}/{}] {}", ev.step, self.total, ev.text)
                } else {
                    ev.text.clone()
                };
                out.vertexes = self.start(ev.step.max(1), name, at);
            }
            BuildEventKind::Output | BuildEventKind::Platform => {
                let vertex = self.vertex(at, &mut out);
                let mut msg = ev.text.clone().into_bytes();
                if !msg.ends_with(b"\n") {
                    msg.push(b'\n');
                }
                out.logs.push(VertexLog {
                    vertex,
                    timestamp: Some(at),
                    stream: match ev.stream {
                        BuildStream::Stderr => 2,
                        _ => 1,
                    },
                    msg,
                });
            }
            BuildEventKind::Progress => {
                let p = ev.progress.as_ref()?;
                let vertex = self.vertex(at, &mut out);
                let id = if p.layer.is_empty() {
                    p.message.clone()
                } else {
                    p.layer.clone()
                };
                let started = *self.started.entry(id.clone()).or_insert(at);
                out.statuses.push(VertexStatus {
                    name: if p.message.is_empty() {
                        id.clone()
                    } else {
                        p.message.clone()
                    },
                    id,
                    vertex,
                    current: i64::try_from(p.current_bytes).unwrap_or(i64::MAX),
                    total: i64::try_from(p.total_bytes).unwrap_or(i64::MAX),
                    timestamp: Some(at),
                    started: Some(started),
                    completed: p.complete.then_some(at),
                });
            }
            BuildEventKind::Credentials => return None,
            BuildEventKind::Complete => {
                out.vertexes.extend(self.complete(None, at));
            }
            BuildEventKind::Error => {
                if self.current.is_none() {
                    self.vertex(at, &mut out);
                    out.vertexes.clear();
                }
                out.vertexes.extend(self.complete(Some(&ev.text), at));
            }
        }
        (!(out.vertexes.is_empty() && out.logs.is_empty() && out.statuses.is_empty()))
            .then_some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_proto::workload::TransferProgress;

    fn ev(kind: BuildEventKind, step: u64, text: &str) -> BuildEvent {
        BuildEvent {
            kind,
            step,
            text: text.into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_steps_are_vertexes_and_their_output_logs() {
        let at = |s| Timestamp {
            seconds: s,
            nanos: 0,
        };
        let mut p = Progress::new("ref1");
        assert!(p
            .event(&ev(BuildEventKind::Started, 2, ""), at(1))
            .is_none());
        let first = p
            .event(&ev(BuildEventKind::Step, 1, "FROM alpine"), at(2))
            .unwrap();
        assert_eq!(first.vertexes.len(), 1);
        let v1 = first.vertexes[0].clone();
        assert_eq!(v1.name, "[1/2] FROM alpine");
        assert!(v1.digest.starts_with("sha256:") && v1.started == Some(at(2)));
        let mut out = ev(BuildEventKind::Output, 1, "hello");
        out.stream = BuildStream::Stderr;
        let log = p.event(&out, at(3)).unwrap();
        assert_eq!(log.logs[0].vertex, v1.digest);
        assert_eq!(log.logs[0].stream, 2);
        assert_eq!(log.logs[0].msg, b"hello\n");
        let mut blob = ev(BuildEventKind::Progress, 1, "");
        blob.progress = Some(TransferProgress {
            layer: "sha256:aa".into(),
            current_bytes: 5,
            total_bytes: 10,
            ..Default::default()
        });
        let s = p.event(&blob, at(4)).unwrap();
        assert_eq!(s.statuses[0].id, "sha256:aa");
        assert_eq!((s.statuses[0].current, s.statuses[0].total), (5, 10));
        assert_eq!(s.statuses[0].completed, None);
        let second = p
            .event(&ev(BuildEventKind::Step, 2, "RUN x"), at(5))
            .unwrap();
        // the first completed, the second started
        assert_eq!(second.vertexes.len(), 2);
        assert_eq!(second.vertexes[0].digest, v1.digest);
        assert_eq!(second.vertexes[0].completed, Some(at(5)));
        assert_eq!(second.vertexes[1].name, "[2/2] RUN x");
        assert_ne!(second.vertexes[1].digest, v1.digest);
        let failed = p
            .event(&ev(BuildEventKind::Error, 0, "exit 1"), at(6))
            .unwrap();
        assert_eq!(failed.vertexes.len(), 1);
        assert_eq!(failed.vertexes[0].error, "exit 1");
        assert_eq!(failed.vertexes[0].completed, Some(at(6)));
        // what has no vertex of its own
        assert!(p
            .event(&ev(BuildEventKind::Credentials, 0, ""), at(7))
            .is_none());
    }

    #[test]
    fn what_comes_before_a_step_has_a_vertex_of_its_own() {
        let at = Timestamp::default();
        let mut p = Progress::new("ref2");
        let said = p
            .event(&ev(BuildEventKind::Output, 0, "pulling\n"), at)
            .unwrap();
        assert_eq!(said.vertexes[0].name, "[internal] build");
        assert_eq!(said.logs[0].msg, b"pulling\n");
        assert_eq!(said.logs[0].vertex, said.vertexes[0].digest);
        let done = p
            .event(&ev(BuildEventKind::Complete, 0, "sha256:x"), at)
            .unwrap();
        assert_eq!(done.vertexes[0].digest, said.vertexes[0].digest);
        assert!(done.vertexes[0].completed.is_some() && done.vertexes[0].error.is_empty());
        // an error before any step
        let mut p = Progress::new("ref3");
        let failed = p
            .event(&ev(BuildEventKind::Error, 0, "no FROM"), at)
            .unwrap();
        assert_eq!(failed.vertexes.len(), 1);
        assert_eq!(failed.vertexes[0].error, "no FROM");
    }
}
