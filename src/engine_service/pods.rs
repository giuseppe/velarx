// SPDX-License-Identifier: Apache-2.0
//! The calls on pods.

use super::*;

pub(super) async fn create(
    engine: &Engine,
    spec: u32,
    fds: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    let spec = document_of(fds, spec, MAX_POD_SPEC, "a pod spec").await?;
    let spec = velarx_core::services::PodSpec::from_document(&spec)
        // (podman's words of a spec it refuses, as they are)
        .map_err(EngineError::invalid)?;
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::create_spec(&state, spec)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn exists(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::exists_of(&state, &name).await.map(|_| Ack {})
        })
        .await
}

pub(super) async fn update(
    engine: &Engine,
    name: String,
    resources: PodResources,
) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::update_of(&state, &name, resources)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn run(
    engine: &Engine,
    name: String,
    op: PodAction,
    timeout: Option<u64>,
    signal: Option<String>,
    verify_image: Vec<String>,
    service: Option<bool>,
) -> Result<PodRan, EngineError> {
    // (a start of the service manager has no command line: the
    // engine goes by the records)
    let verify = match start_check(verify_image, service, None)? {
        velarx_core::services::StartCheck::User { digests, .. } => Some(digests),
        _ => None,
    };
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::run_named(&state, &name, op, timeout, signal.as_deref(), verify)
                .await
                .map(|ran| match ran {
                    Some((id, errors)) => PodRan {
                        changed: true,
                        id,
                        errors,
                    },
                    None => PodRan {
                        changed: false,
                        id: String::new(),
                        errors: Vec::new(),
                    },
                })
        })
        .await
}

pub(super) async fn remove(
    engine: &Engine,
    name: String,
    force: bool,
    timeout: Option<u64>,
) -> Result<PodRemoved, EngineError> {
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::remove_named(&state, &name, force, timeout)
                .await
                .map(|(id, removed, warnings)| PodRemoved {
                    id,
                    removed,
                    warnings,
                })
        })
        .await
}

pub(super) async fn top(
    engine: &Engine,
    name: String,
    ps_args: Vec<String>,
) -> Result<Processes, EngineError> {
    bounded(&ps_args)?;
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::processes_of(&state, &name, &ps_args)
                .await
                .map(|top| Processes {
                    titles: top.titles,
                    processes: top.processes,
                })
        })
        .await
}

pub(super) async fn prune(engine: &Engine) -> Result<Pruned, EngineError> {
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::prune_of(&state).await
        })
        .await
        .map(|removed| Pruned { removed })
}

pub(super) async fn logs(
    engine: &Engine,
    more: bool,
    name: String,
    opts: PodLogOptions,
) -> impl futures::Stream<Item = Result<zlink::Reply<PodLogListed>, EngineError>> + Unpin {
    use futures::StreamExt;
    let failed = refused::<PodLogListed>;
    if let Err(e) = needs_more(more, "PodLogs answers one line a reply: call it with more") {
        return failed(e);
    }
    if opts.containers.len() > MAX_PAIRS {
        return failed(EngineError::invalid(format!(
            "at most {MAX_PAIRS} containers in a call"
        )));
    }
    let follow = opts.follow;
    let state = engine.state.clone();
    let q = crate::api::ops::pod::LogsQuery {
        since_ns: opts.since_ns,
        until_ns: opts.until_ns,
        tail: opts.tail.and_then(|n| u64::try_from(n).ok()),
        containers: opts.containers,
    };
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let kept: Result<(), EngineError> = if follow {
        match crate::api::ops::pod::follow_logs(&state, &name, &q).await {
            Ok(lines) => {
                // (the task ends when the client goes: the stream is
                // dropped, and with it the receiver)
                let busy = engine.holds.busy();
                engine.runtime.spawn(async move {
                    let _busy = busy;
                    let mut lines = Box::pin(lines);
                    loop {
                        let next = tokio::select! {
                            next = lines.next() => next,
                            () = tx.closed() => break,
                        };
                        let Some(entry) = next else { break };
                        if tx.send(pod_log_line(entry)).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(())
            }
            Err(e) => Err(op_error(ErrorKind::Pod, e)),
        }
    } else {
        match crate::api::ops::pod::logs(&state, &name, &q).await {
            Ok(entries) => {
                engine.runtime.spawn(async move {
                    for entry in entries {
                        if tx.send(pod_log_line(entry)).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(())
            }
            Err(e) => Err(op_error(ErrorKind::Pod, e)),
        }
    };
    if let Err(e) = kept {
        return failed(e);
    }
    let reply = |line: Option<PodLogLine>,
                 continues: bool|
     -> Result<zlink::Reply<PodLogListed>, EngineError> {
        Ok(zlink::Reply::new(Some(PodLogListed { line })).set_continues(Some(continues)))
    };
    let taken = futures::stream::iter(follow.then(|| reply(None, true)));
    let lines = futures::stream::unfold(rx, move |mut rx| async move {
        let line = rx.recv().await?;
        Some((reply(Some(line), true), rx))
    });
    let end = futures::stream::once(std::future::ready(reply(None, false)));
    Box::pin(taken.chain(lines).chain(end))
}

pub(super) async fn metrics_list(
    engine: &Engine,
    more: bool,
    name: Option<String>,
) -> impl futures::Stream<Item = Result<zlink::Reply<PodMetricsListed>, EngineError>> + Unpin {
    let listed = engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods_metrics(&state, name.as_deref()).await
        })
        .await;
    list_replies(more, "PodMetricsList", listed, |pod| PodMetricsListed {
        pod,
    })
}

pub(super) async fn inspect(engine: &Engine, name: String) -> Result<PodInspected, EngineError> {
    engine
        .api(ErrorKind::Pod, |state| async move {
            podman::pods::inspect_of(&state, &name).await
        })
        .await
        .map(|pod| PodInspected { pod })
}

pub(super) async fn list(
    engine: &Engine,
    more: bool,
    filters: Vec<Filter>,
) -> impl futures::Stream<Item = Result<zlink::Reply<PodListed>, EngineError>> + Unpin {
    let listed = async {
        let filters = filters_of(filters)?;
        engine
            .api(ErrorKind::Pod, |state| async move {
                podman::pods::list_of(&state, &filters).await
            })
            .await
    }
    .await;
    list_replies(more, "PodList", listed, |pod| PodListed { pod })
}
