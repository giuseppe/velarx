// SPDX-License-Identifier: Apache-2.0
//! The calls on the engine itself and on the whole system: holds, restart, health, information, disk usage, prune, check, reset, events and metrics.

use super::*;

pub(super) async fn hold(engine: &Engine, lifeline: Vec<OwnedFd>) -> Result<Ack, EngineError> {
    let bad = |reason: &str| EngineError::invalid(reason.into());
    let Ok([fd]) = <[OwnedFd; 1]>::try_from(lifeline) else {
        return Err(bad("a hold is one descriptor, a socket"));
    };
    let _guard = engine.runtime.enter();
    engine.holds.watch(fd).map_err(|why| match why {
        NoHold::Stopping => EngineError::Unavailable {
            cause: velarx_proto::engine::STOPPING.into(),
            message: why.to_string(),
        },
        _ => bad(&format!("the hold: {why}")),
    })?;
    Ok(Ack {})
}

pub(super) async fn get_info() -> Result<InfoReply, EngineError> {
    Ok(InfoReply {
        name: "velarx".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        interface: PROTO,
        digest: DIGEST.into(),
        rootful: velarx_base::ids::rootful().map_err(|e| EngineError::failed(e.to_string()))?,
    })
}

pub(super) async fn restart(engine: &Engine, running: Option<bool>) -> Restarted {
    // (counted: the shutdown waits for its reply like for any call)
    let _counted = engine.calls.count_always();
    if running == Some(true) {
        engine.restart_now(false).await;
        return Restarted { restarted: true };
    }
    let restarted = installed_binary().is_some();
    if restarted {
        engine.restart_now(true).await;
    }
    Restarted { restarted }
}

pub(super) async fn health(engine: &Engine) -> Result<HealthReport, EngineError> {
    engine
        .run(|state| async move { state.server_service.health().await })
        .await
}

pub(super) async fn ping() -> Ack {
    Ack {}
}

pub(super) async fn event_list(
    engine: &Engine,
    more: bool,
    filters: Vec<Filter>,
    since_ns: Option<i64>,
    until_ns: Option<i64>,
    follow: bool,
) -> impl futures::Stream<Item = Result<zlink::Reply<EventListed>, EngineError>> + Unpin {
    use futures::StreamExt;
    let failed = refused::<EventListed>;
    if let Err(e) = needs_more(more, "Events answers one event a reply: call it with more") {
        return failed(e);
    }
    if engine.in_process && engine.state.config.server.effective_events_logger() == "none" {
        return failed(EngineError::InvalidArgument {
            cause: "events".into(),
            message: "cannot read events with the \"none\" backend".into(),
        });
    }
    let filters = match filters_as_given(filters) {
        Ok(f) => f,
        Err(e) => return failed(e),
    };
    let q = podman::events::EventsQuery {
        filters,
        stream: follow,
        follow_kept: engine.in_process,
    };
    let prepared = engine
        .api(ErrorKind::None, |state| async move {
            podman::events::events_of(&state, q, since_ns, until_ns).await
        })
        .await;
    let run = match prepared {
        Ok(run) => run,
        Err(e) => return failed(e),
    };
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    // (a follow that cannot read the events kept any more ends with
    // the error, after the events it sent)
    let (fail, failed_with) = tokio::sync::oneshot::channel();
    // (the task ends when the client goes: the stream is dropped,
    // and with it the receiver)
    engine.runtime.spawn(async move {
        if let Err(e) = run.deliver(EventRecords(tx)).await {
            let _ = fail.send(e);
        }
    });
    let reply =
        |listed: EventListed, continues: bool| -> Result<zlink::Reply<EventListed>, EngineError> {
            Ok(zlink::Reply::new(Some(listed)).set_continues(Some(continues)))
        };
    let none = || EventListed {
        event: None,
        missed: None,
    };
    // a follow is answered at once without an event: the call was
    // taken, what happens after it is sent
    let taken = futures::stream::iter(follow.then(|| reply(none(), true)));
    let events = futures::stream::unfold(rx, move |mut rx| async move {
        let listed = rx.recv().await?;
        Some((reply(listed, true), rx))
    });
    let end = futures::stream::once(async move {
        match failed_with.await {
            Ok(e) => Err(api_error(e, ErrorKind::None)),
            Err(_) => reply(none(), false),
        }
    });
    Box::pin(taken.chain(events).chain(end))
}

pub(super) async fn version_inspect(engine: &Engine) -> Result<VersionInspected, EngineError> {
    engine
        .run_fut(async move {
            VersionInspected {
                version: podman::system::version_record().await,
            }
        })
        .await
}

pub(super) async fn inspect(engine: &Engine) -> Result<SystemInspected, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            podman::system::system_record(&state).await
        })
        .await
        .map(|system| SystemInspected { system })
}

pub(super) async fn disk_usage_inspect(
    engine: &Engine,
    store: bool,
) -> Result<DiskUsageInspected, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            podman::system::disk_usage(&state, store).await
        })
        .await
        .map(|usage| DiskUsageInspected { usage })
}

pub(super) async fn prune(
    engine: &Engine,
    all: bool,
    volumes: bool,
    build: bool,
    filters: Vec<Filter>,
) -> Result<SystemPruned, EngineError> {
    let filters = filters_of(filters)?;
    engine
        .api(ErrorKind::None, |state| async move {
            podman::system::prune_of(&state, all, volumes, build, &filters).await
        })
        .await
        .map(|report| SystemPruned { report })
}

pub(super) async fn check(engine: &Engine, spec: CheckSpec) -> Result<SystemChecked, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            podman::system::check_of(&state, &spec).await
        })
        .await
        .map(|report| SystemChecked { report })
}

pub(super) async fn reset(engine: &Engine) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            podman::system::refuse_reset_of(&state).await
        })
        .await?;
    // No call that changes something runs during the reset: those in
    // progress finish first, those that come are asked again of the
    // engine that follows, on the new store.  It follows whatever
    // the reset did, which only it takes calls again.
    engine.calls.refuse_new(true);
    let limit = std::time::Duration::from_secs(engine.state.config.server.shutdown_timeout_secs);
    let busy = engine.calls.drain(limit).await;
    // (counted: a shutdown waits for the reset and its reply)
    let _counted = engine.calls.count_always();
    let reset = if busy > 0 {
        Err(EngineError::failed(format!(
            "{busy} calls that change something did not finish in {}s: nothing was reset",
            limit.as_secs()
        )))
    } else {
        let state = engine.state.clone();
        match engine
            .runtime
            .spawn(async move { podman::system::reset_of(&state).await })
            .await
        {
            Ok(done) => done.map_err(|e| api_error(e, ErrorKind::None)),
            Err(e) => Err(EngineError::failed(format!("the reset stopped: {e}"))),
        }
    };
    engine.restart_now(false).await;
    reset.map(|()| Ack {})
}

pub(super) async fn collect(
    engine: &Engine,
    dry_run: bool,
    files: bool,
    layers: bool,
) -> Result<Collected, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            podman::system::collect_of(&state, dry_run, files, layers).await
        })
        .await
        .map(|report| Collected { report })
}

pub(super) async fn metric_descriptor_list(
    more: bool,
) -> impl futures::Stream<Item = Result<zlink::Reply<MetricDescriptorListed>, EngineError>> + Unpin
{
    let listed = Ok(podman::metric_descriptors());
    list_replies(more, "MetricDescriptorList", listed, |descriptor| {
        MetricDescriptorListed { descriptor }
    })
}

pub(super) async fn runtime_inspect(engine: &Engine) -> Result<RuntimeInfo, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            podman::workload::runtime_info(&state).await
        })
        .await
}

pub(super) async fn storage_inspect(engine: &Engine) -> Result<StorageUsage, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            podman::workload::storage_usage(&state).await
        })
        .await
}

pub(super) async fn cni_status(engine: &Engine, network: String) -> Result<CniStatus, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::workload::cni_status(&state, &network).await
        })
        .await
}

pub(super) async fn systemd_generate(
    engine: &Engine,
    name: String,
    spec: SystemdSpec,
) -> Result<Units, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            let o = podman::systemd::options_of(spec)?;
            podman::systemd::generate_of(&state, &name, &o)
                .await
                .map(|units| Units {
                    units: units.into_iter().collect(),
                })
        })
        .await
}
