// SPDX-License-Identifier: Apache-2.0
//! The calls on containers: create, run, stop, inspect, attach, checkpoint, archive.

use super::*;

pub(super) async fn exists(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::lifecycle_resolve(&state, &name)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn init(engine: &Engine, name: String) -> Result<Changed, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::container_init(&state, &name)
                .await
                .map(|changed| Changed { changed })
        })
        .await
}

pub(super) async fn start(
    engine: &Engine,
    name: String,
    verify_image: Vec<String>,
    service: Option<bool>,
    run: Option<bool>,
) -> Result<Changed, EngineError> {
    let check = start_check(verify_image, service, run)?;
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::container_start(&state, &name, &check)
                .await
                .map(|changed| Changed { changed })
        })
        .await
}

pub(super) async fn start_attached(
    engine: &Engine,
    name: String,
    verify_image: Vec<String>,
    service: Option<bool>,
    run: Option<bool>,
) -> Result<StartedAttached, EngineError> {
    let check = start_check(verify_image, service, run)?;
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::container_start_attached(&state, &name, &check)
                .await
                .map(|(id, _, changed)| StartedAttached { id, changed })
        })
        .await
}

pub(super) async fn stop(
    engine: &Engine,
    name: String,
    timeout: Option<u64>,
    ignore: bool,
    service: Option<bool>,
) -> Result<Stopped, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::container_stop(&state, &name, timeout, ignore, service.unwrap_or(false))
                .await
                .map(|(changed, warning)| Stopped { changed, warning })
        })
        .await
}

pub(super) async fn kill(
    engine: &Engine,
    name: String,
    signal: Option<String>,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::container_kill(&state, &name, signal.as_deref())
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn restart(
    engine: &Engine,
    name: String,
    timeout: Option<u64>,
    verify_image: Vec<String>,
) -> Result<Ack, EngineError> {
    let check = start_check(verify_image, None, None)?;
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::container_restart(&state, &name, timeout, &check)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn pause(
    engine: &Engine,
    name: String,
    pause: bool,
    lease: Option<u64>,
) -> Result<Ack, EngineError> {
    let leases = engine.leases.clone();
    let busy = lease.and(engine.holds.busy());
    engine
        .api(ErrorKind::Container, |state| async move {
            // (a lease is the container's, whatever name the calls use:
            // a later unpause by ID ends it, and it never ends the pause
            // of another container that took the name)
            let Some(secs) = lease.filter(|_| pause) else {
                let id = podman::lifecycle_resolve(&state, &name).await?.id;
                let done = podman::container_pause(&state, &id, pause).await;
                // (the pause is not the lease's now, or never was)
                leases.cancel(&id);
                done?;
                return Ok(Ack {});
            };
            let after = std::time::Duration::from_secs(secs);
            let until =
                now_ms().saturating_add(i64::try_from(after.as_millis()).unwrap_or(i64::MAX));
            let id = podman::container_pause_leased(&state, &name, until).await?;
            leases.arm_pause(&state, id, until, after, true, busy);
            Ok(Ack {})
        })
        .await
}

pub(super) async fn rename(
    engine: &Engine,
    name: String,
    new_name: String,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::container_rename(&state, &name, &new_name)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn remove(
    engine: &Engine,
    name: String,
    force: bool,
    volumes: bool,
    ignore: bool,
    depend: bool,
    timeout: Option<u64>,
) -> Result<Removed, EngineError> {
    let leases = engine.leases.clone();
    engine
        .api(ErrorKind::Container, |state| async move {
            let opts = podman::RemoveOptions {
                force,
                volumes,
                ignore,
                depend,
                timeout,
            };
            let (removed, warnings) = podman::container_remove(&state, &name, &opts).await?;
            // (a removed container's lease, and the engine's hold for
            // it, go with it)
            for (id, _) in &removed {
                leases.cancel(id);
            }
            Ok(Removed {
                removed: removed
                    .into_iter()
                    .map(|(id, named)| RemovedContainer { id, named })
                    .collect(),
                warnings,
            })
        })
        .await
}

pub(super) async fn wait(
    engine: &Engine,
    more: bool,
    name: String,
    conditions: Vec<WaitCondition>,
    interval_ns: i64,
) -> impl futures::Stream<Item = Result<zlink::Reply<Waited>, EngineError>> + Unpin {
    let failed = refused::<Waited>;
    if conditions.len() > WaitCondition::ALL.len() {
        return failed(EngineError::invalid(format!(
            "at most {} conditions in a wait",
            WaitCondition::ALL.len()
        )));
    }
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let state = engine.state.clone();
    let busy = engine.holds.busy();
    engine.runtime.spawn(async move {
        let _busy = busy;
        let armed = tx.clone();
        let wait =
            crate::api::ops::wait::wait(&state, &name, &conditions, interval_ns, move || {
                if more {
                    let _ = armed.try_send(Ok(Waited::default()));
                }
            });
        // (the client that closes the connection drops the replies,
        // and ends the wait and its subscriptions)
        let reply = tokio::select! {
            met = wait => met
                .map(|m| Waited {
                    status_code: Some(i64::from(m.code)),
                    condition: Some(m.condition),
                })
                .map_err(|e| api_error(e, ErrorKind::Container)),
            () = tx.closed() => return,
        };
        let _ = tx.send(reply).await;
    });
    Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        let item = rx.recv().await?;
        let armed = matches!(&item, Ok(w) if w.status_code.is_none());
        let reply = item.map(|w| zlink::Reply::new(Some(w)).set_continues(Some(armed)));
        Some((reply, rx))
    }))
}

pub(super) async fn logs(
    engine: &Engine,
    name: String,
    opts: LogOptions,
) -> (Result<Stream, EngineError>, Vec<OwnedFd>) {
    let q = podman::containers::LogsQuery {
        stdout: opts.stdout,
        stderr: opts.stderr,
        follow: opts.follow,
        timestamps: opts.timestamps,
        tail: opts.tail,
        since_ns: opts.since_ns,
        until_ns: opts.until_ns,
    };
    let prepared = engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::logs_of(&state, &name, q).await
        })
        .await
        .and_then(|run| {
            let tty = run.tty;
            engine.open_stream(tty, move |w| run.run(w, true))
        });
    with_fds(prepared)
}

pub(super) async fn attach(
    engine: &Engine,
    more: bool,
    name: String,
    opts: AttachOptions,
) -> impl futures::Stream<
    Item = (
        Result<zlink::Reply<SessionReply>, EngineError>,
        Vec<OwnedFd>,
    ),
> + Unpin {
    if !more {
        return session_failed(EngineError::invalid(
            "an attach answers more than once: call it with more".into(),
        ));
    }
    let q = podman::containers::AttachQuery {
        stdout: opts.stdout,
        stderr: opts.stderr,
        logs: opts.logs,
        stream: opts.stream,
        stdin: opts.stdin,
        detach_keys: opts.detach_keys,
        stdin_once: opts.stdin_once,
        stdin_keep_open: opts.stdin_keep_open,
        start: opts.start,
        size: opts
            .height
            .zip(opts.width)
            .map(|(h, w)| (h.clamp(0, 65535) as u16, w.clamp(0, 65535) as u16))
            .filter(|(h, w)| *h > 0 && *w > 0),
    };
    let planned = engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::attach_of(&state, &name, q).await
        })
        .await;
    match planned {
        Ok(plan) => {
            let opened = plan.opened();
            engine.open_session(opened, move |out, log, busy| plan.drive(out, log, busy))
        }
        Err(e) => session_failed(e),
    }
}

pub(super) async fn session_close_stdin(
    engine: &Engine,
    session: String,
) -> Result<Ack, EngineError> {
    engine
        .sessions
        .tell(&session, velarx_proto::stream::Control::CloseStdin)
        .await
        .map(|()| Ack {})
}

pub(super) async fn session_detach(engine: &Engine, session: String) -> Result<Ack, EngineError> {
    engine
        .sessions
        .tell(&session, velarx_proto::stream::Control::Detach)
        .await
        .map(|()| Ack {})
}

pub(super) async fn resize(
    engine: &Engine,
    name: String,
    height: i64,
    width: i64,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::resize_of(&state, &name, height, width)
                .await
                .map(|()| Ack {})
        })
        .await
}

pub(super) async fn log_reopen(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::log_reopen_of(&state, &name).await
        })
        .await
        .map(|()| Ack {})
}

pub(super) async fn port_connect(
    engine: &Engine,
    pod: bool,
    name: String,
    port: u16,
) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
    let kind = if pod {
        ErrorKind::Pod
    } else {
        ErrorKind::Container
    };
    let connected = engine
        .api(kind, |state| async move {
            podman::connect_port(&state, kind, &name, port).await
        })
        .await;
    with_fds(connected.map(|fd| (Ack {}, vec![fd])))
}

pub(super) async fn create(
    engine: &Engine,
    spec: u32,
    fds: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    let request = document_of(fds, spec, MAX_CONTAINER_SPEC, "a container request").await?;
    let request: velarx_proto::request::CreateContainerRequest =
        serde_json::from_slice(&request)
            .map_err(|e| EngineError::invalid(format!("a container request: {e}")))?;
    engine
        .api(ErrorKind::Container, |state| async move {
            crate::api::ops::container::create(&state, request)
                .await
                .map(|id| Id { id })
                .map_err(container_failure)
        })
        .await
}

pub(super) async fn preview(
    engine: &Engine,
    spec: u32,
    fds: Vec<OwnedFd>,
) -> (Result<Preview, EngineError>, Vec<OwnedFd>) {
    let preview = async {
        let request = document_of(fds, spec, MAX_CONTAINER_SPEC, "a container request").await?;
        let request: velarx_proto::request::CreateContainerRequest =
            serde_json::from_slice(&request)
                .map_err(|e| EngineError::invalid(format!("a container request: {e}")))?;
        let made = engine
            .api(ErrorKind::Container, |state| async move {
                crate::api::ops::container::preview(&state, request)
                    .await
                    .map_err(container_failure)
            })
            .await?;
        let (spec, fds) = document_of_bytes(
            serde_json::to_vec(&made.spec)
                .map_err(|e| EngineError::failed(format!("cannot encode the document: {e}")))?,
        )?;
        Ok((
            Preview {
                draft: made.draft,
                image_id: made.image_id,
                spec,
            },
            fds,
        ))
    };
    with_fds(preview.await)
}

pub(super) async fn clone(
    engine: &Engine,
    name: String,
    new_name: Option<String>,
    image: Option<String>,
    pod: Option<String>,
) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            crate::api::ops::container::clone(&state, &name, new_name, image, pod)
                .await
                .map(|id| Id { id })
                .map_err(|e| ApiError::new(e.status.as_u16(), e.message))
        })
        .await
}

pub(super) async fn request(
    engine: &Engine,
    name: String,
) -> (Result<ContainerRequested, EngineError>, Vec<OwnedFd>) {
    let request = engine
        .api(ErrorKind::Container, |state| async move {
            crate::api::ops::container::request(&state, &name)
                .await
                .map_err(|e| ApiError::new(e.status.as_u16(), e.message))
        })
        .await
        .and_then(|req| {
            serde_json::to_vec(&req)
                .map_err(|e| EngineError::failed(format!("cannot encode the document: {e}")))
        })
        .and_then(document_of_bytes)
        .map(|(request, fds)| (ContainerRequested { request }, fds));
    with_fds(request)
}

pub(super) async fn inspect(
    engine: &Engine,
    name: String,
    size: bool,
) -> Result<ContainerInspected, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::inspect_of(&state, &name, size).await
        })
        .await
        .map(|container| ContainerInspected { container })
}

pub(super) async fn runtime_spec(
    engine: &Engine,
    name: String,
) -> (Result<Document, EngineError>, Vec<OwnedFd>) {
    let spec = engine
        .api(ErrorKind::Container, |state| async move {
            podman::workload::runtime_spec(&state, &name).await
        })
        .await
        .and_then(|spec| document_of_bytes(spec.into_bytes()));
    with_fds(spec)
}

pub(super) async fn list(
    engine: &Engine,
    more: bool,
    filters: Vec<Filter>,
    all: bool,
    size: bool,
    namespace: bool,
    limit: i64,
) -> impl futures::Stream<Item = Result<zlink::Reply<ContainerListed>, EngineError>> + Unpin {
    let listed = async {
        let filters = filters_of(filters)?;
        engine
            .api(ErrorKind::Container, |state| async move {
                let q = ContainerListQuery {
                    all,
                    size,
                    namespace,
                    limit,
                    filters,
                };
                podman::container_list(&state, q).await
            })
            .await
    }
    .await;
    list_replies(more, "ContainerList", listed, |container| ContainerListed {
        container,
    })
}

pub(super) async fn stats(
    engine: &Engine,
    more: bool,
    names: Vec<String>,
    all: bool,
    size: bool,
    stream: bool,
    interval_ms: Option<u64>,
) -> impl futures::Stream<Item = Result<zlink::Reply<StatsListed>, EngineError>> + Unpin {
    let failed = refused::<StatsListed>;
    if let Err(e) = needs_more(
        more,
        "ContainerStats answers a container a reply: call it with more",
    ) {
        return failed(e);
    }
    if let Err(e) = bounded(&names) {
        return failed(e);
    }
    let mut sampler = podman::stats::Sampler::new(&engine.state, names, all, size);
    let sampled = engine
        .api_fut(ErrorKind::Container, async move {
            let first = sampler.sample().await?;
            Ok((first, sampler))
        })
        .await;
    let (first, mut sampler) = match sampled {
        Ok(sampled) => sampled,
        Err(e) => return failed(e),
    };
    let reply = |stats: Option<StatsRecord>,
                 continues: bool|
     -> Result<zlink::Reply<StatsListed>, EngineError> {
        Ok(zlink::Reply::new(Some(StatsListed { stats })).set_continues(Some(continues)))
    };
    let sample = move |records: Vec<StatsRecord>, more: bool| {
        records
            .into_iter()
            .map(move |s| reply(Some(s), true))
            .chain(std::iter::once(reply(None, more)))
    };
    if !stream {
        return Box::pin(futures::stream::iter(sample(first, false)));
    }
    let every = std::time::Duration::from_millis(interval_ms.unwrap_or(5000).max(1));
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    // (the task ends when the client goes: the stream is dropped,
    // and with it the receiver)
    engine.runtime.spawn(async move {
        let mut records = first;
        loop {
            for r in sample(records, true) {
                if tx.send(r).await.is_err() {
                    return;
                }
            }
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = tx.closed() => return,
            }
            records = match sampler.sample().await {
                Ok(r) => r,
                // (the containers named are gone)
                Err(_) => break,
            };
        }
        let _ = tx.send(reply(None, false)).await;
    });
    Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|r| (r, rx))
    }))
}

pub(super) async fn podman_container_create(
    engine: &Engine,
    docker: bool,
    name: Option<String>,
    platform: Option<String>,
    spec: u32,
    fds: Vec<OwnedFd>,
) -> Result<ContainerCreated, EngineError> {
    let body = json_document(fds, Some(spec)).await?;
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::create_document_of(
                &state,
                docker,
                name.as_deref(),
                platform.as_deref(),
                body,
            )
            .await
            .map(|(id, warnings)| ContainerCreated { id, warnings })
        })
        .await
}

pub(super) async fn prune(
    engine: &Engine,
    filters: Vec<Filter>,
) -> Result<ContainersPruned, EngineError> {
    let filters = filters_of(filters)?;
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::prune_of(&state, &filters)
                .await
                .map(|(removed, space)| ContainersPruned { removed, space })
        })
        .await
}

pub(super) async fn amend(
    engine: &Engine,
    name: String,
    spec: UpdateSpec,
) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::amend_of(&state, &name, &spec)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn healthcheck(
    engine: &Engine,
    name: String,
) -> Result<HealthChecked, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::healthcheck_of(&state, &name).await
        })
        .await
        .map(|(health, result)| HealthChecked { health, result })
}

pub(super) async fn checkpoint(
    engine: &Engine,
    name: String,
    flags: CheckpointFlags,
    archive: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<Checkpointed, EngineError> {
    let mut fds = Descriptors::new(fds);
    let archive = fds
        .take_opt("the archive", archive)
        .map_err(EngineError::invalid)?;
    fds.finish().map_err(EngineError::invalid)?;
    let opts = checkpoint_options(flags);
    let Some(archive) = archive else {
        return engine
            .api(ErrorKind::Container, |state| async move {
                podman::containers::checkpoint_kept_of(&state, &name, &opts)
                    .await
                    .map(|r| Checkpointed {
                        id: r.id,
                        runtime_checkpoint_duration: r.runtime_checkpoint_duration,
                        criu_statistics: r.criu_statistics,
                    })
            })
            .await;
    };
    let kind = rustix::fs::FileType::from_raw_mode(
        rustix::fs::fstat(&archive)
            .map_err(|e| EngineError::invalid(format!("the archive: {e}")))?
            .st_mode,
    );
    let done = |r: velarx_proto::workload::CheckpointReport| Checkpointed {
        id: r.id,
        runtime_checkpoint_duration: r.runtime_checkpoint_duration,
        criu_statistics: r.criu_statistics,
    };
    match kind {
        rustix::fs::FileType::RegularFile => {
            engine
                .api(ErrorKind::Container, |state| async move {
                    podman::containers::checkpoint_into(
                        &state,
                        &name,
                        opts,
                        std::fs::File::from(archive),
                    )
                    .await
                    .map(done)
                })
                .await
        }
        rustix::fs::FileType::Fifo => {
            let (report, stream) = engine
                .api(ErrorKind::Container, |state| async move {
                    podman::containers::checkpoint_export_of(&state, &name, opts).await
                })
                .await?;
            let _guard = engine.runtime.enter();
            let sink = PipeSink::new(archive, engine.holds.busy())
                .map_err(|e| EngineError::failed(format!("the archive: {e}")))?;
            write_frames(stream, sink).await;
            Ok(done(report))
        }
        _ => Err(EngineError::invalid(
            "the archive is a regular file or the write end of a pipe".into(),
        )),
    }
}

pub(super) async fn restore(
    engine: &Engine,
    name: Option<String>,
    flags: RestoreFlags,
    archive: Option<u32>,
    reference: Option<String>,
    stage: bool,
    fds: Vec<OwnedFd>,
) -> Result<Restored, EngineError> {
    let mut fds = Descriptors::new(fds);
    let archive = fds
        .take_opt("the archive", archive)
        .map_err(EngineError::invalid)?;
    let previous = fds
        .take_opt("the archive of the pre-checkpoint", flags.previous)
        .map_err(EngineError::invalid)?;
    fds.finish().map_err(EngineError::invalid)?;
    let reference = reference.filter(|r| !r.is_empty());
    let name = name.filter(|n| !n.is_empty());
    match (name, archive, reference, stage) {
        (Some(name), None, None, false) => {
            engine
                .api(ErrorKind::Container, |state| async move {
                    podman::containers::restore_of(&state, &name, &restore_options(flags))
                        .await
                        .map(restored)
                })
                .await
        }
        (Some(name), Some(archive), None, true) => {
            engine
                .api(ErrorKind::Container, |state| async move {
                    podman::containers::restore_stage_from(
                        &state,
                        &name,
                        flags.ignore_rootfs,
                        std::fs::File::from(archive),
                    )
                    .await
                    .map(|id| Restored {
                        id,
                        runtime_restore_duration: None,
                        criu_statistics: None,
                    })
                })
                .await
        }
        (None, archive, reference, false) if archive.is_some() || reference.is_some() => {
            let input = match archive {
                Some(archive) => engine.archive_stream(archive)?,
                None => Box::pin(futures::stream::empty()),
            };
            let previous = previous.map(|p| engine.archive_stream(p)).transpose()?;
            engine
                .api(ErrorKind::None, |state| async move {
                    let reference = reference
                        .map(|r| velarx_core::services::checkpoint::Reference::parse(&r))
                        .transpose()
                        .map_err(ApiError::bad_request)?;
                    podman::containers::restore_import_of(
                        &state,
                        restore_options(flags),
                        reference,
                        input,
                        previous,
                    )
                    .await
                    .map(restored)
                })
                .await
        }
        _ => Err(EngineError::invalid(
            "a restore names a container alone, a container and an archive to stage, \
             or an archive or a reference for a new one"
                .into(),
        )),
    }
}

pub(super) async fn archive_get(
    engine: &Engine,
    name: String,
    path: String,
    content: bool,
) -> (Result<PathStat, EngineError>, Vec<OwnedFd>) {
    let got = engine
        .api(ErrorKind::Container, |state| async move {
            podman::archive::archive_get_of(&state, &name, &path, content).await
        })
        .await;
    with_fds(got.and_then(|(stat, tar)| match tar {
        None => Ok((stat, Vec::new())),
        Some(tar) => engine.download(Ok(tar)).map(|(Ack {}, fds)| (stat, fds)),
    }))
}

pub(super) async fn archive_put(
    engine: &Engine,
    name: String,
    path: String,
    rename: BTreeMap<String, String>,
    chown: bool,
    overwrite_dir_non_dir: bool,
    archive: Vec<OwnedFd>,
) -> Result<Ack, EngineError> {
    let rename = map_of(rename)?;
    let input = engine.upload(archive, "the archive")?;
    engine
        .api(ErrorKind::Container, |state| async move {
            if path.is_empty() {
                return Err(ApiError::bad_request("missing the path"));
            }
            let opts = podman::archive::PutOptions {
                rename,
                chown,
                overwrite_dir_non_dir,
            };
            podman::archive::archive_put_of(&state, &name, &path, opts, input)
                .await
                .map(|()| Ack {})
        })
        .await
}

pub(super) async fn export(
    engine: &Engine,
    name: String,
) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
    let opened = engine
        .api(ErrorKind::Container, |state| async move {
            podman::archive::export_of(&state, &name).await
        })
        .await;
    with_fds(engine.download(opened))
}

pub(super) async fn diff(
    engine: &Engine,
    name: String,
    diff_type: Option<DiffType>,
    parent: Option<String>,
) -> Result<Changes, EngineError> {
    use velarx_content::layer::dirtar::Change;
    let (containers, images) = match diff_type.unwrap_or(DiffType::All) {
        DiffType::All => (true, true),
        DiffType::Container => (true, false),
        DiffType::Image => (false, true),
    };
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::archive::changes_of(&state, &name, containers, images, parent.as_deref())
                .await
                .map(|list| Changes {
                    changes: list
                        .into_iter()
                        .map(|(path, change)| FileChange {
                            path,
                            kind: match change {
                                Change::Modified => ChangeKind::Modified,
                                Change::Added => ChangeKind::Added,
                                Change::Deleted => ChangeKind::Deleted,
                            },
                        })
                        .collect(),
                })
        })
        .await
}

pub(super) async fn checkpoint_share(
    engine: &Engine,
    archive: Vec<OwnedFd>,
) -> Result<CheckpointShared, EngineError> {
    let input = engine.upload(archive, "the archive")?;
    engine.run(|state| async move {
        crate::api::ops::container::share_checkpoint(&state, input).await
    })
    .await?
    .map(|(reference, size)| CheckpointShared { reference, size })
    .map_err(|e| op_error(ErrorKind::Container, e))
}

pub(super) async fn checkpoint_unshare(
    engine: &Engine,
    reference: String,
) -> Result<Ack, EngineError> {
    engine
        .run(|state| async move {
            crate::api::ops::container::unshare_checkpoint(&state, &reference).await
        })
        .await?
        .map(|()| Ack {})
        .map_err(|e| op_error(ErrorKind::Container, e))
}

pub(super) async fn top(
    engine: &Engine,
    name: String,
    ps_args: Vec<String>,
) -> Result<Processes, EngineError> {
    bounded(&ps_args)?;
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::containers::processes_of(&state, &name, &ps_args)
                .await
                .map(|(_, top)| Processes {
                    titles: top.titles,
                    processes: top.processes,
                })
        })
        .await
}

pub(super) async fn mount(engine: &Engine, name: String) -> Result<Mounted, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::archive::mount_of(&state, &name)
                .await
                .map(|path| Mounted {
                    path: path.to_string_lossy().into_owned(),
                })
        })
        .await
}

pub(super) async fn unmount(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::archive::unmount_of(&state, &name)
                .await
                .map(|()| Ack {})
        })
        .await
}

pub(super) async fn commit(
    engine: &Engine,
    more: bool,
    spec: CommitSpec,
    changes: Option<u32>,
    config: Vec<OwnedFd>,
) -> impl futures::Stream<Item = Result<zlink::Reply<Committed>, EngineError>> + Unpin {
    use futures::StreamExt;
    let override_config = match json_document(config, changes).await {
        Ok(c) => c,
        Err(e) => {
            return refused::<Committed>(e);
        }
    };
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let committed = engine.api(ErrorKind::Container, move |state| async move {
        let args = podman::images::commit::CommitArgs {
            container: spec.container,
            docker_hub: spec.docker_hub,
            format: spec.format,
            repo: spec.repo,
            tag: spec.tag,
            author: spec.author,
            comment: spec.comment,
            changes: spec.changes,
            pause: spec.pause,
            include_volumes: spec.include_volumes,
            squash: spec.squash,
            override_config,
            digest: spec.digest,
        };
        podman::images::commit::commit_of(&state, args, more.then_some(tx)).await
    });
    let progress = futures::stream::unfold(rx, |mut rx| async move {
        let p = rx.recv().await?;
        let reply = Committed {
            progress: Some(velarx_core::services::meter::progress_record(p)),
            id: None,
        };
        Some((
            Ok(zlink::Reply::new(Some(reply)).set_continues(Some(true))),
            rx,
        ))
    });
    let end = futures::stream::once(async move {
        committed.await.map(|id| {
            zlink::Reply::new(Some(Committed {
                progress: None,
                id: Some(id),
            }))
            .set_continues(Some(false))
        })
    });
    let replies: Replies<Committed> = Box::pin(progress.chain(end));
    replies
}

pub(super) async fn mount_list(engine: &Engine) -> Result<MountedList, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::archive::show_mounted_of(&state)
                .await
                .map(|list| MountedList {
                    mounts: list
                        .into_iter()
                        .map(|(id, path)| (id, path.to_string_lossy().into_owned()))
                        .collect(),
                })
        })
        .await
}
