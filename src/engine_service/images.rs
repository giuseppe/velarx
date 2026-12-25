// SPDX-License-Identifier: Apache-2.0
//! The calls on images, builds and registries.

use super::*;

pub(super) async fn exists(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::image_exists(&state, &name).await.map(|_| Ack {})
        })
        .await
}

pub(super) async fn tag(
    engine: &Engine,
    name: String,
    repo: String,
    tag: String,
    docker_hub: bool,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::image_tag(&state, !docker_hub, &name, &repo, &tag)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn untag(
    engine: &Engine,
    name: String,
    names: Vec<String>,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::untag_of(&state, &name, &names)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn remove(
    engine: &Engine,
    name: String,
    force: bool,
    spare_running: bool,
    noprune: bool,
    ignore: bool,
    manifest_list: bool,
) -> Result<ImageRemoved, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            let opts = podman::ImageRemoveOptions {
                force,
                spare_running,
                noprune,
                ignore,
                manifest_list,
            };
            podman::image_remove(&state, &name, &opts)
                .await
                .map(|(untagged, deleted, warnings)| ImageRemoved {
                    untagged,
                    deleted,
                    warnings,
                })
        })
        .await
}

pub(super) async fn prune(
    engine: &Engine,
    more: bool,
    all: bool,
    filters: Vec<Filter>,
) -> impl futures::Stream<Item = Result<zlink::Reply<ImagePruneListed>, EngineError>> + Unpin {
    let pruned = async {
        // (before the values are flattened: a key with none is refused too)
        if let Some(f) = filters
            .iter()
            .find(|f| !matches!(f.key.as_str(), "label" | "label!" | "until" | "dangling"))
        {
            return Err(EngineError::invalid(format!("invalid filter {:?}", f.key)));
        }
        if let Some(f) = filters.iter().find(|f| f.values.is_empty()) {
            return Err(EngineError::invalid(format!(
                "the filter {} has no value",
                f.key
            )));
        }
        let filters = podman::call::filter_args(&filters_of(filters)?);
        engine
            .api(ErrorKind::Image, |state| async move {
                podman::images::prune_of(&state, all, &filters).await
            })
            .await
    }
    .await;
    list_replies(more, "ImagePrune", pruned, |image| ImagePruneListed {
        image,
    })
}

pub(super) async fn build_cache_prune(engine: &Engine) -> Result<Reclaimed, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::prune_build_cache_of(&state).await
        })
        .await
        .map(|space| Reclaimed { space })
}

pub(super) async fn mount(
    engine: &Engine,
    reference: String,
    writable: Option<u32>,
    fds: Vec<OwnedFd>,
) -> (Result<ImageMounted, EngineError>, Vec<OwnedFd>) {
    let mut fds = Descriptors::new(fds);
    let taken = fds
        .take_opt("the writable directory", writable)
        .and_then(|dir| fds.finish().map(|()| dir))
        .map_err(EngineError::invalid);
    let mounted = async {
        let dir = taken?;
        engine
            .api(ErrorKind::Image, |state| async move {
                state
                    .container_service
                    .mount_image(&reference, dir)
                    .await
                    .map_err(Into::into)
            })
            .await
    }
    .await;
    with_fds(mounted.map(|(image, mount)| (ImageMounted { image, mount: 0 }, vec![mount])))
}

pub(super) async fn event_emit(
    engine: &Engine,
    kind: velarx_proto::workload::EventKind,
    action: String,
    id: String,
) -> Result<Ack, EngineError> {
    if kind != velarx_proto::workload::EventKind::Image {
        return Err(EngineError::invalid(
            "only the events of images are emitted by a client".into(),
        ));
    }
    if !matches!(action.as_str(), "build" | "remove") {
        return Err(EngineError::invalid(format!(
            "`{action}` is not an event a client emits"
        )));
    }
    if !velarx_types::digest::is_hex_id(&id) {
        return Err(EngineError::invalid(format!(
            "`{id}` is not the id of an image"
        )));
    }
    engine
        .run(|state| async move {
            state
                .podman
                .events
                .emit(podman::events::Event::new(kind, &action, &id, ""));
            Ack {}
        })
        .await
}

pub(super) async fn build_prune(engine: &Engine) -> Result<BuildPruned, EngineError> {
    engine
        .api(ErrorKind::None, |state| async move {
            let (ids, mut space) = state.image_service.prune_build_cache().await?;
            // (and the directories of RUN --mount=type=cache nothing uses)
            space += podman::images::prune_build_cache_of(&state).await?;
            for id in &ids {
                state.podman.events.emit(podman::events::Event::new(
                    velarx_proto::workload::EventKind::Image,
                    "remove",
                    id,
                    "",
                ));
            }
            Ok(BuildPruned { ids, space })
        })
        .await
}

pub(super) async fn registry_login(
    engine: &Engine,
    host: String,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<LoginReply, EngineError> {
    let access = registry_access_of(fds, access)?;
    engine
        .run(|state| async move {
            let failure = podman::registry_login(&state, &host, &access).await.err();
            LoginReply {
                unauthorized: failure
                    .as_ref()
                    .is_some_and(velarx_types::ImageError::is_refusal),
                failure: failure
                    .as_ref()
                    .map(velarx_content::pull::net::origin::failure_text),
            }
        })
        .await
}

pub(super) async fn remote_inspect(
    engine: &Engine,
    name: String,
    tls_verify: bool,
) -> Result<RemoteImage, EngineError> {
    engine
        .api_cancelled(ErrorKind::Image, |state| async move {
            podman::image_distribution(&state, &name, tls_verify).await
        })
        .await
}

pub(super) async fn inspect(engine: &Engine, name: String) -> Result<ImageInspected, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::inspect_of(&state, &name).await
        })
        .await
        .map(|image| ImageInspected { image })
}

pub(super) async fn list(
    engine: &Engine,
    more: bool,
    filters: Vec<Filter>,
    all: bool,
    manifest_lists: bool,
) -> impl futures::Stream<Item = Result<zlink::Reply<ImageListed>, EngineError>> + Unpin {
    let listed = async {
        let filters = filters_of(filters)?;
        engine
            .api(ErrorKind::Image, |state| async move {
                podman::images::list_of(&state, &filters, all, manifest_lists).await
            })
            .await
    }
    .await;
    list_replies(more, "ImageList", listed, |image| ImageListed { image })
}

pub(super) async fn history(
    engine: &Engine,
    more: bool,
    name: String,
) -> impl futures::Stream<Item = Result<zlink::Reply<ImageHistoryListed>, EngineError>> + Unpin {
    let listed = engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::history_of(&state, &name).await
        })
        .await;
    list_replies(more, "ImageHistory", listed, |entry| ImageHistoryListed {
        entry,
    })
}

pub(super) async fn pull(
    engine: &Engine,
    more: bool,
    spec: PullSpec,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> impl futures::Stream<Item = Result<zlink::Reply<Pulled>, EngineError>> + Unpin {
    use futures::StreamExt;
    let opened = (|| {
        if let Some(hold) = &spec.hold {
            super::builds::live_hold(engine, hold)?;
        }
        let mut fds = Descriptors::new(fds);
        let access = registry_access_in(&mut fds, access)?;
        let target = match spec.source_fd {
            None => None,
            Some(at) => {
                let fd = fds.take("the source", at).map_err(EngineError::invalid)?;
                Some(engine.pull_target(fd)?)
            }
        };
        fds.finish().map_err(EngineError::invalid)?;
        Ok::<_, EngineError>((access, target))
    })();
    let (access, target) = match opened {
        Ok(a) => a,
        Err(e) => {
            return refused::<Pulled>(e);
        }
    };
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let pulled = engine.api_cancelled(ErrorKind::Image, move |state| async move {
        let p = &spec.platform;
        let args = podman::images::pull::PullArgs {
            source: spec.source,
            target,
            artifact: spec.artifact,
            or_artifact: spec.or_artifact,
            docker_hub: spec.docker_hub,
            policy: spec.policy,
            all_tags: spec.all_tags,
            retry: spec.retry,
            platform: podman::images::pull::platform_of(
                p.platform.as_deref(),
                p.os.as_deref(),
                p.arch.as_deref(),
                p.variant.as_deref(),
            ),
            tls_verify: spec.tls_verify,
            lazy: spec.lazy,
            access,
            sources: spec.sources,
            policy_namespace: spec.policy_namespace,
            hold: spec.hold,
        };
        podman::images::pull::pull_images(&state, args, tx).await
    });
    let progress = futures::stream::unfold(rx, |mut rx| async move {
        let p = rx.recv().await?;
        let reply = Pulled {
            progress: Some(velarx_core::services::meter::progress_record(p)),
            id: None,
            images: None,
            stats: None,
            present: None,
        };
        Some((
            Ok(zlink::Reply::new(Some(reply)).set_continues(Some(true))),
            rx,
        ))
    })
    .filter(move |_| std::future::ready(more));
    let end = futures::stream::once(async move {
        pulled.await.map(|done| {
            zlink::Reply::new(Some(Pulled {
                progress: None,
                id: done.images.last().map(|i| i.id.clone()),
                images: Some(done.images),
                stats: done.stats,
                present: Some(done.present),
            }))
            .set_continues(Some(false))
        })
    });
    let replies: Replies<Pulled> = Box::pin(progress.chain(end));
    replies
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter for each field of the varlink call"
)]
pub(super) async fn search(
    engine: &Engine,
    term: String,
    limit: u32,
    filters: Vec<String>,
    list_tags: bool,
    tls_verify: Option<bool>,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<SearchHits, EngineError> {
    if filters.len() > MAX_FILTERS {
        return Err(EngineError::invalid(format!(
            "at most {MAX_FILTERS} filters in a call"
        )));
    }
    let access = registry_access_of(fds, access)?;
    engine
        .api_cancelled(ErrorKind::None, |state| async move {
            let limit = match limit {
                n @ 1..=1000 => n as usize,
                _ => 0,
            };
            podman::images::search_of(
                &state, &term, limit, &filters, list_tags, tls_verify, access,
            )
            .await
            .map(|hits| SearchHits { hits })
        })
        .await
}

pub(super) async fn resolve(engine: &Engine, name: String) -> Result<Names, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::resolve_of(&state, &name).map(|names| Names { names })
        })
        .await
}

pub(super) async fn tree(engine: &Engine, name: String) -> Result<ImageTreeInspected, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::commit::tree_of(&state, &name)
                .await
                .map(|tree| ImageTreeInspected { tree })
        })
        .await
}

pub(super) async fn remove_many(
    engine: &Engine,
    names: Vec<String>,
    force: bool,
    ignore: bool,
    noprune: bool,
    all: bool,
    manifest_list: bool,
) -> Result<ImagesRemoved, EngineError> {
    bounded(&names)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            let opts = podman::images::RemoveManyOptions {
                force,
                ignore,
                noprune,
                all,
                manifest_list,
            };
            podman::images::remove_many_of(&state, names, opts).await
        })
        .await
}

pub(super) async fn credential_scopes(
    engine: &Engine,
    name: String,
) -> Result<Scopes, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::pull::credential_scopes_of(&state, &name)
                .await
                .map(|scopes| Scopes { scopes })
        })
        .await
}

pub(super) async fn registry_credential_scopes(
    engine: &Engine,
    reference: String,
    push: bool,
) -> Result<Scopes, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::pull::registry_scopes_of(&state, &reference, push)
                .map(|scopes| Scopes { scopes })
        })
        .await
}

pub(super) async fn pulls(engine: &Engine) -> Result<PullsListed, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::images::pull::pulls_of(&state).await
        })
        .await
}

pub(super) async fn pulling(engine: &Engine, name: String) -> Result<PullingAnswer, EngineError> {
    use velarx_content::pull::staged::PullState;
    engine
        .api(ErrorKind::Image, |state| async move {
            let entry = state.image_service.pulling(&name);
            // (a cancelled pull is none: `image_pulls` does not list it)
            Ok(PullingAnswer {
                pulling: entry.is_some_and(|e| e.state.state != PullState::Cancelled),
            })
        })
        .await
}

pub(super) async fn complete(
    engine: &Engine,
    name: String,
    repository: Option<String>,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<ImageCompleted, EngineError> {
    let access = registry_access_of(fds, access)?;
    engine
        .api_cancelled(ErrorKind::Image, |state| async move {
            podman::images::pull::complete_of(&state, &name, repository.as_deref(), access)
                .await
                .map(|stats| ImageCompleted { stats })
        })
        .await
}

pub(super) async fn registry_digest(
    engine: &Engine,
    reference: String,
    tls_verify: bool,
    platform: Option<String>,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<RegistryDigested, EngineError> {
    let access = registry_access_of(fds, access)?;
    engine
        .api_cancelled(ErrorKind::Image, |state| async move {
            podman::images::pull::registry_digest_of(
                &state, &reference, tls_verify, platform, access,
            )
            .await
            .map(|digest| RegistryDigested { digest })
        })
        .await
}

pub(super) async fn import(
    engine: &Engine,
    spec: ImportSpec,
    archive: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    let input = if archive.is_empty() {
        Box::pin(futures::stream::empty())
    } else {
        engine.upload(archive, "the archive")?
    };
    engine
        .api(ErrorKind::None, |state| async move {
            let p = &spec.platform;
            let args = podman::images::archive::ImportArgs {
                docker_hub: spec.docker_hub,
                url: spec.url.filter(|u| !u.is_empty() && u != "-"),
                changes: spec.changes,
                message: spec.message,
                platform: podman::images::archive::import_platform_of(
                    p.platform.as_deref(),
                    p.os.as_deref(),
                    p.arch.as_deref(),
                    p.variant.as_deref(),
                )?,
                reference: spec.reference,
                repo: spec.repo,
                tag: spec.tag,
                digest: spec.digest,
            };
            podman::images::archive::import_of(&state, args, input)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn push(
    engine: &Engine,
    more: bool,
    spec: PushSpec,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> impl futures::Stream<Item = Result<zlink::Reply<Pushed>, EngineError>> + Unpin {
    use futures::StreamExt;
    let failed = refused::<Pushed>;
    let mut named = Descriptors::new(fds);
    let access = match registry_access_in(&mut named, access) {
        Ok(a) => a,
        Err(e) => return failed(e),
    };
    let destination = match named.take_opt("the destination", spec.destination_fd) {
        Ok(d) => d,
        Err(e) => return failed(EngineError::invalid(e)),
    };
    let sign = match signing_key_in(&mut named, spec.signing) {
        Ok(k) => k,
        Err(e) => return failed(e),
    };
    if let Err(e) = named.finish() {
        return failed(EngineError::invalid(e));
    }
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let prepared = engine
        .api(ErrorKind::Image, |state| async move {
            let p = &spec.platform;
            let args = podman::images::push::PushArgs {
                images: spec.images,
                artifact: spec.artifact,
                tag: spec.tag.filter(|t| !t.is_empty()),
                destination: spec.destination.filter(|d| !d.is_empty()),
                platform: podman::images::push::push_platform_of(
                    p.platform.as_deref(),
                    p.os.as_deref(),
                    p.arch.as_deref(),
                    p.variant.as_deref(),
                )?,
                all: spec.all,
                all_tags: spec.all_tags,
                tls_verify: spec.tls_verify,
                access,
                compression: spec.compression,
                compression_level: spec.compression_level,
                add_compression: spec.add_compression,
                retry: spec.retry,
                format: spec.format,
                sign,
                sinks: spec.sinks,
                path: destination,
            };
            podman::images::push::push_prepare(&state, args, tx).await
        })
        .await;
    let job = match prepared {
        Ok(job) => job,
        Err(e) => return failed(e),
    };
    let destination = job.destination.clone();
    let pushed = engine.api_cancelled(
        ErrorKind::Image,
        |state| async move { job.run(&state).await },
    );
    let start = futures::stream::once(std::future::ready(Ok(zlink::Reply::new(Some(Pushed {
        destination: Some(destination.clone()),
        progress: None,
        pushed: None,
    }))
    .set_continues(Some(true)))))
    .filter(move |_| std::future::ready(more));
    let progress = futures::stream::unfold(rx, |mut rx| async move {
        let p = rx.recv().await?;
        let reply = Pushed {
            destination: None,
            progress: Some(velarx_core::services::meter::progress_record(p)),
            pushed: None,
        };
        Some((
            Ok(zlink::Reply::new(Some(reply)).set_continues(Some(true))),
            rx,
        ))
    })
    .filter(move |_| std::future::ready(more));
    let end = futures::stream::once(async move {
        pushed.await.map(|pushed| {
            zlink::Reply::new(Some(Pushed {
                destination: Some(destination),
                progress: None,
                pushed: Some(pushed),
            }))
            .set_continues(Some(false))
        })
    });
    let replies: Replies<Pushed> = Box::pin(start.chain(progress).chain(end));
    replies
}
