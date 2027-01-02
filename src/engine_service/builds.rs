// SPDX-License-Identifier: Apache-2.0
//! What a build (`velarx-build`, a client of the engine) asks of the engine:
//! the holds of its images, its cache and its commits.

use super::*;

/// The user and mount namespaces of the rootless user of the store
/// (`velarx_runtime::userns::pair`): none for the store of root.
pub(super) async fn namespaces(engine: &Engine) -> (Result<Namespaces, EngineError>, Vec<OwnedFd>) {
    let run = engine.state.config.server.state_dir.clone();
    let opened =
        tokio::task::spawn_blocking(move || velarx_runtime::userns::pair::namespaces(&run)).await;
    match opened {
        Ok(Ok(Some((user, mnt)))) => {
            let namespaces = [("user".to_string(), 0), ("mnt".to_string(), 1)].into();
            (Ok(Namespaces { namespaces }), vec![user, mnt])
        }
        Ok(Ok(None)) => (Ok(Namespaces::default()), Vec::new()),
        Ok(Err(e)) => (
            Err(EngineError::failed(format!(
                "the namespaces of the store: {e}"
            ))),
            Vec::new(),
        ),
        Err(e) => (Err(EngineError::failed(e.to_string())), Vec::new()),
    }
}

/// A new hold of a build, handed over to the build: its directory,
/// locked, is the one descriptor of the reply.  The engine keeps nothing of
/// it (`Hold::hand_over`): the hold lives as long as the build keeps it,
/// whatever becomes of the engine.
pub(super) async fn image_hold(engine: &Engine) -> (Result<BuildHeld, EngineError>, Vec<OwnedFd>) {
    let held = engine
        .api(ErrorKind::Image, |state| async move {
            let hold = state.image_service.hold_build()?;
            let name = hold.name().to_string();
            Ok((BuildHeld { name, hold: 0 }, vec![hold.hand_over()]))
        })
        .await;
    with_fds(held)
}

/// End the hold `name` whose descriptor the build gives back: the
/// containers made for it go, then the hold.  The descriptor proves the
/// caller holds it; one that is not the hold any more (it ended) is no
/// error.
pub(super) async fn image_hold_release(
    engine: &Engine,
    name: String,
    hold: u32,
    fds: Vec<OwnedFd>,
) -> Result<Ack, EngineError> {
    check_hold(&name)?;
    let mut fds = Descriptors::new(fds);
    let fd = fds
        .take("the hold", hold)
        .and_then(|f| fds.finish().map(|()| f))
        .map_err(EngineError::invalid)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            let Some(adopted) = state.image_service.adopt_build_hold(&name, fd)? else {
                return Ok(Ack {});
            };
            state
                .container_service
                .remove_build_containers(&name)
                .await?;
            drop(adopted);
            Ok(Ack {})
        })
        .await
}

/// Whether `hold` is the name of a hold of a build (`build-<uuid>`): a name
/// in the staging directory, never a path.
pub(super) fn check_hold(hold: &str) -> Result<(), EngineError> {
    let named = hold
        .strip_prefix("build-")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'));
    if named {
        Ok(())
    } else {
        Err(EngineError::invalid(format!(
            "{}: not the name of a hold of a build",
            velarx_types::printable(hold)
        )))
    }
}

/// `hold` names a hold of a build that its build holds: a call that pins in
/// one that ended is refused (`hold-ended`), what it pinned would stay
/// until a sweep.
pub(super) fn live_hold(engine: &Engine, hold: &str) -> Result<(), EngineError> {
    check_hold(hold)?;
    match engine.state.image_service.build_hold_live(hold) {
        Ok(true) => Ok(()),
        Ok(false) => Err(EngineError::InvalidState {
            cause: velarx_proto::buildwork::HOLD_ENDED.into(),
            message: format!("the hold {hold} ended"),
        }),
        Err(e) => Err(EngineError::failed(e.to_string())),
    }
}

pub(super) async fn image_pin(
    engine: &Engine,
    hold: String,
    reference: String,
) -> Result<MaybeImage, EngineError> {
    live_hold(engine, &hold)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            let id = state.image_service.pin_image(&hold, &reference).await?;
            Ok(MaybeImage { id })
        })
        .await
}

pub(super) async fn cache_get(
    engine: &Engine,
    hold: String,
    parent: String,
    key: String,
) -> Result<MaybeImage, EngineError> {
    live_hold(engine, &hold)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            let id = state
                .image_service
                .build_cache_get(&parent, &key, &hold)
                .await?;
            Ok(MaybeImage { id })
        })
        .await
}

pub(super) async fn cache_put(
    engine: &Engine,
    hold: String,
    parent: String,
    key: String,
    id: String,
) -> Result<Ack, EngineError> {
    live_hold(engine, &hold)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            state
                .image_service
                .build_cache_put(&parent, &key, &id)
                .await?;
            Ok(Ack {})
        })
        .await
}

/// The id of a committed image, and the fs-verity digests of the files its
/// client named (`LayerCommit::known`).
type Made = (String, Vec<String>);

/// The image `id`, committed as `opts` say.
fn made(id: String, opts: &velarx_core::services::CommitOptions) -> Made {
    let known = opts.known.lock().map(|mut k| std::mem::take(&mut *k));
    (
        id,
        known.unwrap_or_default().into_iter().map(|f| f.1).collect(),
    )
}

/// The replies of a commit of a build: the progress of the layer (with
/// `more`), then the id of the image `work` makes.
fn committed_replies<Fut>(
    engine: &Engine,
    more: bool,
    work: impl FnOnce(
        Arc<AppState>,
        Option<tokio::sync::mpsc::Sender<velarx_core::services::TransferProgress>>,
    ) -> Fut,
) -> Replies<LayerCommitted>
where
    Fut: Future<Output = crate::api::podman::error::ApiResult<Made>> + Send + 'static,
{
    use futures::StreamExt;
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let committed = engine.api_fut(
        ErrorKind::Image,
        work(engine.state.clone(), more.then_some(tx)),
    );
    let progress = futures::stream::unfold(rx, |mut rx| async move {
        let p = rx.recv().await?;
        let reply = LayerCommitted {
            progress: Some(velarx_core::services::meter::progress_record(p)),
            id: None,
            verities: None,
        };
        Some((
            Ok(zlink::Reply::new(Some(reply)).set_continues(Some(true))),
            rx,
        ))
    });
    let end = futures::stream::once(async move {
        committed.await.map(|(id, verities)| {
            zlink::Reply::new(Some(LayerCommitted {
                progress: None,
                id: Some(id),
                verities: (!verities.is_empty()).then_some(verities),
            }))
            .set_continues(Some(false))
        })
    });
    Box::pin(progress.chain(end))
}

/// The `LayerCommit` the pipe `fd` carries.
async fn layer_commit(engine: &Engine, fd: OwnedFd) -> Result<LayerCommit, EngineError> {
    let bytes = read_pipe(fd, MAX_LAYER_COMMIT, "the commit").await?;
    let spec: LayerCommit = serde_json::from_slice(&bytes)
        .map_err(|e| EngineError::invalid(format!("the commit: {e}")))?;
    live_hold(engine, &spec.hold)?;
    Ok(spec)
}

pub(super) async fn commit_dir(
    engine: &Engine,
    more: bool,
    spec: u32,
    dir: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Replies<LayerCommitted> {
    let mut fds = Descriptors::new(fds);
    let taken = fds.take("the commit", spec).and_then(|spec| {
        let dir = fds.take_opt("the directory", dir)?;
        fds.finish()?;
        Ok((spec, dir))
    });
    let (spec, dir) = match taken {
        Ok(taken) => taken,
        Err(e) => return refused(EngineError::invalid(e)),
    };
    if let Some(dir) = &dir {
        let is_dir = rustix::fs::fstat(dir).is_ok_and(|st| {
            rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory
        });
        if !is_dir {
            return refused(EngineError::invalid(
                "the directory of the commit is not a directory".into(),
            ));
        }
    }
    let spec = match layer_commit(engine, spec).await {
        Ok(spec) => spec,
        Err(e) => return refused(e),
    };
    committed_replies(engine, more, move |state, progress| async move {
        use velarx_core::services::Changes;
        let parent = spec.parent.clone();
        let opts = state
            .image_service
            .layer_commit_options(spec, progress)
            .await?;
        let changes = dir.map(|d| Changes::DirFd(Arc::new(d)));
        let id = state
            .image_service
            .commit_changes(parent.as_deref(), changes, &opts)
            .await?;
        Ok(made(id, &opts))
    })
}

pub(super) async fn commit_writable(
    engine: &Engine,
    more: bool,
    name: String,
    spec: u32,
    fds: Vec<OwnedFd>,
) -> Replies<LayerCommitted> {
    let spec = match document_of(fds, spec, MAX_LAYER_COMMIT, "the commit").await {
        Ok(bytes) => bytes,
        Err(e) => return refused(e),
    };
    let spec: LayerCommit = match serde_json::from_slice(&spec) {
        Ok(spec) => spec,
        Err(e) => return refused(EngineError::invalid(format!("the commit: {e}"))),
    };
    if let Err(e) = live_hold(engine, &spec.hold) {
        return refused(e);
    }
    committed_replies(engine, more, move |state, progress| async move {
        use velarx_core::services::Changes;
        let parent = spec.parent.clone();
        let mut opts = state
            .image_service
            .layer_commit_options(spec, progress)
            .await?;
        // (under the lock of its changes: it is not started, nor removed,
        // while its layer is read)
        let id = state.db.get_container(&name).await?.id;
        let _changing = state.container_service.change_lock(&id).await?;
        let (diff, mut walk) = state.container_service.writable_diff(&id).await?;
        walk.exclude.append(&mut opts.walk.exclude);
        walk.root = opts.walk.root;
        walk.mtime = opts.walk.mtime;
        opts.walk = walk;
        let id = state
            .image_service
            .commit_changes(parent.as_deref(), diff.map(Changes::Writable), &opts)
            .await?;
        Ok(made(id, &opts))
    })
}

pub(super) async fn changes(
    engine: &Engine,
    name: String,
) -> (Result<ChangesOpened, EngineError>, Vec<OwnedFd>) {
    let opened = engine
        .api(ErrorKind::Container, |state| async move {
            let (diff, walk) = state.container_service.writable_diff(&name).await?;
            let mappings = |ranges: &[velarx_content::layer::dirtar::IdRange]| {
                ranges
                    .iter()
                    .map(|r| IdMapping {
                        container_id: r.container,
                        host_id: r.host,
                        size: r.size,
                    })
                    .collect::<Vec<_>>()
            };
            let (uid_mappings, gid_mappings) = (mappings(&walk.uid_map), mappings(&walk.gid_map));
            let dir = match diff {
                Some(diff) => {
                    let dir = diff.directory(&walk)?;
                    Some(
                        rustix::fs::openat(
                            rustix::fs::CWD,
                            &dir.path,
                            rustix::fs::OFlags::RDONLY
                                | rustix::fs::OFlags::DIRECTORY
                                | rustix::fs::OFlags::NOFOLLOW
                                | rustix::fs::OFlags::CLOEXEC,
                            rustix::fs::Mode::empty(),
                        )
                        .map_err(std::io::Error::from)?,
                    )
                }
                None => None,
            };
            Ok((
                ChangesOpened {
                    dir: dir.is_some().then_some(0),
                    uid_mappings,
                    gid_mappings,
                },
                dir.into_iter().collect::<Vec<OwnedFd>>(),
            ))
        })
        .await;
    with_fds(opened)
}

pub(super) async fn check_digest_algorithm(
    engine: &Engine,
    requested: Option<String>,
) -> Result<DigestAlgorithm, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            let images = &state.image_service;
            let alg = images.creation_algorithm(requested.as_deref())?;
            images.check_digest_algorithm(alg)?;
            Ok(DigestAlgorithm {
                algorithm: alg.name().to_string(),
            })
        })
        .await
}

pub(super) async fn qualify(engine: &Engine, name: String) -> Result<Qualified, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            let name = state.image_service.qualify(&name).await?;
            Ok(Qualified { name })
        })
        .await
}

pub(super) async fn documents(
    engine: &Engine,
    name: String,
) -> (Result<ImageDocumented, EngineError>, Vec<OwnedFd>) {
    let record = engine
        .api(ErrorKind::Image, |state| async move {
            let r = state.image_service.get(&name).await?;
            Ok(velarx_proto::buildwork::ImageDocuments {
                client_id: velarx_core::services::image_id(&r),
                id: r.id,
                manifest_digest: r.manifest_digest.to_string(),
                config_digest: r.config_digest.to_string(),
                manifest: r.manifest,
                config: r.config,
                created_at: r.created_at,
            })
        })
        .await;
    let documented = record.and_then(|r| {
        let bytes = serde_json::to_vec(&r).map_err(|e| EngineError::failed(e.to_string()))?;
        let (image, fds) = document_of_bytes(bytes)?;
        Ok((ImageDocumented { image }, fds))
    });
    with_fds(documented)
}

pub(super) async fn url_fetch(
    engine: &Engine,
    url: String,
    limit: u64,
    file: u32,
    fds: Vec<OwnedFd>,
) -> Result<UrlFetched, EngineError> {
    let mut fds = Descriptors::new(fds);
    let file = fds
        .take("the file", file)
        .and_then(|f| fds.finish().map(|()| f))
        .map_err(EngineError::invalid)?;
    let regular = rustix::fs::fstat(&file).is_ok_and(|st| {
        rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::RegularFile
    });
    if !regular {
        return Err(EngineError::invalid(
            "the file of a download is not a regular file".into(),
        ));
    }
    let fetched = engine
        .run(|state| async move {
            use std::io::Write;
            use velarx_content::pull::net::origin::UrlError;
            let fetcher = match state.image_service.url_fetcher() {
                Ok(f) => f,
                Err(e) => return Err(UrlError::Failed(e.to_string())),
            };
            let mut out = std::io::BufWriter::new(std::fs::File::from(file));
            let trailer = fetcher
                .fetch(&url, limit, &mut |chunk: &[u8]| out.write_all(chunk))
                .await?;
            out.flush().map_err(|e| UrlError::Failed(e.to_string()))?;
            Ok(trailer)
        })
        .await?;
    match fetched {
        Ok(t) => Ok(UrlFetched {
            size: t.size,
            last_modified: t.last_modified,
        }),
        Err(velarx_content::pull::net::origin::UrlError::TooLarge(limit)) => {
            Err(EngineError::InvalidArgument {
                cause: velarx_proto::buildwork::TOO_LARGE.into(),
                message: format!("larger than {limit} bytes"),
            })
        }
        Err(e) => Err(EngineError::failed(e.to_string())),
    }
}
