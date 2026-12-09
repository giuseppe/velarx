// SPDX-License-Identifier: Apache-2.0
//! The calls on volumes.

use super::*;

pub(super) async fn create(
    engine: &Engine,
    spec: VolumeSpec,
    ignore_if_exists: bool,
) -> Result<VolumeInspected, EngineError> {
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::create_of(&state, &spec, ignore_if_exists).await
        })
        .await
        .map(|volume| VolumeInspected { volume })
}

pub(super) async fn list(
    engine: &Engine,
    more: bool,
    filters: Vec<Filter>,
) -> impl futures::Stream<Item = Result<zlink::Reply<VolumeListed>, EngineError>> + Unpin {
    let listed = async {
        let filters = filters_of(filters)?;
        engine
            .api(ErrorKind::Volume, |state| async move {
                podman::volumes::list_of(&state, &filters).await
            })
            .await
    }
    .await;
    list_replies(more, "VolumeList", listed, |volume| VolumeListed { volume })
}

pub(super) async fn inspect(engine: &Engine, name: String) -> Result<VolumeInspected, EngineError> {
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::inspect_of(&state, &name).await
        })
        .await
        .map(|volume| VolumeInspected { volume })
}

pub(super) async fn exists(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::exists_of(&state, &name)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn rename(
    engine: &Engine,
    name: String,
    new_name: String,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::rename_of(&state, &name, &new_name)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn remove(
    engine: &Engine,
    name: String,
    force: bool,
    timeout: Option<u64>,
) -> Result<VolumeRemoved, EngineError> {
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::remove_of(&state, &name, force, timeout)
                .await
                .map(|warnings| VolumeRemoved { warnings })
        })
        .await
}

pub(super) async fn prune(
    engine: &Engine,
    filters: Vec<Filter>,
    dry_run: bool,
) -> Result<VolumesPruned, EngineError> {
    let filters = filters_of(filters)?;
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::prune_of(&state, &filters, dry_run).await
        })
        .await
        .map(|removed| VolumesPruned {
            removed: removed
                .into_iter()
                .map(|(name, size)| PrunedVolume {
                    name,
                    size: size.max(0) as u64,
                })
                .collect(),
        })
}

pub(super) async fn mount(engine: &Engine, name: String) -> Result<Mounted, EngineError> {
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::mount_of(&state, &name).await
        })
        .await
        .map(|path| Mounted { path })
}

pub(super) async fn unmount(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::unmount_of(&state, &name).await
        })
        .await
        .map(|()| Ack {})
}

pub(super) async fn export(
    engine: &Engine,
    name: String,
) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
    let opened = engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::export_of(&state, &name).await
        })
        .await;
    with_fds(engine.download(opened))
}

pub(super) async fn import(
    engine: &Engine,
    name: String,
    archive: Vec<OwnedFd>,
) -> Result<Ack, EngineError> {
    let input = engine.upload(archive, "the archive")?;
    engine
        .api(ErrorKind::Volume, |state| async move {
            podman::volumes::import_of(&state, &name, input)
                .await
                .map(|()| Ack {})
        })
        .await
}
