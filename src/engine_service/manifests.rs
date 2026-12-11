// SPDX-License-Identifier: Apache-2.0
//! The calls on manifest lists and artifacts.

use super::*;

pub(super) async fn manifest_exists(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::manifests::exists_of(&state, &name)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn manifest_remove(
    engine: &Engine,
    name: String,
) -> Result<ManifestRemoved, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::manifests::remove_of(&state, &name).await
        })
        .await
}

pub(super) async fn artifact_list(
    engine: &Engine,
    more: bool,
) -> impl futures::Stream<Item = Result<zlink::Reply<ArtifactListed>, EngineError>> + Unpin {
    let listed = engine
        .api(ErrorKind::Artifact, |state| async move {
            podman::artifacts::list_of(&state).await
        })
        .await;
    list_replies(more, "ArtifactList", listed, |artifact| ArtifactListed {
        artifact,
    })
}

pub(super) async fn artifact_inspect(
    engine: &Engine,
    name: String,
) -> Result<ArtifactInspected, EngineError> {
    engine
        .api(ErrorKind::Artifact, |state| async move {
            podman::artifacts::inspect_of(&state, &name).await
        })
        .await
        .map(|artifact| ArtifactInspected { artifact })
}

pub(super) async fn artifact_remove(engine: &Engine, name: String) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Artifact, |state| async move {
            podman::artifacts::remove_one(&state, name)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn artifact_remove_if(
    engine: &Engine,
    name: String,
    digest: String,
) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Artifact, |state| async move {
            podman::artifacts::remove_if_of(&state, name, digest)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn artifact_add(
    engine: &Engine,
    spec: ArtifactAddSpec,
    file: Option<u32>,
    path: Option<String>,
    fds: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    let mut fds = Descriptors::new(fds);
    let source = match (file, path) {
        (Some(at), None) => {
            let fd = fds.take("the file", at).map_err(EngineError::invalid)?;
            let kind = rustix::fs::FileType::from_raw_mode(
                rustix::fs::fstat(&fd)
                    .map_err(|e| EngineError::invalid(format!("the file: {e}")))?
                    .st_mode,
            );
            match kind {
                rustix::fs::FileType::RegularFile => {
                    podman::artifacts::Source::Open(std::fs::File::from(fd))
                }
                rustix::fs::FileType::Fifo => {
                    podman::artifacts::Source::Body(engine.upload(vec![fd], "the file")?)
                }
                _ => {
                    return Err(EngineError::invalid(
                        "the file is a regular file or the read end of a pipe".into(),
                    ))
                }
            }
        }
        (None, Some(path)) => {
            let path = podman::artifacts::local_file(&path)
                .map_err(|e| api_error(e, ErrorKind::Artifact))?;
            podman::artifacts::Source::Local(path)
        }
        _ => {
            return Err(EngineError::invalid(
                "an artifact add takes a file or a path, one of them".into(),
            ))
        }
    };
    fds.finish().map_err(EngineError::invalid)?;
    engine
        .api(ErrorKind::Artifact, |state| async move {
            let req = artifact_add_request(spec);
            podman::artifacts::add_of(&state, &req, source)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn artifact_extract(
    engine: &Engine,
    name: String,
    digest: Option<String>,
    title: Option<String>,
    by_digest: bool,
) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
    let opened = engine
        .api(ErrorKind::Artifact, |state| async move {
            let filter = velarx_core::services::artifact::BlobFilter {
                digest: digest.filter(|d| !d.is_empty()),
                title: title.filter(|t| !t.is_empty()),
            };
            let tar = podman::artifacts::extract_of(&state, &name, filter, by_digest).await?;
            let all: crate::api::ops::ByteStream = Box::pin(futures::stream::once(
                std::future::ready(Ok(bytes::Bytes::from(tar))),
            ));
            Ok(all)
        })
        .await;
    with_fds(engine.download(opened))
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter for each field of the varlink call"
)]
pub(super) async fn manifest_create(
    engine: &Engine,
    name: String,
    images: Vec<String>,
    amend: bool,
    all: bool,
    tls_verify: bool,
    annotations: BTreeMap<String, String>,
    instance: InstanceSpec,
    subject: Option<String>,
    digest: Option<String>,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    bounded(&images)?;
    let annotations = map_of(annotations)?;
    let access = registry_access_of(fds, access)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            let o = podman::manifests::CreateOptions {
                amend,
                all,
                tls_verify,
                annotations,
                instance,
                subject,
                digest,
            };
            podman::manifests::create_of(&state, &name, images, o, access)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn manifest_inspect(
    engine: &Engine,
    name: String,
    tls_verify: bool,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<ManifestListRecord, EngineError> {
    let access = registry_access_of(fds, access)?;
    engine
        .api_cancelled(ErrorKind::Image, |state| async move {
            podman::manifests::inspect_of(&state, &name, tls_verify, access).await
        })
        .await
}

pub(super) async fn manifest_remote(
    engine: &Engine,
    name: String,
    tls_verify: bool,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<ManifestListRecord, EngineError> {
    let access = registry_access_of(fds, access)?;
    engine
        .api_cancelled(ErrorKind::Image, |state| async move {
            podman::manifests::remote_inspect_of(&state, &name, tls_verify, access).await
        })
        .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter for each field of the varlink call"
)]
pub(super) async fn manifest_add_images(
    engine: &Engine,
    name: String,
    images: Vec<String>,
    all: bool,
    instance: InstanceSpec,
    tls_verify: bool,
    access: Option<u32>,
    fds: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    bounded(&images)?;
    let access = registry_access_of(fds, access)?;
    engine
        .api_cancelled(ErrorKind::Image, |state| async move {
            podman::manifests::add_images_of(
                &state, &name, images, all, instance, tls_verify, access,
            )
            .await
            .map(|id| Id { id })
        })
        .await
}

pub(super) async fn manifest_remove_instance(
    engine: &Engine,
    name: String,
    digest: String,
) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::manifests::remove_instance_of(&state, &name, &digest)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn manifest_annotate(
    engine: &Engine,
    name: String,
    instance: Option<String>,
    spec: InstanceSpec,
    index_annotations: BTreeMap<String, String>,
    subject: Option<String>,
) -> Result<Id, EngineError> {
    let index_annotations = map_of(index_annotations)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::manifests::annotate_of(
                &state,
                &name,
                instance.as_deref(),
                spec,
                &index_annotations,
                subject.as_deref(),
            )
            .await
            .map(|id| Id { id })
        })
        .await
}

pub(super) async fn manifest_add_artifact(
    engine: &Engine,
    name: String,
    spec: ManifestArtifactSpec,
    tls_verify: bool,
    access: Option<u32>,
    pipes: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    if spec.titles.len() > velarx_proto::engine::MAX_ARTIFACT_FILES {
        return Err(EngineError::invalid(format!(
            "at most {} files in an artifact",
            velarx_proto::engine::MAX_ARTIFACT_FILES
        )));
    }
    let mut named = Descriptors::new(pipes);
    let access = registry_access_in(&mut named, access)?;
    let files = named.rest();
    if files.len() != spec.titles.len() {
        return Err(EngineError::invalid(
            "an artifact has a descriptor for each of its titles".into(),
        ));
    }
    // (each is opened again by its path in /proc, with the rights of
    // the engine: only a regular file the caller opened for reading,
    // not a descriptor of a path (O_PATH) nor one opened for writing
    // only; a pipe or a socket would wait for its writer)
    for (title, f) in spec.titles.iter().zip(&files) {
        use rustix::fs::{FileType, OFlags};
        let regular = rustix::fs::fstat(f)
            .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::RegularFile);
        let readable = rustix::fs::fcntl_getfl(f)
            .is_ok_and(|fl| !fl.contains(OFlags::PATH) && (fl & OFlags::RWMODE) != OFlags::WRONLY);
        if !regular || !readable {
            return Err(EngineError::invalid(format!(
                "the descriptor of the file {title} is not a regular file open for reading"
            )));
        }
    }
    engine
        .api(ErrorKind::Image, |state| async move {
            podman::manifests::add_artifact_of(&state, &name, spec, files, tls_verify, access)
                .await
                .map(|id| Id { id })
        })
        .await
}
