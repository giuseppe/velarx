// SPDX-License-Identifier: Apache-2.0
//! `runtime.v1.ImageService`.

use super::convert::*;
use super::{once, status, Cri, Stream};
use crate::api::*;
use crate::engine::{found, Engine, EngineError};
use tonic::{Request, Response, Status};
use velarx_base::sync::Locked;

/// How a pull in progress is found for a name.
enum Pull {
    /// By one of its names
    Named(velarx_proto::workload::ImageRecord),
    /// By its id or the start of it
    Id(velarx_proto::workload::ImageRecord),
    /// `want` starts the ids of several pulls
    Several,
    None,
}

impl<E: Engine> Cri<E> {
    /// The engine resolves the name (short names, IDs, digests).  An image
    /// that is a pull in progress is found too, by its id or a name: the
    /// kubelet asks for the image it pulled, and its containers run on it.
    /// A pull that started after the image of the store came has the name,
    /// as for a container.
    pub(crate) async fn find_image(
        &self,
        want: &str,
    ) -> Result<Option<velarx_proto::workload::ImageRecord>, Status> {
        if want.is_empty() {
            return Err(Status::invalid_argument("no image"));
        }
        // (the pulls before the store: one that is completed in between is
        // in the store by the time the store is asked)
        let pulls = self.engine.image_pulls(false).await.map_err(status)?;
        let pull = self.pull_of(&pulls, want).await?;
        let stored = found(self.engine.image_inspect(want).await).map_err(status)?;
        // (whether the store found it by a name, which it looks at before
        // the starts of the ids: one the short name resolves to, an alias
        // with its own tag, or a local one, which `cafe:latest` is and no id)
        let stored = match stored {
            Some(image) if starts_id(want, &image) && !matches!(pull, Pull::None) => {
                let one = std::slice::from_ref(&image);
                let named = is_short_name(want)
                    && (matches!(self.engine.image_resolve(want).await,
                        Ok(names) if names.iter().any(|n| pull_named(one, n).is_some()))
                        || matches!(self.engine.image_inspect(&format!("{want}:latest")).await,
                            Ok(n) if n.id == image.id));
                Some((image, named))
            }
            Some(image) => Some((image, true)),
            None => None,
        };
        let several = || {
            Err(Status::invalid_argument(format!(
                "{want}: the start of the id of several images"
            )))
        };
        Ok(match (stored, pull) {
            (None, Pull::Several) => return several(),
            (None, Pull::Named(pull) | Pull::Id(pull)) => Some(pull),
            (None, Pull::None) => None,
            // a name before the start of an id
            (Some((image, true)), Pull::Id(_) | Pull::Several) => Some(image),
            (Some((_, false)), Pull::Named(pull)) => Some(pull),
            // the starts of the ids of two images name neither
            (Some((_, false)), Pull::Several) => return several(),
            (Some((image, false)), Pull::Id(pull)) if pull.id != image.id => return several(),
            // of one kind: the newer
            (Some((image, _)), Pull::Named(pull) | Pull::Id(pull))
                if pull.stored_ns > image.stored_ns =>
            {
                Some(pull)
            }
            (Some((image, _)), _) => Some(image),
        })
    }

    /// The pull `want` names among `pulls`, as the engine lists them (full
    /// names): one with the name, else for a short name the first of the
    /// names the engine pulls it by that a pull has, else by its id.
    async fn pull_of(
        &self,
        pulls: &[velarx_proto::workload::ImageRecord],
        want: &str,
    ) -> Result<Pull, Status> {
        if let Some(pull) = pull_named(pulls, want) {
            return Ok(Pull::Named(pull.clone()));
        }
        if pulls.is_empty() {
            return Ok(Pull::None);
        }
        if is_short_name(want) {
            let names = match self.engine.image_resolve(want).await {
                Ok(names) => names,
                // (what the engine takes for no name names no pull)
                Err(EngineError::Invalid(_)) => vec![],
                Err(e) => return Err(status(e)),
            };
            if let Some(pull) = names.iter().find_map(|n| pull_named(pulls, n)) {
                return Ok(Pull::Named(pull.clone()));
            }
        }
        Ok(match pull_with_id(pulls, want) {
            Ok(Some(pull)) => Pull::Id(pull.clone()),
            Ok(None) => Pull::None,
            Err(_) => Pull::Several,
        })
    }

    /// The image RemoveImage removes for `want`: the one ImageStatus finds,
    /// else a pull that failed, which is no image of the node and is removed
    /// as one (its staging goes with it).
    async fn image_to_remove(
        &self,
        want: &str,
    ) -> Result<Option<velarx_proto::workload::ImageRecord>, Status> {
        if let Some(image) = self.find_image(want).await? {
            return Ok(Some(image));
        }
        let pulls = self.engine.image_pulls(true).await.map_err(status)?;
        match self.pull_of(&pulls, want).await? {
            Pull::Named(pull) | Pull::Id(pull) => Ok(Some(pull)),
            Pull::None => Ok(None),
            Pull::Several => Err(Status::invalid_argument(format!(
                "{want}: the start of the id of several images"
            ))),
        }
    }

    /// The artifact of the store `want` names (a name, a digest, or a name
    /// with the digest, as `repoDigests` says it), when it is not an image:
    /// the lookup is in the store's list; the engine makes a name of a short
    /// one.
    async fn find_artifact(&self, want: &str) -> Result<Option<Lookup>, Status> {
        let all = self.engine.artifact_list().await.map_err(status)?;
        match artifact_lookup(&all, want) {
            Lookup::None if !want.contains('@') => {
                Ok(found(self.engine.artifact_inspect(want).await)
                    .map_err(status)?
                    .map(|a| {
                        // (a pull between the list and the inspect: the
                        // artifact is not in the list)
                        let mut names: Vec<_> =
                            all.into_iter().filter(|n| n.digest == a.digest).collect();
                        if names.is_empty() {
                            names.push(a.clone());
                        }
                        Lookup::Name(a.name, names)
                    }))
            }
            Lookup::None => Ok(None),
            Lookup::Ambiguous => Err(Status::invalid_argument(format!(
                "{want}: the start of the digest of several artifacts"
            ))),
            found => Ok(Some(found)),
        }
    }

    /// The image of the infra containers: the one the CRI makes sandboxes
    /// with, else the engine's (asked once: `RuntimeInspect` is the whole
    /// system record, and the kubelet asks for the status of an image at
    /// each container it makes).
    async fn infra_image(&self) -> Result<String, Status> {
        let sandbox_image = &self.settings().sandbox_image;
        if !sandbox_image.is_empty() {
            return Ok(sandbox_image.clone());
        }
        if let Some(image) = self.engine_infra_image.locked().clone() {
            return Ok(image);
        }
        let image = self.engine.version().await.map_err(status)?.infra_image;
        *self.engine_infra_image.locked() = Some(image.clone());
        Ok(image)
    }

    /// The images the garbage collection of the kubelet leaves.
    async fn pinned(&self) -> Result<Pinned, Status> {
        Ok(Pinned {
            infra: self.infra_image().await?,
            patterns: self.settings().pinned_images.clone(),
        })
    }

    async fn list_images_of(&self, filter: Option<&ImageFilter>) -> Result<Vec<Image>, Status> {
        let pinned = self.pinned().await?;
        let want = filter
            .and_then(|f| f.image.as_ref())
            .map(|s| s.image.as_str())
            .filter(|s| !s.is_empty());
        if let Some(w) = want {
            if let Some(i) = self.find_image(w).await? {
                return Ok(vec![image_of(&i, &pinned)]);
            }
            return Ok(match self.find_artifact(w).await? {
                Some(Lookup::Name(_, names) | Lookup::Manifest(names)) => {
                    vec![artifact_image_of(&names)]
                }
                _ => Vec::new(),
            });
        }
        // (the pulls before the store: one that is completed in between is
        // in both lists, not in neither)
        let pulls = self.engine.image_pulls(false).await.map_err(status)?;
        let all = self.engine.image_list().await.map_err(status)?;
        let artifacts = self.engine.artifact_list().await.map_err(status)?;
        Ok(all
            .iter()
            .chain(
                pulls
                    .iter()
                    .filter(|p| !all.iter().any(|i| completed(i, p))),
            )
            .map(|i| image_of(i, &pinned))
            .chain(artifact_images_of(&artifacts))
            .collect())
    }
}

#[tonic::async_trait]
impl<E: Engine> image_service_server::ImageService for Cri<E> {
    type StreamImagesStream = Stream<StreamImagesResponse>;

    async fn list_images(
        &self,
        req: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let images = self.list_images_of(req.get_ref().filter.as_ref()).await?;
        Ok(Response::new(ListImagesResponse { images }))
    }

    async fn stream_images(
        &self,
        req: Request<StreamImagesRequest>,
    ) -> Result<Response<Self::StreamImagesStream>, Status> {
        let images = self.list_images_of(req.get_ref().filter.as_ref()).await?;
        Ok(Response::new(once(StreamImagesResponse { images })))
    }

    async fn image_status(
        &self,
        req: Request<ImageStatusRequest>,
    ) -> Result<Response<ImageStatusResponse>, Status> {
        let spec = req.get_ref().image.clone().unwrap_or_default();
        self.known_handler(&spec.runtime_handler).await?;
        let want = if spec.image.is_empty() {
            &spec.image_ref
        } else {
            &spec.image
        };
        let Some(found) = self.find_image(want).await? else {
            let image = match self.find_artifact(want).await? {
                Some(Lookup::Name(_, names) | Lookup::Manifest(names)) => Some((
                    artifact_image_of(&names),
                    serde_json::json!({"id": names.first().map(|a| &a.digest), "artifactType": names.first().map(|a| &a.artifact_type)}),
                )),
                _ => None,
            };
            let mut info = std::collections::HashMap::new();
            if let (true, Some((_, document))) = (req.get_ref().verbose, &image) {
                info.insert("info".to_string(), document.to_string());
            }
            return Ok(Response::new(ImageStatusResponse {
                image: image.map(|(i, _)| i),
                info,
            }));
        };
        let pinned = self.pinned().await?;
        let mut info = std::collections::HashMap::new();
        if req.get_ref().verbose {
            info.insert(
                "info".to_string(),
                serde_json::json!({"id": found.id, "size": found.size, "user": found.config.user})
                    .to_string(),
            );
        }
        Ok(Response::new(ImageStatusResponse {
            image: Some(image_of(&found, &pinned)),
            info,
        }))
    }

    async fn pull_image(
        &self,
        req: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        let r = req.get_ref();
        let spec = r.image.clone().unwrap_or_default();
        // (the handlers have no image store of their own, none has CRI-O's
        // `runtime_pull_image`: the engine's is every handler's)
        self.known_handler(&spec.runtime_handler).await?;
        let reference = if spec.user_specified_image.is_empty() {
            spec.image
        } else {
            spec.user_specified_image
        };
        if reference.is_empty() {
            return Err(Status::invalid_argument("no image to pull"));
        }
        let access = r.auth.as_ref().map(auth_of).transpose()?.flatten();
        // (the namespace of the pod the kubelet pulls for)
        let namespace = r
            .sandbox_config
            .as_ref()
            .and_then(|s| s.metadata.as_ref())
            .map(|m| m.namespace.as_str())
            .filter(|n| !n.is_empty());
        let pull = |lazy| {
            self.engine
                .image_pull(&reference, namespace, access.as_ref(), lazy)
        };
        let pulled = match pull(self.lazy).await {
            Err(EngineError::NotLazy(why)) => {
                tracing::info!("{reference} is pulled whole: {why}");
                pull(Default::default()).await
            }
            pulled => pulled,
        }
        .map_err(status);
        if let Some(m) = &self.metrics {
            match &pulled {
                Ok(p) => m.pulled(&p.stats),
                Err(e) => m.pull_failed(e.code()),
            }
        }
        let id = pulled?.id;
        // (an artifact is answered by its digest: its id is the hex of it)
        Ok(Response::new(PullImageResponse {
            image_ref: artifact_id(&id).to_string(),
        }))
    }

    async fn remove_image(
        &self,
        req: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        let spec = req.get_ref().image.clone().unwrap_or_default();
        let want = if spec.image.is_empty() {
            &spec.image_ref
        } else {
            &spec.image
        };
        if let Some(i) = self.image_to_remove(want).await? {
            // (a pull in progress goes by the digest of its manifest, which
            // is its alone: its id is also the id of an image of the store
            // with the same configuration, and its tag may be a newer pull's.
            // The digest without a repository removes the image too when the
            // pull was completed since)
            let image = if i.lazy { &i.digest } else { &i.id };
            // (an image that a call at the same time removed is gone: done)
            found(self.engine.image_remove(image).await).map_err(status)?;
            // (an id in full is of every image of that configuration, an
            // image of the store and the pulls that have it, those that
            // failed too: the kubelet removes an image by its id, once, and
            // each goes)
            let mut gone = vec![i.digest.clone()];
            while is_id_of(want, &i) {
                match self.image_to_remove(want).await? {
                    Some(next) if !gone.contains(&next.digest) => {
                        let image = if next.lazy { &next.digest } else { &next.id };
                        found(self.engine.image_remove(image).await).map_err(status)?;
                        gone.push(next.digest);
                    }
                    _ => break,
                }
            }
        } else {
            // (a name removes that name, a digest every name of the manifest
            // that is still of it: one that a pull moved to another manifest
            // since the list stays)
            match self.find_artifact(want).await? {
                Some(Lookup::Name(name, _)) => {
                    found(self.engine.artifact_remove(&name).await).map_err(status)?;
                }
                Some(Lookup::Manifest(names)) => {
                    for a in names {
                        found(self.engine.artifact_remove_if(&a.name, &a.digest).await)
                            .map_err(status)?;
                    }
                }
                _ => {}
            }
        }
        Ok(Response::new(RemoveImageResponse {}))
    }

    async fn image_fs_info(
        &self,
        _req: Request<ImageFsInfoRequest>,
    ) -> Result<Response<ImageFsInfoResponse>, Status> {
        let u = self.engine.store_usage().await.map_err(status)?;
        let usage = |mountpoint: &str, bytes: u64, inodes: Option<u64>| FilesystemUsage {
            timestamp: now_ns(),
            fs_id: Some(FilesystemIdentifier {
                mountpoint: mountpoint.to_string(),
            }),
            used_bytes: u64v(bytes),
            inodes_used: inodes.and_then(u64v),
        };
        Ok(Response::new(ImageFsInfoResponse {
            image_filesystems: vec![usage(&u.mountpoint, u.images_bytes, u.inodes_used)],
            container_filesystems: vec![usage(
                &u.containers_mountpoint,
                u.containers_bytes,
                u.containers_inodes_used,
            )],
        }))
    }
}
