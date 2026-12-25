// SPDX-License-Identifier: Apache-2.0
//! The [`BuildBackend`] of the engine's own services: what a build asks of
//! the engine is done in this process.

use super::build::{
    BuildBackend, BuildHold, BuildResult, ChangesDir, Commit, ImageFiles, ImageMeta, ImageTree,
    LayerChanges, MountedImage, StepEnd,
};
use super::{
    image_id, AddOptions, AttachEvent, Cancel, Changes, ContainerService, CreateContainerRequest,
    ImageService, InstanceOptions, PullOptions, PushOptions, TransferProgress,
};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::warn;
use velarx_base::sync::Locked;
use velarx_content::layer::dirtar;
use velarx_content::pull::net::origin::{OriginUrls, UrlError, UrlTrailer};
use velarx_proto::buildwork::Walk;
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::ImageError;

type ImageResult<T> = Result<T, ImageError>;

/// The builds' way to the image and container services of this engine.
pub struct EngineBackend {
    images: Arc<ImageService>,
    containers: Arc<ContainerService>,
    /// The downloads of ADD (the registry fetcher's).
    fetcher: OriginUrls,
}

impl EngineBackend {
    pub fn new(
        images: Arc<ImageService>,
        containers: Arc<ContainerService>,
    ) -> std::io::Result<Self> {
        let fetcher = images
            .url_fetcher()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Self {
            images,
            containers,
            fetcher,
        })
    }

    /// The image `image` mounted (none: an empty tree).
    async fn mounted(&self, image: Option<&str>) -> BuildResult<MountedImage> {
        match image {
            Some(id) => {
                let (_, mount) = self.containers.mount_image(id, None).await?;
                Ok(MountedImage::new(mount))
            }
            None => Ok(MountedImage::empty()?),
        }
    }

    /// The writable layer of the build container `id` and how to read it:
    /// the engine's walk, with what `walk` leaves out, its root and its times.
    async fn writable(
        &self,
        id: &str,
        walk: &dirtar::Options,
    ) -> BuildResult<(Option<crate::storage_driver::WritableDiff>, dirtar::Options)> {
        let (diff, mut own) = self.containers.writable_diff(id).await?;
        own.exclude.extend(walk.exclude.iter().cloned());
        own.root = walk.root;
        own.mtime = walk.mtime;
        Ok((diff, own))
    }
}

fn meta(r: velarx_db::ImageRecord) -> ImageMeta {
    ImageMeta {
        id: r.id,
        manifest_digest: r.manifest_digest,
        config_digest: r.config_digest,
        manifest: r.manifest,
        config: r.config,
        created_at: r.created_at,
    }
}

#[async_trait::async_trait]
impl BuildBackend for EngineBackend {
    async fn image(&self, reference: &str) -> ImageResult<ImageMeta> {
        self.images.get(reference).await.map(meta)
    }

    async fn image_id(&self, name: &str) -> Result<String, String> {
        self.images
            .resolve_image(name)
            .await
            .map(|r| image_id(&r))
            .map_err(|e| e.message)
    }

    async fn qualify(&self, reference: &str) -> ImageResult<String> {
        self.images.qualify(reference).await
    }

    fn credential_scopes(&self, reference: &str, push: bool) -> ImageResult<Vec<String>> {
        self.images.reference_credential_scopes(reference, push)
    }

    fn creation_algorithm(&self, requested: Option<&str>) -> ImageResult<Algorithm> {
        self.images.creation_algorithm(requested)
    }

    fn check_digest_algorithm(&self, algorithm: Algorithm) -> ImageResult<()> {
        self.images.check_digest_algorithm(algorithm)
    }

    async fn tag(&self, id: &str, name: &str) -> ImageResult<String> {
        self.images.tag_local(id, name).await
    }

    async fn remove_image(&self, id: &str) -> ImageResult<()> {
        self.images.remove(id, true).await.map(drop)
    }

    async fn image_tree(&self, image: Option<&str>) -> BuildResult<Box<dyn ImageTree>> {
        Ok(Box::new(self.mounted(image).await?))
    }

    async fn image_files(&self, image: Option<&str>) -> BuildResult<Box<dyn ImageFiles>> {
        Ok(Box::new(self.mounted(image).await?))
    }

    async fn hold(&self) -> ImageResult<BuildHold> {
        let hold = self.images.hold_build()?;
        Ok(BuildHold::new(hold.name().to_string(), hold))
    }

    async fn pin(&self, hold: &str, id: String) -> ImageResult<Option<String>> {
        self.images.pin_image(hold, &id).await
    }

    async fn cache_get(&self, parent: &str, key: &str, hold: &str) -> ImageResult<Option<String>> {
        self.images.build_cache_get(parent, key, hold).await
    }

    async fn cache_put(&self, parent: &str, key: &str, id: &str) -> ImageResult<()> {
        self.images.build_cache_put(parent, key, id).await
    }

    async fn prune_cache(&self) -> ImageResult<(Vec<String>, u64)> {
        self.images.prune_build_cache().await
    }

    async fn commit(&self, changes: Option<LayerChanges>, commit: Commit) -> BuildResult<String> {
        let Commit {
            spec,
            progress,
            cancel,
        } = commit;
        let parent = spec.parent.clone();
        let parent = parent.as_deref();
        let mut opts = self.images.layer_commit_options(spec, progress).await?;
        opts.cancel = cancel;
        let id = match changes {
            None => self.images.commit_changes(parent, None, &opts).await,
            Some(LayerChanges::Dir(dir)) => {
                self.images
                    .commit_changes(parent, Some(Changes::Dir(dir)), &opts)
                    .await
            }
            Some(LayerChanges::Container(id)) => {
                let (diff, walk) = self.writable(&id, &opts.walk).await?;
                opts.walk = walk;
                self.images
                    .commit_changes(parent, diff.map(Changes::Writable), &opts)
                    .await
            }
        };
        Ok(id?)
    }

    async fn changes_dir(&self, id: &str, walk: &Walk) -> BuildResult<Option<ChangesDir>> {
        let (diff, walk) = self.writable(id, &super::walk_options(walk)).await?;
        let Some(diff) = diff else {
            return Ok(None);
        };
        let dir = diff.directory(&walk)?;
        Ok(Some(ChangesDir {
            path: dir.path,
            walk: dir.walk,
        }))
    }

    async fn manifest_lookup(&self, name: &str) -> ImageResult<Option<String>> {
        Ok(self.images.manifest_lookup(name).await?.map(|l| l.id))
    }

    async fn manifest_create(&self, name: &str, algorithm: Algorithm) -> ImageResult<String> {
        self.images
            .manifest_create(
                name,
                &[],
                &AddOptions::default(),
                &Default::default(),
                true,
                Some(algorithm.name()),
            )
            .await
    }

    async fn manifest_add(
        &self,
        list: &str,
        id: &str,
        platform: Option<&velarx_registry::target::Platform>,
    ) -> ImageResult<()> {
        let add = AddOptions {
            instance: InstanceOptions {
                os: platform.map(|p| p.os.clone()),
                arch: platform.map(|p| p.arch.clone()),
                variant: platform.and_then(|p| p.variant.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        self.images
            .manifest_add(list, &[format!("containers-storage:{id}")], &add)
            .await
            .map(drop)
    }

    async fn pull(
        &self,
        reference: &str,
        opts: &PullOptions,
        progress: mpsc::Sender<TransferProgress>,
    ) -> ImageResult<String> {
        self.images
            .pull_with(reference, Default::default(), opts, progress)
            .await
            .map(|pulled| pulled.id)
    }

    async fn remote_digest(&self, reference: &str, opts: &PullOptions) -> ImageResult<Digest> {
        self.images.remote_digest(reference, opts).await
    }

    async fn remote_manifest(
        &self,
        reference: &str,
        tls_verify: bool,
        access: &velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<serde_json::Value> {
        self.images
            .remote_manifest(reference, tls_verify, access)
            .await
    }

    async fn push(
        &self,
        id: &str,
        destination: &str,
        tls_verify: bool,
        access: velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<()> {
        let opts = PushOptions {
            tls_verify,
            access,
            destination: Some(destination.to_string()),
            ..Default::default()
        };
        self.images.push_with(id, &opts).await.map(drop)
    }

    async fn fetch_url(
        &self,
        url: &str,
        limit: u64,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) -> std::io::Result<()> + Send),
    ) -> Result<UrlTrailer, UrlError> {
        self.fetcher.fetch(url, limit, sink).await
    }

    async fn create_container(&self, req: CreateContainerRequest) -> BuildResult<String> {
        Ok(self.containers.create(req).await?)
    }

    async fn run_attached(
        &self,
        id: &str,
        input: Option<mpsc::Receiver<Vec<u8>>>,
        output: mpsc::Sender<(bool, Vec<u8>)>,
        mut cancel: Cancel,
    ) -> BuildResult<StepEnd> {
        let cs = &self.containers;
        let dir = cs.start_with(id, true).await?;
        let mut stream = cs
            .attach_stream(
                &dir,
                &velarx_wire::monitor::proto::Attach {
                    start: true,
                    stdin: input.is_some(),
                    ..Default::default()
                },
            )
            .await?;
        let mut input = input;
        let mut pipe = stream.input();
        let mut killed = false;
        let code = loop {
            if pipe.take_end() {
                let _ = stream.eof().await;
            }
            let event = tokio::select! {
                e = stream.next() => e,
                r = pipe.flush(), if !pipe.is_empty() => {
                    // the step takes no more input
                    if r.is_err() {
                        input = None;
                    }
                    continue;
                }
                chunk = async {
                    match input.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if pipe.is_empty() => {
                    match chunk {
                        Some(data) => pipe.queue(&data),
                        None => {
                            input = None;
                            pipe.end();
                        }
                    }
                    continue;
                }
                () = cancel.wait(), if !killed => {
                    killed = true;
                    if let Err(e) = cs.kill(id, "SIGKILL").await {
                        warn!("Cannot kill the build container {id}: {e}");
                    }
                    continue;
                }
            };
            match event {
                Ok(Some(AttachEvent::Stdout(d))) => {
                    let _ = output.send((false, d)).await;
                }
                Ok(Some(AttachEvent::Stderr(d))) => {
                    let _ = output.send((true, d)).await;
                }
                Ok(Some(AttachEvent::Exit(code))) => break code,
                Ok(None) | Err(_) => break cs.wait(id).await?,
            }
        };
        // The container is stopped (its root file system unmounted) before
        // its upper directory is read.
        let _ = cs.wait(id).await?;
        Ok(StepEnd { code, killed })
    }

    async fn remove_container(&self, id: &str) -> BuildResult<()> {
        Ok(self.containers.delete(id, true).await?)
    }

    async fn container_id_maps(
        &self,
        id: &str,
    ) -> BuildResult<(
        Vec<velarx_proto::pod::IdMapping>,
        Vec<velarx_proto::pod::IdMapping>,
    )> {
        let rec = self.containers.inspect(id).await?;
        let cfg: crate::container::ContainerConfig = serde_json::from_str(&rec.config)?;
        Ok((cfg.uid_mappings, cfg.gid_mappings))
    }

    fn step_begun(&self, id: &str) {
        self.containers.build_steps.locked().insert(id.to_string());
    }

    fn step_ended(&self, id: &str) {
        self.containers.build_steps.locked().remove(id);
    }

    fn run_dir(&self) -> PathBuf {
        self.containers.state_dir.join("build")
    }
}

#[cfg(test)]
mod tests {
    /// The build cache records the steps on no image under the name the
    /// builds give it.
    #[test]
    fn the_parent_of_a_step_from_scratch_is_the_one_of_the_database() {
        assert_eq!(super::super::build::SCRATCH, velarx_db::BUILD_SCRATCH);
    }
}
