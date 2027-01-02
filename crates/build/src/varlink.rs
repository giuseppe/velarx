// SPDX-License-Identifier: Apache-2.0
//! The [`BuildBackend`] of a build that runs apart from the engine: each
//! method is a call of `org.velarx.Engine` on a connection of its own.
//!
//! A call that the engine refuses because it restarts is made again on a
//! new connection, which waits in the queue of the socket for the engine
//! that follows (no polling, no sleep: the wait is the engine's).  A RUN
//! step whose attach ends with the engine that served it (its monitor goes
//! on) gets its status from `ContainerWait` on the engine that follows.
//! The descriptors a call carries are not sent twice: such a call is made
//! once.

use crate::backend::{
    BuildBackend, BuildHold, ChangesDir, Commit, ImageFiles, ImageMeta, ImageTree, LayerChanges,
    PullOptions, StepEnd, UrlError,
};
use crate::{BuildError, BuildResult, Cancel, MountedImage};
use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use velarx_proto::buildwork::{ImageDocuments, UrlFetched, Walk};
use velarx_proto::connect::{self, Conn, Dial};
use velarx_proto::engine::{
    AttachOptions, Document, EngineError, EngineProxy, InstanceSpec, PlatformSpec, PullSpec,
    PushSpec,
};
use velarx_proto::request::CreateContainerRequest;
use velarx_proto::workload::TransferProgress;
use velarx_proto::zlink::futures_util::StreamExt;
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::ImageError;

type ImageResult<T> = Result<T, ImageError>;

/// How many times a call the engine refused as it restarts is made again.
const RESTART_RETRIES: u32 = 8;

/// The most bytes of a document a reply carries in a pipe.
const MAX_DOCUMENT: u64 = 64 << 20;

/// Why a call failed: what the engine said, or the connection.
#[derive(Debug)]
pub enum Failure {
    Engine(EngineError),
    Connection(String),
}

impl Failure {
    fn missing(&self) -> bool {
        matches!(
            self,
            Failure::Engine(
                EngineError::NoSuchImage { .. }
                    | EngineError::NoSuchContainer { .. }
                    | EngineError::NoSuchObject { .. }
            )
        )
    }

    fn text(&self) -> String {
        match self {
            Failure::Engine(e) => e.to_string(),
            Failure::Connection(e) => e.clone(),
        }
    }
}

impl From<EngineError> for Failure {
    fn from(e: EngineError) -> Self {
        Failure::Engine(e)
    }
}

impl From<velarx_proto::zlink::Error> for Failure {
    fn from(e: velarx_proto::zlink::Error) -> Self {
        Failure::Connection(format!("the engine: {e}"))
    }
}

impl From<connect::ConnectError> for Failure {
    fn from(e: connect::ConnectError) -> Self {
        Failure::Connection(format!("cannot reach the engine: {e}"))
    }
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Failure::Connection(e.to_string())
    }
}

impl From<Failure> for ImageError {
    fn from(f: Failure) -> Self {
        if f.missing() {
            ImageError::NotFound(f.text())
        } else {
            ImageError::Invalid(f.text())
        }
    }
}

impl From<Failure> for BuildError {
    fn from(f: Failure) -> Self {
        BuildError::Image(f.into())
    }
}

/// Whether the engine refused the call because it restarts: the next
/// connection reaches the engine that follows.
fn restarting(e: &EngineError) -> bool {
    matches!(e, EngineError::Unavailable { message, .. } if message == velarx_proto::RESTARTING)
}

/// A call on a connection of its own, made again (its arguments evaluated
/// again) while the engine refuses it as it restarts.
macro_rules! call {
    ($self:expr, $method:ident ( $($arg:expr),* $(,)? )) => {{
        let mut refused = 0;
        loop {
            let mut conn = $self.conn().await?;
            match conn.$method($($arg),*).await {
                Ok(Ok(r)) => break Ok::<_, Failure>(r),
                Ok(Err(e)) if restarting(&e) && refused < RESTART_RETRIES => refused += 1,
                Ok(Err(e)) => break Err(Failure::from(e)),
                Err(e) => break Err(Failure::from(e)),
            }
        }
    }};
}

/// The engine, as a build that runs apart from it reaches it.
pub struct VarlinkBackend {
    dial: Dial,
    run_dir: PathBuf,
}

impl VarlinkBackend {
    /// The engine reached by `dial`; `run_dir` the directory of the builds
    /// of this process on a tmpfs (the secrets and agent sockets of the
    /// steps).
    pub fn new(dial: Dial, run_dir: PathBuf) -> Self {
        Self { dial, run_dir }
    }

    async fn conn(&self) -> Result<Conn, Failure> {
        Ok(connect::connect_checked_via(&self.dial).await?)
    }

    /// The document a reply carries, inline or in the pipe it names.
    async fn document<T: serde::de::DeserializeOwned>(
        doc: Document,
        mut fds: Vec<OwnedFd>,
    ) -> Result<T, Failure> {
        let bytes = match (doc.inline, doc.fd) {
            (Some(v), _) => {
                return serde_json::from_value(v).map_err(|e| Failure::Connection(e.to_string()))
            }
            (None, Some(at)) if (at as usize) < fds.len() => {
                let fd = fds.swap_remove(at as usize);
                read_pipe(fd, MAX_DOCUMENT).await?
            }
            _ => return Err(Failure::Connection("the engine sent no document".into())),
        };
        serde_json::from_slice(&bytes).map_err(|e| Failure::Connection(e.to_string()))
    }

    /// The image mounted, or an empty tree.
    async fn mounted(&self, image: Option<&str>) -> BuildResult<MountedImage> {
        let Some(id) = image else {
            return Ok(MountedImage::empty()?);
        };
        let mut conn = self.conn().await?;
        let (reply, fds) = conn
            .image_mount(id, None, Vec::new())
            .await
            .map_err(Failure::from)?;
        let mounted = reply.map_err(Failure::from)?;
        let root = fds
            .into_iter()
            .nth(mounted.mount as usize)
            .ok_or_else(|| Failure::Connection("the engine sent no mount".into()))?;
        Ok(MountedImage::new(root))
    }

    /// The replies of a commit: the progress to `progress`, the id at the
    /// end.
    async fn committed<S>(
        replies: S,
        progress: Option<mpsc::Sender<TransferProgress>>,
        mut cancel: Cancel,
    ) -> BuildResult<(String, Vec<String>)>
    where
        S: velarx_proto::zlink::futures_util::Stream<
            Item = velarx_proto::zlink::Result<
                Result<velarx_proto::workload::LayerCommitted, EngineError>,
            >,
        >,
    {
        let mut replies = std::pin::pin!(replies);
        loop {
            let reply = tokio::select! {
                r = replies.next() => r,
                // (the connection goes with the build: the engine stops the
                // commit)
                () = cancel.wait() => return Err(BuildError::Cancelled),
            };
            let Some(reply) = reply else {
                return Err(Failure::Connection("the commit ended without an image".into()).into());
            };
            let committed = reply.map_err(Failure::from)?.map_err(Failure::from)?;
            if let (Some(p), Some(tx)) = (committed.progress, &progress) {
                let _ = tx.try_send(p);
            }
            if let Some(id) = committed.id {
                return Ok((id, committed.verities.unwrap_or_default()));
            }
        }
    }

    /// The step's container is attached until its end; its status, or none
    /// when the attach ended without it (the engine went).
    async fn attached(
        &self,
        id: &str,
        input: Option<mpsc::Receiver<Vec<u8>>>,
        output: mpsc::Sender<(bool, Vec<u8>)>,
    ) -> BuildResult<Option<i64>> {
        use velarx_proto::stream::{Output, Reader, Session, Writer};
        let opts = AttachOptions {
            stdout: true,
            stderr: true,
            logs: false,
            stream: true,
            stdin: input.is_some(),
            detach_keys: Some(String::new()),
            stdin_once: true,
            stdin_keep_open: false,
            start: true,
            height: None,
            width: None,
        };
        let conn = self.conn().await?;
        let name = id.to_string();
        let opened = velarx_proto::session_call!(conn, container_attach(&name, opts)).await;
        let (first, replies) = opened.map_err(|e| match e {
            velarx_proto::stream::OpenError::Engine(e) => Failure::from(e),
            velarx_proto::stream::OpenError::Protocol(e) => Failure::from(e),
        })?;
        let dial = self.dial.clone();
        let session = Session::of_first(first, replies, move |session, what| {
            let dial = dial.clone();
            async move { control(&dial, &session, what).await }
        })?
        .ok_or_else(|| Failure::Connection("the engine attached to nothing".into()))?;
        // (the output of the step, each stream to the build as it comes)
        let (out, out_read) = tokio::io::duplex(64 << 10);
        let (err, err_read) = tokio::io::duplex(64 << 10);
        let forwards = [(false, out_read), (true, err_read)].map(|(stderr, mut r)| {
            let output = output.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 << 10];
                while let Ok(n @ 1..) = r.read(&mut buf).await {
                    let _ = output.send((stderr, buf[..n].to_vec())).await;
                }
            })
        });
        // (the input of the step, then its end)
        let reader = input.map(|mut rx| {
            let (mut w, r) = tokio::io::duplex(64 << 10);
            tokio::spawn(async move {
                while let Some(chunk) = rx.recv().await {
                    if w.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                let _ = w.shutdown().await;
            });
            Box::new(r) as Reader
        });
        let ended = velarx_proto::stream::serve_to(
            session,
            reader,
            Output::split(Box::new(out) as Writer, Box::new(err) as Writer),
            None,
        )
        .await;
        for f in forwards {
            let _ = f.await;
        }
        Ok(ended.exit)
    }

    /// Wait for the container `id` to exit: its status.
    async fn wait_exit(&self, id: &str) -> BuildResult<i64> {
        use velarx_proto::wait::WaitCondition;
        let mut refused = 0;
        loop {
            let mut conn = self.conn().await?;
            let replies = conn
                .container_wait(id, vec![WaitCondition::Exited], 0)
                .await
                .map_err(Failure::from)?;
            let mut replies = std::pin::pin!(replies);
            // (the first reply says that the wait is armed: the exit comes
            // in a later one)
            let reply = loop {
                match replies.next().await {
                    Some(Ok(Ok(w))) if w.status_code.is_none() && w.condition.is_none() => {}
                    other => break other,
                }
            };
            match reply {
                Some(Ok(Ok(w))) => return Ok(w.status_code.unwrap_or(-1)),
                Some(Ok(Err(e))) if restarting(&e) && refused < RESTART_RETRIES => refused += 1,
                Some(Ok(Err(e))) => return Err(Failure::from(e).into()),
                // (the engine went while it waited: the next one is asked)
                Some(Err(_)) | None if refused < RESTART_RETRIES => refused += 1,
                Some(Err(e)) => return Err(Failure::from(e).into()),
                None => {
                    return Err(
                        Failure::Connection("the wait ended without a status".into()).into(),
                    )
                }
            }
        }
    }
}

/// What the build tells the engine of a session (on a connection of its
/// own).
async fn control(
    dial: &Dial,
    session: &str,
    what: velarx_proto::stream::Control,
) -> std::io::Result<()> {
    use velarx_proto::stream::Control;
    let mut conn = connect::connect_checked_via(dial)
        .await
        .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
    let answered = match what {
        Control::CloseStdin => conn.session_close_stdin(session).await,
        Control::Detach => conn.session_detach(session).await,
    };
    match answered {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(std::io::Error::other(e.to_string())),
        Err(e) => Err(std::io::Error::other(e.to_string())),
    }
}

/// The content of the pipe `fd`, at most `max` bytes.
async fn read_pipe(fd: OwnedFd, max: u64) -> Result<Vec<u8>, Failure> {
    let pipe = tokio::net::unix::pipe::Receiver::from_owned_fd(fd)?;
    let mut bytes = Vec::new();
    pipe.take(max + 1).read_to_end(&mut bytes).await?;
    if bytes.len() as u64 > max {
        return Err(Failure::Connection(
            "the engine sent too large a document".into(),
        ));
    }
    Ok(bytes)
}

/// The credentials of a call: the sealed memory file and its position.
fn sealed(
    access: &velarx_registry::auth::RegistryAccess,
) -> Result<(Option<u32>, Vec<OwnedFd>), Failure> {
    Ok(access.sealed()?)
}

/// A pipe with `bytes`, for a call that takes a document.
fn pipe_of(bytes: Vec<u8>) -> Result<OwnedFd, Failure> {
    Ok(connect::filled_pipe(bytes)?)
}

/// An index as a registry serves it (the instances with their platforms),
/// from what the engine says of it; the manifest of an image has no
/// `manifests`.
fn index_json(list: &velarx_proto::workload::ManifestListRecord) -> serde_json::Value {
    let manifests: Vec<serde_json::Value> = list
        .manifests
        .iter()
        .map(|m| {
            let mut v = serde_json::json!({
                "mediaType": m.media_type,
                "digest": m.digest,
                "size": m.size,
                "annotations": m.annotations,
            });
            if !m.artifact_type.is_empty() {
                v["artifactType"] = m.artifact_type.clone().into();
            }
            if let Some(p) = &m.platform {
                let mut platform =
                    serde_json::json!({ "os": p.os, "architecture": p.architecture });
                if !p.variant.is_empty() {
                    platform["variant"] = p.variant.clone().into();
                }
                v["platform"] = platform;
            }
            v
        })
        .collect();
    let mut index = serde_json::json!({
        "schemaVersion": list.schema_version,
        "mediaType": list.media_type,
    });
    // (the manifest of an image has no list of manifests: its record has an
    // empty one)
    if matches!(
        list.media_type.as_str(),
        "application/vnd.oci.image.index.v1+json"
            | "application/vnd.docker.distribution.manifest.list.v2+json"
    ) {
        index["manifests"] = manifests.into();
    }
    index
}

#[async_trait::async_trait]
impl BuildBackend for VarlinkBackend {
    async fn image(&self, reference: &str) -> ImageResult<ImageMeta> {
        let mut conn = self.conn().await?;
        let (reply, fds) = conn
            .image_documents(reference)
            .await
            .map_err(Failure::from)?;
        let doc = reply.map_err(Failure::from)?.image;
        let d: ImageDocuments = Self::document(doc, fds).await?;
        let digest = |s: &str| {
            Digest::parse(s)
                .map_err(|e| ImageError::Invalid(format!("the engine's digest {s}: {e}")))
        };
        Ok(ImageMeta {
            manifest_digest: digest(&d.manifest_digest)?,
            config_digest: digest(&d.config_digest)?,
            id: d.id,
            manifest: d.manifest,
            config: d.config,
            created_at: d.created_at,
        })
    }

    async fn image_id(&self, name: &str) -> Result<String, String> {
        let inspected: Result<_, Failure> = async { call!(self, image_inspect(name)) }.await;
        inspected.map(|r| r.image.id).map_err(|e| e.text())
    }

    async fn qualify(&self, reference: &str) -> ImageResult<String> {
        Ok(call!(self, image_qualify(reference))?.name)
    }

    async fn credential_scopes(&self, reference: &str, push: bool) -> ImageResult<Vec<String>> {
        Ok(call!(self, registry_credential_scopes(reference, push))?.scopes)
    }

    async fn creation_algorithm(&self, requested: Option<&str>) -> ImageResult<Algorithm> {
        let answered = call!(self, check_digest_algorithm(requested))?;
        Algorithm::from_name(&answered.algorithm)
            .map_err(|e| ImageError::Invalid(format!("the engine's algorithm: {e}")))
    }

    async fn tag(&self, id: &str, name: &str) -> ImageResult<String> {
        let full = velarx_base::reference::qualify_name(false, name);
        let split = velarx_base::reference::split(&full);
        let tag = split.tag.unwrap_or("latest");
        call!(self, image_tag(id, split.repository, tag, false))?;
        Ok(format!("{}:{tag}", split.repository))
    }

    async fn remove_image(&self, id: &str) -> ImageResult<()> {
        call!(self, image_remove(id, true, false, false, false, false))?;
        Ok(())
    }

    async fn image_tree(&self, image: Option<&str>) -> BuildResult<Box<dyn ImageTree>> {
        Ok(Box::new(self.mounted(image).await?))
    }

    async fn image_files(&self, image: Option<&str>) -> BuildResult<Box<dyn ImageFiles>> {
        Ok(Box::new(self.mounted(image).await?))
    }

    async fn hold(&self) -> ImageResult<BuildHold> {
        // (the descriptor is the hold: received close-on-exec, it is given
        // to no step)
        let mut refused = 0;
        let (held, fds) = loop {
            let mut conn = self.conn().await?;
            match conn.image_hold().await.map_err(Failure::from)? {
                (Ok(held), fds) => break (held, fds),
                (Err(e), _) if restarting(&e) && refused < RESTART_RETRIES => refused += 1,
                (Err(e), _) => return Err(Failure::from(e).into()),
            }
        };
        let fd = usize::try_from(held.hold)
            .ok()
            .and_then(|i| fds.into_iter().nth(i))
            .ok_or_else(|| Failure::Connection("the hold came without its descriptor".into()))?;
        Ok(BuildHold::new(held.name, fd))
    }

    async fn release(&self, hold: BuildHold) -> ImageResult<()> {
        let name = hold.name().to_string();
        let fd = hold.into_fd();
        // (idempotent: asked again of the engine that follows a restart)
        let mut refused = 0;
        loop {
            let mut conn = self.conn().await?;
            let given = fd.try_clone()?;
            match conn.image_hold_release(&name, 0, vec![given]).await {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) if restarting(&e) && refused < RESTART_RETRIES => refused += 1,
                Ok(Err(e)) => return Err(Failure::from(e).into()),
                Err(_) if refused < RESTART_RETRIES => refused += 1,
                Err(e) => return Err(Failure::from(e).into()),
            }
        }
    }

    async fn pin(&self, hold: &str, reference: &str) -> ImageResult<Option<String>> {
        Ok(call!(self, image_pin(hold, reference))?.id)
    }

    async fn cache_get(&self, hold: &str, parent: &str, key: &str) -> ImageResult<Option<String>> {
        Ok(call!(self, build_cache_get(hold, parent, key))?.id)
    }

    async fn cache_put(&self, hold: &str, parent: &str, key: &str, id: &str) -> ImageResult<()> {
        call!(self, build_cache_put(hold, parent, key, id))?;
        Ok(())
    }

    async fn prune_cache(&self) -> ImageResult<(Vec<String>, u64)> {
        let pruned = call!(self, build_prune())?;
        Ok((pruned.ids, pruned.space))
    }

    async fn commit(
        &self,
        changes: Option<LayerChanges>,
        commit: Commit,
    ) -> BuildResult<(String, Vec<String>)> {
        let Commit {
            spec,
            progress,
            cancel,
        } = commit;
        let spec = serde_json::to_vec(&spec)?;
        let mut conn = self.conn().await?;
        match changes {
            Some(LayerChanges::Container(id)) => {
                let replies = conn
                    .container_commit_writable(&id, 0, vec![pipe_of(spec)?])
                    .await
                    .map_err(Failure::from)?;
                Self::committed(replies, progress, cancel).await
            }
            other => {
                let mut fds = vec![pipe_of(spec)?];
                if let Some(LayerChanges::Dir(dir)) = other {
                    fds.push(OwnedFd::from(std::fs::File::open(&dir)?));
                }
                let dir = (fds.len() > 1).then_some(1);
                let replies = conn
                    .image_commit_dir(0, dir, fds)
                    .await
                    .map_err(Failure::from)?;
                Self::committed(replies, progress, cancel).await
            }
        }
    }

    async fn changes_dir(&self, id: &str, walk: &Walk) -> BuildResult<Option<ChangesDir>> {
        let mut conn = self.conn().await?;
        let (reply, fds) = conn.container_changes(id).await.map_err(Failure::from)?;
        let opened = reply.map_err(Failure::from)?;
        let Some(at) = opened.dir else {
            return Ok(None);
        };
        let dir = fds
            .into_iter()
            .nth(at as usize)
            .ok_or_else(|| Failure::Connection("the engine sent no directory".into()))?;
        let ranges = |m: &[velarx_proto::pod::IdMapping]| {
            m.iter()
                .map(|r| velarx_archive::dirtar::IdRange {
                    container: r.container_id,
                    host: r.host_id,
                    size: r.size,
                })
                .collect()
        };
        let mut options = crate::walk_options(walk);
        options.uid_map = ranges(&opened.uid_mappings);
        options.gid_map = ranges(&opened.gid_mappings);
        Ok(Some(ChangesDir { dir, walk: options }))
    }

    async fn manifest_lookup(&self, name: &str) -> ImageResult<Option<String>> {
        match call!(self, manifest_exists(name)) {
            Ok(_) => {}
            Err(e) if e.missing() => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let list = call!(self, manifest_inspect(name, true, None, Vec::new()))?;
        Ok(Some(list.id))
    }

    async fn manifest_create(&self, name: &str, algorithm: Algorithm) -> ImageResult<String> {
        let made = call!(
            self,
            manifest_create(
                name,
                Vec::new(),
                false,
                false,
                true,
                BTreeMap::new(),
                InstanceSpec::default(),
                None,
                Some(algorithm.name().to_string()),
                None,
                Vec::new(),
            )
        )?;
        Ok(made.id)
    }

    async fn manifest_add(
        &self,
        list: &str,
        id: &str,
        platform: Option<&velarx_registry::platform::Platform>,
    ) -> ImageResult<()> {
        let instance = InstanceSpec {
            os: platform.map(|p| p.os.clone()).unwrap_or_default(),
            architecture: platform.map(|p| p.arch.clone()).unwrap_or_default(),
            variant: platform.and_then(|p| p.variant.clone()).unwrap_or_default(),
            ..Default::default()
        };
        call!(
            self,
            manifest_add_images(
                list,
                vec![format!("containers-storage:{id}")],
                false,
                instance.clone(),
                true,
                None,
                Vec::new(),
            )
        )?;
        Ok(())
    }

    async fn pull(
        &self,
        reference: &str,
        opts: &PullOptions,
        progress: mpsc::Sender<TransferProgress>,
    ) -> ImageResult<String> {
        let spec = PullSpec {
            source: reference.to_string(),
            tls_verify: opts.tls_verify,
            platform: PlatformSpec {
                platform: opts.platform.clone(),
                ..Default::default()
            },
            retry: opts.retry,
            hold: opts.hold.clone(),
            ..Default::default()
        };
        let (access, fds) = sealed(&opts.access)?;
        let mut conn = self.conn().await?;
        let replies = conn
            .image_pull_progress(spec, access, fds)
            .await
            .map_err(Failure::from)?;
        let mut replies = std::pin::pin!(replies);
        while let Some(reply) = replies.next().await {
            let pulled = reply.map_err(Failure::from)?.map_err(Failure::from)?;
            if let Some(p) = pulled.progress {
                let _ = progress.try_send(p);
            }
            // (the id of the reply is the one podman shows, that of the
            // configuration; the build names the image by its id in the store)
            if let Some(id) = pulled.id {
                return Ok(self.image(&id).await?.id);
            }
        }
        Err(Failure::Connection("the pull ended without an image".into()).into())
    }

    async fn remote_digest(&self, reference: &str, opts: &PullOptions) -> ImageResult<Digest> {
        let (access, fds) = sealed(&opts.access)?;
        let mut conn = self.conn().await?;
        let digested = conn
            .registry_digest(
                reference,
                opts.tls_verify,
                opts.platform.as_deref(),
                access,
                fds,
            )
            .await
            .map_err(Failure::from)?
            .map_err(Failure::from)?;
        Digest::parse(&digested.digest)
            .map_err(|e| ImageError::Invalid(format!("the registry's digest: {e}")))
    }

    async fn remote_manifest(
        &self,
        reference: &str,
        tls_verify: bool,
        access: &velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<serde_json::Value> {
        let (at, fds) = sealed(access)?;
        let mut conn = self.conn().await?;
        let list = conn
            .manifest_remote(reference, tls_verify, at, fds)
            .await
            .map_err(Failure::from)?
            .map_err(Failure::from)?;
        Ok(index_json(&list))
    }

    async fn push(
        &self,
        id: &str,
        destination: &str,
        tls_verify: bool,
        access: velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<()> {
        let spec = PushSpec {
            images: vec![id.to_string()],
            destination: Some(destination.to_string()),
            tls_verify,
            ..Default::default()
        };
        let (at, fds) = sealed(&access)?;
        let mut conn = self.conn().await?;
        let replies = conn
            .image_push_progress(spec, at, fds)
            .await
            .map_err(Failure::from)?;
        let mut replies = std::pin::pin!(replies);
        while let Some(reply) = replies.next().await {
            reply.map_err(Failure::from)?.map_err(Failure::from)?;
        }
        Ok(())
    }

    async fn fetch_url(
        &self,
        url: &str,
        limit: u64,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) -> std::io::Result<()> + Send),
    ) -> Result<UrlFetched, UrlError> {
        let failed = |e: &dyn std::fmt::Display| UrlError::Failed(e.to_string());
        // (the engine writes the body into a file of this process, which
        // is then read: no path of it leaves the process)
        let file = tempfile::tempfile().map_err(|e| failed(&e))?;
        let given = file.try_clone().map_err(|e| failed(&e))?;
        let mut conn = self.conn().await.map_err(|e| failed(&e.text()))?;
        let fetched = match conn
            .url_fetch(url, limit, 0, vec![OwnedFd::from(given)])
            .await
        {
            Ok(Ok(f)) => f,
            Ok(Err(EngineError::InvalidArgument { cause, .. }))
                if cause == velarx_proto::buildwork::TOO_LARGE =>
            {
                return Err(UrlError::TooLarge(limit));
            }
            Ok(Err(e)) => return Err(failed(&e)),
            Err(e) => return Err(failed(&e)),
        };
        let mut file = tokio::fs::File::from_std(file);
        let mut buf = vec![0u8; 256 << 10];
        let mut left = fetched.size;
        tokio::io::AsyncSeekExt::seek(&mut file, std::io::SeekFrom::Start(0))
            .await
            .map_err(|e| failed(&e))?;
        while left > 0 {
            let n = file.read(&mut buf).await.map_err(|e| failed(&e))?;
            if n == 0 {
                return Err(failed(&"the download is shorter than the engine said"));
            }
            let n = n.min(left as usize);
            sink(&buf[..n]).map_err(|e| failed(&e))?;
            left -= n as u64;
        }
        Ok(fetched)
    }

    async fn create_container(&self, req: CreateContainerRequest) -> BuildResult<String> {
        // The id is the build's own (`StepId`): a create asked again after
        // the engine restarted finds the container the first one made.
        let body = serde_json::to_vec(&req)?;
        let mut refused = 0;
        loop {
            let mut conn = self.conn().await?;
            match conn.container_create(0, vec![pipe_of(body.clone())?]).await {
                Ok(Ok(made)) => return Ok(made.id),
                Ok(Err(e)) if restarting(&e) && refused < RESTART_RETRIES => refused += 1,
                Ok(Err(e)) => {
                    return match (&e, &req.id) {
                        (EngineError::Conflict { .. }, Some(id)) if refused > 0 => Ok(id.clone()),
                        _ => Err(BuildError::Container(e.to_string())),
                    }
                }
                Err(_) if refused < RESTART_RETRIES => refused += 1,
                Err(e) => return Err(Failure::from(e).into()),
            }
        }
    }

    async fn run_attached(
        &self,
        id: &str,
        input: Option<mpsc::Receiver<Vec<u8>>>,
        output: mpsc::Sender<(bool, Vec<u8>)>,
        mut cancel: Cancel,
    ) -> BuildResult<StepEnd> {
        call!(self, container_start_attached(id, Vec::new(), None, None))
            .map_err(|e| BuildError::Container(e.text()))?;
        let mut killed = false;
        let attached = self.attached(id, input, output);
        let mut attached = std::pin::pin!(attached);
        let exit = loop {
            tokio::select! {
                exit = &mut attached => break exit?,
                () = cancel.wait(), if !killed => {
                    killed = true;
                    if let Err(e) = call!(self, container_kill(id, Some("SIGKILL"))) {
                        tracing::warn!("Cannot kill the build container {id}: {}", e.text());
                    }
                }
            }
        };
        // The container is stopped (its root file system unmounted) before
        // its upper directory is read; an attach that ended with its engine
        // has its status from the engine that follows.
        let waited = self.wait_exit(id).await?;
        let code = exit.unwrap_or(waited);
        Ok(StepEnd {
            code: i32::try_from(code).unwrap_or(-1),
            killed,
        })
    }

    async fn remove_container(&self, id: &str) -> BuildResult<()> {
        call!(self, container_remove(id, true, false, true, false, None))
            .map_err(|e| BuildError::Container(e.text()))?;
        Ok(())
    }

    async fn container_id_maps(
        &self,
        id: &str,
    ) -> BuildResult<(
        Vec<velarx_proto::pod::IdMapping>,
        Vec<velarx_proto::pod::IdMapping>,
    )> {
        let mut conn = self.conn().await?;
        let (reply, _dir) = conn.container_changes(id).await.map_err(Failure::from)?;
        let opened = reply.map_err(|e| BuildError::Container(e.to_string()))?;
        Ok((opened.uid_mappings, opened.gid_mappings))
    }

    fn run_dir(&self) -> PathBuf {
        self.run_dir.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_for_a_restart_is_asked_again_and_no_other() {
        let restart = EngineError::Unavailable {
            cause: String::new(),
            message: velarx_proto::RESTARTING.into(),
        };
        let busy = EngineError::Unavailable {
            cause: String::new(),
            message: "too many connections".into(),
        };
        assert!(restarting(&restart));
        assert!(!restarting(&busy));
    }

    #[test]
    fn an_index_of_the_engine_reads_as_a_registry_serves_it() {
        use velarx_proto::workload::{ImagePlatform, ManifestInstance, ManifestListRecord};
        let list = ManifestListRecord {
            schema_version: 2,
            media_type: "application/vnd.oci.image.index.v1+json".into(),
            manifests: vec![ManifestInstance {
                digest: "sha256:aa".into(),
                platform: Some(ImagePlatform {
                    os: "linux".into(),
                    architecture: "arm".into(),
                    variant: "v7".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let v = index_json(&list);
        let p = crate::args::index_platform(&v["manifests"][0]).unwrap();
        assert_eq!(p.to_string(), "linux/arm/v7");
        // (the manifest of an image is no list)
        let image = ManifestListRecord {
            schema_version: 2,
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            ..Default::default()
        };
        assert!(index_json(&image).get("manifests").is_none());
    }
}
