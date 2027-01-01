// SPDX-License-Identifier: Apache-2.0
//! RUN: its flags (`--mount`, `--network`, `--security`), its
//! here-documents, the container it runs in and the commit of what it
//! changed.
//!
//! The mounts are mounts of the RUN container: a bind of the context (or
//! of a named directory context), read-only unless `rw` (then an overlay
//! whose writes are discarded); a read-only image mount of a directory of a
//! stage or an image (a file, or `rw`: a copy, discarded); a cache
//! directory of the store (`build-cache/`, next to the build's work
//! directory), locked as `sharing` says; a tmpfs; a secret file in a
//! directory of the build in the state directory (a tmpfs), removed after
//! the step, or a variable; a socket the engine serves that forwards each
//! connection to an agent of the client.  None of them is in the layer.

use super::runmount::{Kind, RunMount, Sharing};
use super::*;
use crate::mounts::{MountSpec, MountType, VolumeMountOptions};
use rustix::fd::BorrowedFd;
use std::collections::HashMap;
use velarx_proto::request::MountConfig;

/// What the mounts of a RUN step hold until it ends.
#[derive(Default)]
struct StepMounts {
    configs: Vec<MountConfig>,
    /// Variables the mounts set (`SSH_AUTH_SOCK`).
    env: Vec<String>,
    /// The variables of secrets (`env=`): never in a key or a log.
    secret_env: Vec<String>,
    /// Files and directories (held open) to give to these ids of the
    /// container once its mappings are known.
    owners: Vec<(OwnedFd, u32, u32)>,
    /// The files and directories bind mounted, held open: those of them the
    /// build made are labeled (see [`Build::label_sources`]).
    bound: Vec<OwnedFd>,
    /// Removed after the step.
    scratch: Vec<PathBuf>,
    /// The locks of the cache directories.
    locks: Vec<velarx_sys::flock::Held>,
    /// The servers of the agent sockets.
    agents: Vec<tokio::task::JoinHandle<()>>,
    /// The scratch space the copies hold.
    space: Option<Reservation>,
    /// When the step began to read its sources (see
    /// `CopyJob::unchanged_since`).
    since: Option<(i64, i64)>,
    /// The bind sources mounted where they are that may change meanwhile:
    /// looked at once the step is over.
    in_place: Vec<(OwnedFd, CopyJob)>,
    /// A source changed since `since`: the step is not recorded under the
    /// key its digests made.
    changed: bool,
}

impl StepMounts {
    /// `fd`, which is bind mounted, is to be given to `uid:gid`.
    fn give(&mut self, fd: OwnedFd, uid: u32, gid: u32) -> std::io::Result<()> {
        self.owners.push((fd.try_clone()?, uid, gid));
        self.bound.push(fd);
        Ok(())
    }

    /// What `job` reads of the directory `root` is mounted where it is: to
    /// be looked at once the step is over, in one job for all of a directory
    /// (a worker is started for each).
    fn watch(&mut self, root: &OwnedFd, job: CopyJob) -> std::io::Result<()> {
        let node = |fd: &OwnedFd| rustix::fs::fstat(fd).map(|s| (s.st_dev, s.st_ino));
        let id = node(root)?;
        for (fd, held) in &mut self.in_place {
            if held.ignore == job.ignore && node(fd)? == id {
                held.items.extend(job.items);
                return Ok(());
            }
        }
        self.in_place.push((root.try_clone()?, job));
        Ok(())
    }
}

impl Drop for StepMounts {
    fn drop(&mut self) {
        for a in &self.agents {
            a.abort();
        }
        for p in &self.scratch {
            match std::fs::symlink_metadata(p) {
                Ok(m) if m.is_dir() => remove_dir(p),
                Ok(_) => {
                    let _ = std::fs::remove_file(p);
                }
                Err(_) => {}
            }
        }
    }
}

/// The container of a running step, of an id of the build's own (a create
/// asked again after a restart of the engine finds it).  It is made for the
/// hold of the build (`build_hold`): no prune takes it while the build
/// runs, and its monitor removes it when the build ends.
pub(super) struct StepId(String);

impl StepId {
    /// A new step.
    pub(super) fn new() -> Self {
        Self(crate::new_id())
    }

    pub(super) fn id(&self) -> &str {
        &self.0
    }
}

/// Where the source of a bind or cache mount is.
enum Root {
    /// A directory: the context, a named context.
    Dir(DirRoot),
    /// An image (a stage's, a named context's, or one pulled).
    Image(String),
}

/// A directory the sources of mounts are looked up in.
pub(super) struct DirRoot {
    /// The directory, held open.
    pub(super) fd: OwnedFd,
    /// The patterns of its ignore file: what they leave out is not in it,
    /// for the mounts as for COPY.
    pub(super) ignore: Ignore,
    /// Where the engine has it, when it opened it by name (an extracted,
    /// cloned or downloaded context, a named directory, podman's `local_dir`):
    /// a source below it is mounted where it is.  None for a directory a
    /// client sent as a descriptor, which may be a mount of the client's
    /// mount namespace: the kernel does not clone that for the runtime (a
    /// `/proc/self/fd/N` source fails the same way), so a source below it is
    /// copied for the step, as a directory of an image is.
    pub(super) path: Option<PathBuf>,
    /// A mount of it is of a copy the build makes, not of the tree where it
    /// is (see [`Build::needs_copy`]).
    pub(super) copied: bool,
}

/// What the sources of mounts that are not mounted where they are were
/// copied to: one copy of each, made once in a build and mounted by every
/// step that names it.
#[derive(Clone)]
pub(super) struct Views {
    /// The directory of the build, which the copies are made in.
    dir: PathBuf,
    of: Arc<tokio::sync::Mutex<HashMap<ViewKey, Arc<tokio::sync::Mutex<View>>>>>,
}

/// The directory (device, inode), the source in it and the patterns that
/// leave out of it.
type ViewKey = (u64, u64, String, Vec<String>);

pub(super) struct View {
    dir: PathBuf,
    /// See `CopyJob::unchanged_since`: taken before the digest.
    since: Option<(i64, i64)>,
    /// The digest of the source, as the steps that mount the copy have it in
    /// their keys.
    digest: Option<String>,
    /// Where the copy is, and whether the source changed while it was made.
    copy: Option<(PathBuf, bool)>,
    space: Reservation,
}

impl Drop for View {
    fn drop(&mut self) {
        if self.dir.exists() {
            remove_dir(&self.dir);
        }
    }
}

impl Views {
    pub(super) fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            of: Default::default(),
        }
    }
}

/// The source of a mount below a directory, as it was looked up.
struct Looked {
    /// What the engine is given: a directory it looks `subpath` up in (by
    /// the name the kernel has for the held one: the engine keeps a path, to
    /// mount it at each start), or a copy of the build's own.
    base: PathBuf,
    /// Looked up beneath `base` when it is mounted, never joined to it.
    subpath: Option<String>,
    /// What was found (`O_PATH`), and whether it is a directory.
    fd: OwnedFd,
    is_dir: bool,
}

impl Looked {
    /// The bind mount of it at `target`, and the descriptor of what is
    /// mounted.
    fn bind(self, target: &str, rw: bool, m: &RunMount) -> (MountSpec, OwnedFd) {
        let mut spec = bind_of(&self.base, target, rw, Some(m));
        spec.options.subpath = self.subpath;
        (spec, self.fd)
    }
}

/// The job that reads what the source `source` of a mount shows, the
/// `ignore` patterns left out.
fn mount_job(source: &str, ignore: Vec<String>) -> CopyJob {
    CopyJob {
        items: vec![Item {
            src: source.into(),
            literal: true,
            dst: "/".into(),
            dest_dir: true,
            ..Default::default()
        }],
        ignore,
        mounted: true,
        ..CopyJob::new(Source::Context)
    }
}

/// Whether the mount `m` writes a file of its source, which is of `kind`: it
/// has a copy of its own.  (What does not resolve is no file: it is reported
/// when it is looked up.)
fn written_file(m: &RunMount, kind: Option<rustix::fs::FileType>) -> bool {
    m.rw && kind.is_some_and(|k| k != rustix::fs::FileType::Directory)
}

/// `rel` of the directory `root` (`""`: itself), links resolved inside it,
/// as a place (`O_PATH`).
fn place_in(root: BorrowedFd<'_>, rel: &str) -> rustix::io::Result<OwnedFd> {
    velarx_sys::fs::openat_in_root(
        root,
        if rel.is_empty() { "." } else { rel },
        OFlags::PATH,
        ResolveFlags::empty(),
    )
}

/// What `rel` of the directory `root` is, as [`place_in`] finds it, and its
/// type.
fn node_in(root: BorrowedFd<'_>, rel: &str) -> std::io::Result<(OwnedFd, rustix::fs::FileType)> {
    let fd = place_in(root, rel)?;
    let st = rustix::fs::fstat(&fd)?;
    Ok((fd, rustix::fs::FileType::from_raw_mode(st.st_mode)))
}

/// The file or directory at `path`, one the build made, held open.
pub(super) fn place(path: &Path) -> std::io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        rustix::fs::CWD,
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn is_dir(fd: &OwnedFd) -> std::io::Result<bool> {
    let st = rustix::fs::fstat(fd)?;
    Ok(rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory)
}

/// The mount the container service makes of `spec`.
pub(super) fn mount_config(spec: MountSpec) -> BuildResult<MountConfig> {
    Ok(spec.to_mount_config())
}

/// A socket listening at `path` for the agent of a RUN step: under
/// SELinux of the context of the containers' processes, which they may
/// connect to (buildah's agent socket has the label of its containers).
fn agent_listener(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    use crate::selinux;
    let label = velarx_base::selinux::Contexts::host()
        .process
        .as_ref()
        .filter(|_| selinux::enabled())
        .map(|c| c.at("s0"));
    // (the context of the sockets this thread makes: no await until it is
    // put back by an empty write)
    let attr = "/proc/thread-self/attr/sockcreate";
    if let Some(l) = &label {
        std::fs::write(attr, l)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path);
    if label.is_some() {
        std::fs::OpenOptions::new()
            .write(true)
            .open(attr)
            .and_then(|mut f| std::io::Write::write(&mut f, &[]))?;
    }
    let listener = listener?;
    listener.set_nonblocking(true)?;
    tokio::net::UnixListener::from_std(listener)
}

/// The bind mount of `source` at `target`.  `z` and `Z` are not asked of
/// the engine, which relabels nothing below its own directories: a mount
/// that has one is of files the build made (a copy when the source is the
/// user's, see `source_in`), which the build labels itself.  Shared or
/// private is the same for them: only their step mounts them.
pub(super) fn bind_of(source: &Path, target: &str, rw: bool, m: Option<&RunMount>) -> MountSpec {
    let mut options = VolumeMountOptions {
        read_only: !rw,
        ..Default::default()
    };
    if let Some(m) = m {
        for o in &m.options {
            match o.as_str() {
                "bind" => options.non_recursive = true,
                p if crate::mounts::is_propagation(p) => options.propagation = Some(p.to_string()),
                o => options.extra.push(o.to_string()),
            }
        }
    }
    MountSpec {
        mount_type: MountType::Bind,
        source: Some(source.to_string_lossy().into_owned()),
        target: target.to_string(),
        options,
    }
}

/// Give the file `fd` to the ids `uid:gid` of a container with these
/// mappings (none: the ids of the engine's namespace).
fn give_to(
    fd: BorrowedFd<'_>,
    uid: u32,
    gid: u32,
    uid_maps: &[velarx_proto::pod::IdMapping],
    gid_maps: &[velarx_proto::pod::IdMapping],
) -> std::io::Result<()> {
    let host = |maps: &[velarx_proto::pod::IdMapping], id: u32, what: &str| {
        if maps.is_empty() {
            return Ok(id);
        }
        velarx_base::idmap::to_parent(maps, id).ok_or_else(|| {
            std::io::Error::other(format!(
                "the {what} {id} is not mapped in the user namespace of the build"
            ))
        })
    };
    rustix::fs::chownat(
        fd,
        "",
        Some(rustix::fs::Uid::from_raw(host(uid_maps, uid, "uid")?)),
        Some(rustix::fs::Gid::from_raw(host(gid_maps, gid, "gid")?)),
        rustix::fs::AtFlags::EMPTY_PATH,
    )?;
    Ok(())
}

/// Forward each connection to `sock` to a new connection of the agent `id`
/// of the client.
async fn serve_agent(listener: tokio::net::UnixListener, agents: Arc<dyn AgentSource>, id: String) {
    loop {
        let Ok((mut conn, _)) = listener.accept().await else {
            return;
        };
        let (agents, id) = (agents.clone(), id.clone());
        tokio::spawn(async move {
            let upstream = match agents.connect(&id).await {
                Ok(fd) => fd,
                Err(e) => {
                    warn!("No connection to the ssh agent {id} of the build: {e}");
                    return;
                }
            };
            let upstream = std::os::unix::net::UnixStream::from(upstream);
            let upstream = upstream
                .set_nonblocking(true)
                .and_then(|()| tokio::net::UnixStream::from_std(upstream));
            match upstream {
                Ok(mut up) => {
                    let _ = tokio::io::copy_bidirectional(&mut conn, &mut up).await;
                }
                Err(e) => warn!("The ssh agent {id} of the build: {e}"),
            }
        });
    }
}

impl Build<'_> {
    /// Whether a mount of `rel` of `root` has to be of a copy: the engine
    /// has no path of the directory, the ignore file leaves something out of
    /// what the mount would show, or the step would need a label (`relabel`)
    /// on files of the user's.
    pub(super) async fn needs_copy(
        &self,
        root: &DirRoot,
        rel: &str,
        relabel: bool,
    ) -> std::io::Result<bool> {
        if root.path.is_none()
            || (relabel && crate::selinux::enabled() && !self.owns(root.fd.as_fd())?)
        {
            return Ok(true);
        }
        let (fd, rel, ignore) = (root.fd.try_clone()?, rel.to_string(), root.ignore.clone());
        crate::off_thread(move || context::leaves_out(fd, &rel, &ignore)).await
    }

    /// The one copy of `rel` of `root` that the build makes, made or not.
    async fn view(
        &self,
        root: &DirRoot,
        rel: &str,
        since: Option<(i64, i64)>,
    ) -> std::io::Result<Arc<tokio::sync::Mutex<View>>> {
        let st = rustix::fs::fstat(&root.fd)?;
        let key = (st.st_dev, st.st_ino, rel.to_string(), root.ignore.lines());
        let mut views = self.views.of.lock().await;
        let n = views.len();
        Ok(views
            .entry(key)
            .or_insert_with(|| {
                Arc::new(tokio::sync::Mutex::new(View {
                    dir: self.views.dir.join(format!("view-{n}")),
                    since,
                    digest: None,
                    copy: None,
                    space: self.svc.scratch.reservation(),
                }))
            })
            .clone())
    }

    /// Where the copy of `rel` of `root` is (a directory, or the file), made
    /// now if it was not, and whether the source changed while it was made.
    pub(super) async fn view_copy(
        &self,
        root: &DirRoot,
        rel: &str,
        since: Option<(i64, i64)>,
    ) -> BuildResult<(PathBuf, bool)> {
        let view = self.view(root, rel, since).await?;
        let view = &mut *view.lock().await;
        if let Some(copy) = &view.copy {
            return Ok(copy.clone());
        }
        std::fs::create_dir(&view.dir)?;
        let copy = self
            .copy_from_dir(root, rel, &view.dir, view.since, &mut view.space)
            .await?;
        view.copy = Some(copy.clone());
        Ok(copy)
    }

    /// Whether what `fd` is open on is in a directory of the build's own.
    fn owns(&self, fd: BorrowedFd<'_>) -> std::io::Result<bool> {
        let at = std::fs::read_link(velarx_sys::fd::proc_path(&fd))?;
        let run = self.svc.backend.run_dir();
        let own = [&self.svc.work_dir, &self.svc.cache_dir, &run];
        let within = |d: &PathBuf| std::fs::canonicalize(d).is_ok_and(|d| at.starts_with(d));
        let owned = own.into_iter().any(within);
        Ok(owned)
    }

    /// Under SELinux, give what the build made of the files a RUN step or the
    /// SBOM scanner mounts (secrets, agent sockets, copies, caches and the context it
    /// received) the label containers share, as buildah's are, so that the
    /// step can read them: what is mounted and no more, through the
    /// descriptors the mounts were looked up with.  A file of the user's is
    /// never relabeled.
    pub(super) fn label_sources(&self, bound: &[OwnedFd]) -> std::io::Result<()> {
        use crate::selinux;
        if !selinux::enabled() {
            return Ok(());
        }
        let Some(label) = velarx_base::selinux::Contexts::host().shared_files_label() else {
            return Ok(());
        };
        for fd in bound {
            if self.owns(fd.as_fd())? {
                selinux::relabel(fd.as_fd(), &label)?;
            }
        }
        Ok(())
    }

    /// The directory of the build in the state directory (a tmpfs): its
    /// secrets and agent sockets.
    fn run_dir(&mut self) -> BuildResult<PathBuf> {
        if self.run_dir.is_none() {
            let parent = self.svc.backend.run_dir();
            private_dir(&parent)?;
            self.run_dir = Some(tempfile::Builder::new().prefix("b").tempdir_in(&parent)?);
        }
        Ok(self
            .run_dir
            .as_ref()
            .map(|d| d.path().to_path_buf())
            .unwrap_or_default())
    }

    /// The build context as a directory the sources of mounts are looked up
    /// in.
    pub(super) fn context_root(&self) -> BuildResult<DirRoot> {
        Ok(DirRoot {
            fd: self.ctx.fd()?,
            ignore: self.ignore.clone(),
            path: self.ctx.path.clone(),
            copied: false,
        })
    }

    /// Where the source of `from` is: a named context, a stage, an image.
    async fn root_of(&self, st: &StageState, from: Option<&str>) -> BuildResult<Root> {
        let Some(from) = from else {
            return Ok(Root::Dir(self.context_root()?));
        };
        let image = match self.opts.contexts.get(from) {
            Some(NamedContext::Dir(d)) => {
                return Ok(Root::Dir(DirRoot {
                    fd: d.fd()?,
                    ignore: d.named_ignore()?,
                    path: d.path.clone(),
                    copied: false,
                }))
            }
            Some(NamedContext::Image(i)) => i,
            None => match self.stage_image(from, st.index) {
                Some(id) => return Ok(Root::Image(id)),
                None => from,
            },
        };
        let image = self.judged(image, "the RUN --mount image").await?;
        Ok(Root::Image(
            self.ensure_image(&image, self.opts.platform.as_deref())
                .await?,
        ))
    }

    /// Whether `path` is a directory of the image `id`.
    async fn image_dir(&self, id: &str, path: &str) -> BuildResult<bool> {
        let tree = self.svc.backend.image_tree(Some(id)).await?;
        if path.is_empty() {
            return Ok(true);
        }
        Ok(tree
            .resolve(path)
            .and_then(|n| tree.entry(n))
            .is_some_and(|e| e.kind == FileKind::Dir))
    }

    /// A copy of `source` of the image `id` in a scratch directory, which is
    /// to be bind mounted: the path of the copy (the directory, or the file
    /// in it).
    async fn copy_of_image(
        &mut self,
        id: &str,
        source: &str,
        i: &Instr,
        mounts: &mut StepMounts,
    ) -> BuildResult<PathBuf> {
        let dir = self.new_dir("mount")?;
        mounts.scratch.push(dir.clone());
        let src = format!("/{source}");
        // (a directory's content goes to `dir/file`, a file is `dir/file`: no
        // name of the image decides what is mounted)
        let (job, files) = self
            .image_sources(
                id,
                std::slice::from_ref(&src),
                ImageDest {
                    dst: "/file",
                    dest_dir: false,
                    chown: None,
                    chmod: None,
                    parents: false,
                    excludes: &[],
                    literal: true,
                },
            )
            .await?;
        let space = mounts
            .space
            .get_or_insert_with(|| self.svc.scratch.reservation());
        let job = CopyJob {
            limits: self.svc.job_limits(space)?,
            ..job
        };
        let copied = self
            .svc
            .runner
            .run(job, &dir, JobSource::Fd(files.root_fd()?), &self.cancel)
            .await
            .map_err(|e| self.failed(i, e))?;
        space.set(disk_usage(&dir)?)?;
        if copied.skipped > 0 && !dir.join("file").exists() {
            return Err(step_error(
                i,
                format!("the mount of {source}: a device or a socket is not mounted"),
            ));
        }
        let file = dir.join("file");
        mounts.bound.push(place(&file)?);
        Ok(file)
    }

    /// What a mount adds to the key of the step: never the value of a
    /// secret or what an agent holds.
    async fn mount_key(
        &self,
        m: &RunMount,
        root: Option<&Root>,
        since: Option<(i64, i64)>,
    ) -> BuildResult<Value> {
        let mut key = serde_json::to_value(m)?;
        match (m.kind, root) {
            (Kind::Bind, Some(Root::Dir(root))) => {
                // the files the step sees, as COPY digests them: once for
                // those of a copy the build makes, which stays as it is
                let rel = context_relative(&m.source);
                let kind = node_in(root.fd.as_fd(), &rel).ok().map(|(_, k)| k);
                let view = match root.copied && !written_file(m, kind) {
                    true => Some(self.view(root, &rel, since).await?),
                    false => None,
                };
                let mut view = match &view {
                    Some(v) => Some(v.lock().await),
                    None => None,
                };
                if let Some(digest) = view.as_ref().and_then(|v| v.digest.as_ref()) {
                    key["files"] = json!(digest);
                    return Ok(key);
                }
                let job = mount_job(&rel, root.ignore.lines());
                let digest = self
                    .svc
                    .runner
                    .digest(
                        job,
                        &self.digest_dir(),
                        JobSource::Fd(root.fd.try_clone()?),
                        &self.cancel,
                    )
                    .await
                    .map_err(|e| {
                        BuildError::StepFailed(format!(
                            "the source of the mount at {}: {e}",
                            m.target
                        ))
                    })?;
                key["files"] = json!(digest);
                if let Some(view) = view.as_mut() {
                    view.digest = Some(digest.to_string());
                }
            }
            // (what the step sees of the image, not which image it is: one
            // built again with the same files is the same step)
            (_, Some(Root::Image(id))) => {
                let job = CopyJob {
                    source: Source::Image,
                    limits: self.svc.limits,
                    ..mount_job(&context_relative(&m.source), Vec::new())
                };
                let failed = |e: &dyn std::fmt::Display| {
                    BuildError::StepFailed(format!("the source of the mount at {}: {e}", m.target))
                };
                let read = async {
                    let files = self.svc.backend.image_files(Some(id)).await?;
                    let fd = JobSource::Fd(files.root_fd().map_err(|e| failed(&e))?);
                    let dir = self.digest_dir();
                    let digest = self.svc.runner.digest(job.clone(), &dir, fd, &self.cancel);
                    digest.await.map_err(|e| failed(&e))
                };
                key["files"] = json!(self.image_digest(id, &job, read).await?);
            }
            (Kind::Secret, _) => {
                key["present"] = json!(self
                    .opts
                    .secrets
                    .contains_key(m.id.as_deref().unwrap_or("")))
            }
            (Kind::Ssh, _) => {
                key["present"] = json!(self
                    .opts
                    .agents
                    .as_ref()
                    .is_some_and(|a| a.ids().iter().any(|i| Some(i.as_str()) == m.id.as_deref())))
            }
            _ => {}
        }
        Ok(key)
    }

    /// The empty directory a job that copies nothing is given.
    fn digest_dir(&self) -> PathBuf {
        let dir = self.work.path().join("digest");
        let _ = std::fs::create_dir(&dir);
        dir
    }

    /// Whether a source mounted where it is changed since the step began to
    /// read its sources: it may not be what its digest, in the key, was
    /// taken of, or show what the ignore file leaves out, which was not
    /// there when the step decided to mount it so.  What cannot be looked at
    /// (it is gone) changed.
    async fn in_place_changed(&self, mounts: &StepMounts) -> bool {
        for (root, job) in &mounts.in_place {
            let job = CopyJob {
                unchanged_since: mounts.since,
                ..job.clone()
            };
            let changed = match root.try_clone() {
                Ok(fd) => {
                    let (dir, fd) = (self.digest_dir(), JobSource::Fd(fd));
                    self.svc.runner.changed(job, &dir, fd, &self.cancel).await
                }
                Err(e) => Err(e),
            };
            if changed.unwrap_or(true) {
                return true;
            }
        }
        false
    }

    /// Make the mount `m` (its source `root`) for the step.
    async fn add_mount(
        &mut self,
        m: &RunMount,
        root: Option<Root>,
        i: &Instr,
        mounts: &mut StepMounts,
        ssh_mounted: &mut bool,
    ) -> BuildResult<()> {
        let step =
            |e: &dyn std::fmt::Display| step_error(i, format!("the mount at {}: {e}", m.target));
        match m.kind {
            Kind::Bind => {
                let spec = match root {
                    Some(Root::Dir(dir)) => {
                        let src = self.source_in(&dir, m, i, mounts).await?;
                        let overlay = m.rw && src.is_dir;
                        let (mut spec, fd) = src.bind(&m.target, m.rw, m);
                        spec.options.overlay = overlay;
                        mounts.bound.push(fd);
                        spec
                    }
                    Some(Root::Image(id)) => {
                        if !m.rw && self.image_dir(&id, &m.source).await? {
                            MountSpec {
                                mount_type: MountType::Image,
                                source: Some(id),
                                target: m.target.clone(),
                                options: VolumeMountOptions {
                                    subpath: (!m.source.is_empty()).then(|| m.source.clone()),
                                    ..Default::default()
                                },
                            }
                        } else {
                            let copy = self.copy_of_image(&id, &m.source, i, mounts).await?;
                            bind_of(&copy, &m.target, m.rw, Some(m))
                        }
                    }
                    None => return Err(step(&"no source")),
                };
                mounts.configs.push(mount_config(spec)?);
            }
            Kind::Cache => {
                match root {
                    // seeded from a stage or a context: a copy, discarded
                    Some(Root::Image(id)) => {
                        let copy = self.copy_of_image(&id, &m.source, i, mounts).await?;
                        mounts.configs.push(mount_config(bind_of(
                            &copy,
                            &m.target,
                            m.rw,
                            Some(m),
                        ))?);
                        return Ok(());
                    }
                    Some(Root::Dir(dir)) => {
                        let src = self.source_in(&dir, m, i, mounts).await?;
                        let overlay = src.is_dir;
                        let (mut spec, fd) = src.bind(&m.target, m.rw, m);
                        spec.options.overlay = overlay;
                        mounts.bound.push(fd);
                        mounts.configs.push(mount_config(spec)?);
                        return Ok(());
                    }
                    None => {
                        let parent = self.svc.cache_dir.clone();
                        private_dir(&parent)?;
                        let name = m.cache_name();
                        let lock = parent.join(format!("{name}.lock"));
                        // (a `source` in the directory is looked up here to
                        // be made and given its owner, and again when it is
                        // mounted: no other step may change the directory in
                        // between, so it is held alone)
                        let (exclusive, wait) = match m.sharing {
                            Sharing::Shared if m.source.is_empty() => (false, true),
                            Sharing::Shared | Sharing::Locked => (true, true),
                            Sharing::Private => (true, false),
                        };
                        let held = tokio::task::spawn_blocking(move || {
                            velarx_files::build_cache::lock_file(&lock, exclusive, wait)
                        })
                        .await
                        .map_err(std::io::Error::other)??;
                        let dir = match held {
                            Some(fd) => {
                                mounts.locks.push(fd);
                                parent.join(&name)
                            }
                            // (in use by another step: one of its own)
                            None => {
                                let d = self.new_dir("cache")?;
                                mounts.scratch.push(d.clone());
                                std::fs::remove_dir(&d)?;
                                d
                            }
                        };
                        if !dir.exists() {
                            std::fs::create_dir(&dir)?;
                            use std::os::unix::fs::PermissionsExt;
                            std::fs::set_permissions(
                                &dir,
                                std::fs::Permissions::from_mode(m.mode.unwrap_or(0o755)),
                            )?;
                            mounts
                                .owners
                                .push((place(&dir).map_err(|e| step(&e))?, m.uid, m.gid));
                        }
                        let mut spec = bind_of(&dir, &m.target, m.rw, Some(m));
                        let root = open_path_dir(&dir)?;
                        if m.source.is_empty() {
                            mounts.bound.push(root);
                        } else {
                            let fd = match place_in(root.as_fd(), &m.source) {
                                Err(rustix::io::Errno::NOENT) => {
                                    velarx_base::volroot::make_dir_below(root.as_fd(), &m.source)
                                }
                                found => found.map_err(std::io::Error::from),
                            }
                            .map_err(|e| step(&e))?;
                            mounts.give(fd, m.uid, m.gid)?;
                            spec.options.subpath = Some(m.source.clone());
                        }
                        mounts.configs.push(mount_config(spec)?);
                        return Ok(());
                    }
                };
            }
            Kind::Tmpfs => {
                let mut options = VolumeMountOptions::default();
                options.extra = m.options.clone();
                options.read_only = m.options.iter().any(|o| o == "ro");
                options.extra.retain(|o| o != "ro");
                if !options.extra.iter().any(|o| o == "noexec") {
                    options.extra.push("exec".into());
                }
                if let Some(s) = &m.size {
                    options.tmpfs.push(format!("size={s}"));
                }
                if let Some(mode) = m.tmpfs_mode {
                    options.tmpfs.push(format!("mode={mode:o}"));
                }
                mounts.configs.push(mount_config(MountSpec {
                    mount_type: MountType::Tmpfs,
                    source: None,
                    target: m.target.clone(),
                    options,
                })?);
            }
            Kind::Secret => {
                let id = m.id.clone().unwrap_or_default();
                let Some(value) = self.opts.secrets.get(&id).cloned() else {
                    if m.required {
                        return Err(step_error(
                            i,
                            format!("secret required but no secret with id {id:?} found"),
                        ));
                    }
                    return Ok(());
                };
                if let Some(var) = &m.env {
                    mounts
                        .secret_env
                        .push(format!("{var}={}", String::from_utf8_lossy(&value.0)));
                    if !m.target_given {
                        return Ok(());
                    }
                }
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let dir = self.run_dir()?;
                self.seq += 1;
                let file = dir.join(format!("s{}", self.seq));
                mounts.scratch.push(file.clone());
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(m.mode.unwrap_or(0o400))
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&file)?
                    .write_all(&value.0)?;
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    &file,
                    std::fs::Permissions::from_mode(m.mode.unwrap_or(0o400)),
                )?;
                place(&file)
                    .and_then(|fd| mounts.give(fd, m.uid, m.gid))
                    .map_err(|e| step(&e))?;
                mounts
                    .configs
                    .push(mount_config(bind_of(&file, &m.target, false, None))?);
            }
            Kind::Ssh => {
                let id = m.id.clone().unwrap_or_default();
                let agents = self.opts.agents.clone().filter(|a| a.ids().contains(&id));
                let Some(agents) = agents else {
                    if m.required {
                        return Err(step_error(
                            i,
                            format!("ssh required but no ssh with id {id} found"),
                        ));
                    }
                    return Ok(());
                };
                let dir = self.run_dir()?;
                self.seq += 1;
                let sock = dir.join(format!("a{}", self.seq));
                let listener = agent_listener(&sock).map_err(|e| step(&e))?;
                mounts.scratch.push(sock.clone());
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    &sock,
                    std::fs::Permissions::from_mode(m.mode.unwrap_or(0o600)),
                )?;
                place(&sock)
                    .and_then(|fd| mounts.give(fd, m.uid, m.gid))
                    .map_err(|e| step(&e))?;
                mounts
                    .agents
                    .push(tokio::spawn(serve_agent(listener, agents, id)));
                mounts
                    .configs
                    .push(mount_config(bind_of(&sock, &m.target, true, None))?);
                if !*ssh_mounted {
                    *ssh_mounted = true;
                    mounts.env.push(format!("SSH_AUTH_SOCK={}", m.target));
                }
            }
        }
        Ok(())
    }

    /// The source of the mount `m` below the directory `root`, links
    /// resolved inside it, none followed out of it.  It is mounted where it
    /// is when the engine opened the directory by name (it looks the source
    /// up beneath it again, as a `subpath`) and nothing of it is left out;
    /// else from a copy made by the confined worker, once in a build for all
    /// the steps that name it ([`Views`]): the client's tree is never
    /// written, and holds no mount of a step.  A source that `z` or `Z`
    /// names under SELinux in a directory of the user's is such a copy too:
    /// the copy is relabeled, the user's files never.  A file mounted to be
    /// written, which an overlay cannot be put on, is a copy of the step's
    /// own.
    async fn source_in(
        &mut self,
        root: &DirRoot,
        m: &RunMount,
        i: &Instr,
        mounts: &mut StepMounts,
    ) -> BuildResult<Looked> {
        let source = &m.source;
        let step = |e: &dyn std::fmt::Display| step_error(i, format!("the mount of {source}: {e}"));
        let rel = context_relative(source);
        let node = node_in(root.fd.as_fd(), &rel);
        let kind = node.as_ref().ok().map(|(_, kind)| *kind);
        // (neither is copied, and a device is no file of a context)
        {
            use rustix::fs::FileType::{BlockDevice, CharacterDevice, Socket};
            if matches!(kind, Some(CharacterDevice | BlockDevice | Socket)) {
                return Err(step(&"a device or a socket is not mounted"));
            }
        }
        if !written_file(m, kind) {
            if root.copied {
                let (src, changed) = self
                    .view_copy(root, &rel, mounts.since)
                    .await
                    .map_err(|e| step(&e))?;
                mounts.changed |= changed;
                let fd = place(&src).map_err(|e| step(&e))?;
                return Ok(Looked {
                    is_dir: is_dir(&fd).map_err(|e| step(&e))?,
                    base: src,
                    subpath: None,
                    fd,
                });
            }
            let (fd, kind) = node.map_err(|e| step(&e))?;
            // (what a cache mount is seeded with is in no key; nothing
            // writes a context the build made)
            if m.kind == Kind::Bind && !self.owns(root.fd.as_fd())? {
                mounts.watch(&root.fd, mount_job(&rel, root.ignore.lines()))?;
            }
            return Ok(Looked {
                base: std::fs::read_link(velarx_sys::fd::proc_path(&root.fd))
                    .map_err(|e| step(&e))?,
                is_dir: kind == rustix::fs::FileType::Directory,
                subpath: (!rel.is_empty()).then_some(rel),
                fd,
            });
        }
        // (what is written is a file: a fifo would be copied as one)
        if kind != Some(rustix::fs::FileType::RegularFile) {
            return Err(step(&"not a regular file"));
        }
        let dir = self.new_dir("mount")?;
        mounts.scratch.push(dir.clone());
        let space = mounts
            .space
            .get_or_insert_with(|| self.svc.scratch.reservation());
        let (src, changed) = self
            .copy_from_dir(root, &rel, &dir, mounts.since, space)
            .await
            .map_err(|e| step(&e))?;
        mounts.changed |= changed;
        let fd = place(&src).map_err(|e| step(&e))?;
        Ok(Looked {
            is_dir: is_dir(&fd).map_err(|e| step(&e))?,
            base: src,
            subpath: None,
            fd,
        })
    }

    /// Copy `rel` of the directory `root` (a path in it, links resolved
    /// inside it, `""` the whole tree) into the empty directory `dir`, in the
    /// confined worker, as COPY copies from a context (no link followed out
    /// of it, the owner the worker's), within `space`: where the copy of
    /// `rel` is (`dir`, or the file in it), and whether a node copied
    /// changed since `since` (see `CopyJob::unchanged_since`).
    pub(super) async fn copy_from_dir(
        &self,
        DirRoot {
            fd: root, ignore, ..
        }: &DirRoot,
        rel: &str,
        dir: &Path,
        since: Option<(i64, i64)>,
        space: &mut Reservation,
    ) -> BuildResult<(PathBuf, bool)> {
        use rustix::fs::{FileType, OFlags};
        // (nothing writes a context the build made: one just extracted is
        // not one that changes)
        let since = match self.owns(root.as_fd())? {
            true => None,
            false => since,
        };
        let is_dir = rel.is_empty() || {
            let node = velarx_sys::fs::openat_in_root(
                root.as_fd(),
                rel,
                OFlags::PATH,
                ResolveFlags::empty(),
            )
            .map_err(std::io::Error::from)?;
            FileType::from_raw_mode(
                rustix::fs::fstat(&node)
                    .map_err(std::io::Error::from)?
                    .st_mode,
            ) == FileType::Directory
        };
        // (a directory's content goes to `dir`, a file is `dir/file`: no
        // name of the tree decides what is mounted)
        let mut job = CopyJob {
            limits: self.svc.job_limits(space)?,
            unchanged_since: since,
            ..mount_job(rel, ignore.lines())
        };
        if !is_dir {
            job.items[0].dst = "/file".into();
            job.items[0].dest_dir = false;
        }
        let changed = self
            .svc
            .runner
            .run(job, dir, JobSource::Fd(root.try_clone()?), &self.cancel)
            .await?
            .changed;
        space.set(disk_usage(dir)?)?;
        Ok((
            if is_dir {
                dir.to_path_buf()
            } else {
                dir.join("file")
            },
            changed,
        ))
    }

    /// The command of a RUN: its here-documents as BuildKit runs them (one
    /// alone is the script: a file executed when it starts with `#!`, else
    /// the shell's command; with other words the shell reads them).
    fn run_argv(
        &mut self,
        st: &StageState,
        i: &Instr,
        mounts: &mut StepMounts,
    ) -> BuildResult<Vec<String>> {
        if i.json.is_some() || i.heredocs.is_empty() {
            return Ok(st.argv(i));
        }
        let mut argv = st.shell.clone();
        if let Some(h) = i.only_heredoc() {
            let content = h.content();
            if !content.starts_with("#!") {
                argv.push(content);
                return Ok(argv);
            }
            use std::os::unix::fs::PermissionsExt;
            let dir = self.new_dir("pipes")?;
            mounts.scratch.push(dir.clone());
            let name = h.file_name();
            std::fs::write(dir.join(&name), content.as_bytes())?;
            std::fs::set_permissions(dir.join(&name), std::fs::Permissions::from_mode(0o755))?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
            mounts.bound.push(place(&dir)?);
            mounts
                .configs
                .push(mount_config(bind_of(&dir, "/dev/pipes", false, None))?);
            return Ok(vec![format!("/dev/pipes/{name}")]);
        }
        let mut full = i.args.clone();
        for h in &i.heredocs {
            full.push('\n');
            full.push_str(&h.body);
            full.push_str(&h.name);
        }
        argv.push(full);
        Ok(argv)
    }

    pub(super) async fn run_step(&mut self, st: &mut StageState, i: &Instr) -> BuildResult<()> {
        i.check_flags(&["mount", "network", "security"])
            .map_err(BuildError::Parse)?;
        let image = st
            .image
            .clone()
            .ok_or_else(|| step_error(i, "RUN in a stage without a base image"))?;
        // (the network of the build, or the step's: none or the host's)
        let network = match i.flag("network") {
            None | Some("default") => self.opts.network.as_deref().map(NetworkMode::parse),
            Some("none") => Some(NetworkMode::Off),
            Some("host") => Some(NetworkMode::Host),
            Some(n) => {
                return Err(step_error(
                    i,
                    format!("invalid --network `{n}`: default, none or host"),
                ))
            }
        };
        self.svc
            .require(&self.opts.allow, &entitlement::instruction_needs(i))?;
        let insecure = match i.flag("security") {
            None | Some("sandbox") => false,
            Some("insecure") => true,
            Some(s) => {
                return Err(step_error(
                    i,
                    format!("invalid --security `{s}`: sandbox or insecure"),
                ))
            }
        };
        let esc = self.file.escape;
        let mut specs = Vec::new();
        let mut ssh_index = 0;
        let own = i.flags.iter().filter(|f| f.starts_with("--mount=")).count();
        let mut texts = Vec::new();
        for f in i.flags.iter().filter_map(|f| f.strip_prefix("--mount=")) {
            texts.push(parse::expand(f, esc, &|n| st.lookup(n)).map_err(|e| step_error(i, e))?);
        }
        // (the mounts of the build come after the step's own: on a target
        // the step mounts itself, the step's wins; two mounts of the build
        // on one target are an error, as two of the step)
        texts.extend(self.opts.flags.run_mounts.iter().cloned());
        for (n, f) in texts.iter().enumerate() {
            let m = RunMount::parse(f, &st.workdir, ssh_index).map_err(|e| step_error(i, e))?;
            if m.kind == Kind::Ssh {
                ssh_index += 1;
            }
            match specs
                .iter()
                .position(|(o, _): &(RunMount, _)| o.target == m.target)
            {
                Some(p) if p < own && n >= own => continue,
                Some(_) => {
                    return Err(step_error(
                        i,
                        format!("{}: duplicate mount destination", m.target),
                    ))
                }
                None => {}
            }
            let root = match m.kind {
                Kind::Bind => Some(self.root_of(st, m.from.as_deref()).await?),
                Kind::Cache if m.from.is_some() => Some(self.root_of(st, m.from.as_deref()).await?),
                _ => None,
            };
            specs.push((m, root));
        }
        let mut mounts = StepMounts::default();
        // (before the digests of the mounts' sources)
        mounts.since = Some(change_horizon());
        let argv = self.run_argv(st, i, &mut mounts)?;
        let (entry, cmd) = argv
            .split_first()
            .ok_or_else(|| step_error(i, "RUN requires a command"))?;
        let mut env: Vec<String> = st
            .args
            .iter()
            .filter(|(k, v)| v.is_some() && !st.env.iter().any(|(e, _)| e == k))
            .map(|(k, v)| format!("{k}={}", v.as_deref().unwrap_or_default()))
            .collect();
        env.extend(st.env.iter().map(|(k, v)| format!("{k}={v}")));
        for (m, root) in &mut specs {
            if let Some(Root::Dir(root)) = root {
                let rel = context_relative(&m.source);
                root.copied = self
                    .needs_copy(root, &rel, m.relabel.is_some())
                    .await
                    .map_err(|e| step_error(i, format!("the mount of {}: {e}", m.source)))?;
            }
        }
        let mut mount_keys = Vec::new();
        if self.caching(st) {
            for (m, root) in &specs {
                mount_keys.push(self.mount_key(m, root.as_ref(), mounts.since).await?);
            }
        }
        let key = self.cache_key(
            st,
            &i.raw_text(),
            json!({
                "run": argv,
                "env": env,
                "workdir": st.workdir,
                "user": st.user,
                "network": network,
                "insecure": insecure,
                "options": self.opts.run,
                "compat_volumes": self.opts.flags.compat_volumes,
                "mounts": mount_keys,
            }),
        )?;
        if self.use_cache(st, &key).await? {
            return Ok(());
        }
        let mut ssh_mounted = false;
        let mut targets = Vec::new();
        for (m, root) in specs {
            self.add_mount(&m, root, i, &mut mounts, &mut ssh_mounted)
                .await?;
            targets.push(m.target.clone());
        }
        targets.extend(mounts.configs.iter().map(|c| c.target.clone()));
        // (the targets of `--volume` are not changes of the step either)
        targets.extend(
            self.opts
                .run
                .volumes
                .iter()
                .filter_map(|v| v.split(':').nth(1))
                .map(velarx_wire::cp::clean_path),
        );
        env.extend(mounts.env.iter().cloned());
        // (`--http-proxy`: for the step only, as the secrets)
        env.extend(
            self.opts
                .flags
                .proxy_env
                .iter()
                .filter(|p| {
                    !env.iter()
                        .any(|e| e.split_once('=').map(|(n, _)| n) == Some(p.name.as_str()))
                })
                .map(|p| format!("{}={}", p.name, p.value))
                .collect::<Vec<_>>(),
        );
        env.extend(mounts.secret_env.iter().cloned());
        // (known to the build before the container exists: a prune of the
        // build containers leaves it)
        self.label_sources(&mounts.bound)
            .map_err(|e| step_error(i, format!("cannot relabel the source of a mount: {e}")))?;
        let volumes = self.opts.run.volumes.clone();
        let mut volume_mounts = Vec::new();
        if self.opts.flags.compat_volumes {
            // (the VOLUMEs of the stage that are not committed yet: the
            // image of the step does not have them)
            for e in st.pending() {
                if let ConfigEdit::Merge(k, paths) = e {
                    if k == "Volumes" {
                        for path in paths.keys() {
                            volume_mounts.push(stage_volume(path));
                        }
                    }
                }
            }
        }
        let step = StepId::new();
        let req = CreateContainerRequest {
            image,
            entrypoint: vec![entry.clone()],
            command: cmd.to_vec(),
            env,
            secret_env: mounts.secret_env.clone(),
            working_dir: st.workdir.clone(),
            image_working_dir: true,
            // USER: a name, uid or uid:gid resolved in the current image;
            // no passwd or group entry is made for a user it lacks (buildah).
            user: st.user.clone(),
            no_passwd: true,
            stdin_open: self.opts.stdin.is_some(),
            network_mode: network.unwrap_or_default(),
            privileged: insecure,
            id: Some(step.id().to_string()),
            // (buildah's working container is volatile, committed or not:
            // the upper layer is read through the page cache at the end of
            // the step, and a crashed build is over)
            volatile: true,
            build_hold: Some(self.hold_name.clone()),
            mounts: std::mem::take(&mut mounts.configs),
            volumes,
            volume_mounts,
            // (buildah's default: the step sees the directory of the
            // image and keeps what it writes there)
            image_volume: if self.opts.flags.compat_volumes {
                String::new()
            } else {
                "ignore".into()
            },
            add_hosts: self.opts.run.add_hosts.clone(),
            dns: self.opts.run.dns.clone(),
            dns_search: self.opts.run.dns_search.clone(),
            dns_options: self.opts.run.dns_options.clone(),
            cap_add: self.opts.run.cap_add.clone(),
            cap_drop: self.opts.run.cap_drop.clone(),
            security_opts: self.opts.run.security_opts.clone(),
            ulimits: self.opts.run.ulimits.clone(),
            devices: self.opts.run.devices.clone(),
            shm_size: self.opts.run.shm_size,
            group_add: self.opts.run.group_add.clone(),
            no_hosts: self.opts.run.no_hosts,
            no_hostname: self.opts.run.no_hostname,
            resources: self.opts.run.resources.clone(),
            cgroup_parent: self.opts.run.cgroup_parent.clone(),
            ipc_mode: self.opts.run.ipc.clone(),
            pid_mode: self.opts.run.pid.clone(),
            uts_mode: self.opts.run.uts.clone(),
            cgroupns_mode: self.opts.run.cgroupns.clone(),
            userns_mode: self.opts.run.userns.clone(),
            uidmap: self.opts.run.uidmap.clone(),
            runtime_flags: self.opts.run.runtime_flags.clone(),
            hooks_dirs: self.opts.run.hooks_dirs.clone(),
            gidmap: self.opts.run.gidmap.clone(),
            subuidname: self.opts.run.subuidname.clone(),
            subgidname: self.opts.run.subgidname.clone(),
            ..CreateContainerRequest::default()
        };
        let backend = self.svc.backend.clone();
        let id = backend.create_container(req).await?;
        let result = match self.give_owners(&id, &mounts).await {
            Ok(()) => self.run_container(&id).await,
            Err(e) => Err(e),
        };
        let committed = match result {
            Ok(0) => {
                if self.caching(st) && !mounts.changed {
                    mounts.changed = self.in_place_changed(&mounts).await;
                }
                let walk = Walk {
                    exclude: targets,
                    root: WalkRoot::Changed,
                    ..Default::default()
                };
                let squash = match &st.squash_dir {
                    Some(_) => backend.changes_dir(&id, &walk).await,
                    None => Ok(None),
                };
                match squash {
                    Ok(squash) => self
                        .commit(
                            st,
                            &created_by(i),
                            Some(LayerChanges::Container(id.clone())),
                            walk,
                            (!mounts.changed).then_some(&key),
                            Default::default(),
                        )
                        .await
                        .and_then(|()| match (st.squash_dir.clone(), squash) {
                            (Some(sq), Some(up)) => {
                                self.merge_squash(squash::Source::Dir(up.dir), &sq, &up.walk)
                            }
                            _ => Ok(()),
                        }),
                    Err(e) => Err(e),
                }
            }
            Ok(code) => Err(step_error(
                i,
                format!("`{}` failed with exit code {code}", i.args),
            )),
            Err(e) => Err(e),
        };
        if let Err(e) = backend.remove_container(&id).await {
            warn!("Cannot remove the build container {id}: {e}");
        }
        drop(mounts);
        committed
    }

    /// The files of the mounts get the ids of the container.
    async fn give_owners(&self, id: &str, mounts: &StepMounts) -> BuildResult<()> {
        if mounts.owners.is_empty() {
            return Ok(());
        }
        let (uids, gids) = self.svc.backend.container_id_maps(id).await?;
        for (fd, uid, gid) in &mounts.owners {
            give_to(fd.as_fd(), *uid, *gid, &uids, &gids)?;
        }
        Ok(())
    }
}

/// A `VOLUME` of the stage as the anonymous volume of the step: a value, so a
/// `:` or a `,` in the path is a character of it (`/:/host` is a directory
/// of that name, as Docker, podman and buildah make it).
fn stage_volume(path: &str) -> velarx_proto::request::VolumeMountRequest {
    velarx_proto::request::VolumeMountRequest {
        name: String::new(),
        target: path.to_string(),
        options: Vec::new(),
    }
}
