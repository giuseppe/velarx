// SPDX-License-Identifier: Apache-2.0
//! The staging area of lazy pulls, below the staging directory of the store
//! `<store root>/staging` (mode 0700, the file system of `objects/`).
//!
//! The store holds only complete layers and images.  What a lazy pull has
//! before its layers are complete lives here and nowhere in the database:
//!
//! ```text
//! layers/<stem>/files/ab/cdef...  ONE staging directory per layer
//!                         (`LayerKey::file_stem`): the files fetchers staged
//!                         for it, named by their fs-verity digest, sealed
//!                         with fs-verity before they have the name; the
//!                         directory handed to the fetchers
//! meta/<stem>/            what the engine keeps of the layer, never handed
//!                         to a fetcher: `lease` (`flock`, held while files
//!                         are fetched into it), and for a lazily staged
//!                         layer layer.json (written last: the publish
//!                         point), tarsplit.zst, toc.zst (the table as
//!                         the registry sent it), token (what the image
//!                         servers of its containers show to ask for its
//!                         files: [`Staging::layer_token`])
//! composefs/              the EROFS images of the staged layers, moved to
//!                         the store's `composefs/` with the layer's commit
//!                         (`composefs/objects`, never filled, stands for the
//!                         objects of that store: [`Staging::objects_stand_in`])
//! pulls/<id>/             one per pulling image (the manifest digest's hex):
//!                         pull.json, state.json, progress.json, lease
//! ```
//!
//! Everything per pull is written once with a rename (the publish point) and
//! `state.json` and `progress.json` are replaced atomically.  A name in a
//! layer's `files/` is a complete file, so a resume is a scan of the staging
//! of each layer against its table of contents.  The `lease` of a pull is
//! held (`flock`) by the engine service of the store while it completes the
//! pull, so there is never a second; the `lease` of a layer by the process
//! that fetches into it, so that two never fetch the same layer at once.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use velarx_db::{ImageRecord, LayerKey, LayerReach, LayerRecord};
use velarx_lazy_policy_core as core;
use velarx_proto::lazy::LazyPolicy;
use velarx_types::digest::Digest;

/// A lease (of a pull, of a layer) or the lock of a pull's directory: let go
/// when it is dropped, also in a process forked meanwhile that still has a
/// copy of its descriptor.
pub type Lease = velarx_sys::flock::Held;

/// The lease of the staging of a layer (`meta/<stem>/lease`): a [`Lease`]
/// whose release is noted for the replay of the steps through
/// `velarx_lock_core` (a test with the feature `trace`).
#[derive(Debug)]
pub struct LayerHeld {
    _held: Lease,
}

impl Drop for LayerHeld {
    fn drop(&mut self) {
        velarx_lock_core::traced!(did_lease(velarx_lock_core::lease::Op::Unlock));
    }
}

/// The lease of the layer `key` of an eager pull, held by the pull and by
/// every staging of the layer that is open (`StagedFetch::open_layer_as`):
/// it is let go with the last of them, so a staging that a thread outlives
/// is removed before another pull can take the lease and stage the layer
/// again.  The metadata of the layer goes with its lease unless the layer
/// is staged by a lazy pull (a waiter on a lease that is removed takes the
/// one of the path again).
pub struct LayerLease {
    area: Staging,
    key: LayerKey,
    _held: LayerHeld,
}

impl LayerLease {
    /// `held` is the lease of the layer `key` of `area` ([`Staging::lease_layer`]).
    pub fn new(area: Staging, key: LayerKey, held: LayerHeld) -> Self {
        Self {
            area,
            key,
            _held: held,
        }
    }

    /// The layer the lease is of.
    pub fn key(&self) -> &LayerKey {
        &self.key
    }
}

impl Drop for LayerLease {
    fn drop(&mut self) {
        if !matches!(self.area.layer(&self.key), Ok(Some(_))) {
            let _ = velarx_base::tree::remove_dir_all(self.area.layer_dir(&self.key));
        }
    }
}

/// The directory of the pulls under the staging directory of the store:
/// `pulls/<id>`.
pub const PULLS: &str = "pulls";
/// The directory of the EROFS images of the staged layers under the
/// staging directory of the store.
pub const COMPOSEFS: &str = "composefs";
/// The directory of the staging directories of the layers, below the
/// staging directory of the store: `layers/<stem>`, which fetchers write
/// into.
pub const LAYERS: &str = "layers";
/// The directory of what the engine keeps of each layer it stages:
/// `meta/<stem>` (its lease, and what a lazy pull knows of it), never
/// handed to a fetcher.
pub const META: &str = "meta";
/// The boot the area was last used in (the kernel's boot id), below the
/// staging directory of the store.
pub const BOOT: &str = "boot";

/// The state a pull of `policy` is published in.
fn initial_state(policy: LazyPolicy) -> PullState {
    PullState::of(core::initial_state(policy.core()))
}

/// The state of a pull that is not committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum PullState {
    /// Waiting for the engine service to complete it (`[pull]
    /// lazy_completers` are completed at once)
    Queued,
    /// The engine service fetches the files
    Running,
    /// The registry wants credentials the engine service does not have
    NeedsCredentials,
    /// The file system is full; retried
    WaitingForSpace,
    /// An `on-demand` pull: the files are fetched when a container reads
    /// them and nothing completes the pull in the background; a command
    /// that wants the whole image (a pull without `--lazy`, `image
    /// complete`, a `run` without `--lazy`) opens it
    OnDemand,
    /// An error that retrying cannot fix: the staging is kept.
    /// `contradicted`: a layer was refused for its table of contents
    /// (`ImageError::Contradicted`, `reason` says why), which a command
    /// that waits for the pull tells from the other failures
    Failed { reason: String, contradicted: bool },
    /// Removed by the user: collected with the next garbage collection
    Cancelled,
}

impl PullState {
    /// The engine service is to complete the pull (an `on-demand` one is
    /// not: it waits for a command).
    pub fn is_open(&self) -> bool {
        core::is_open(self.core())
    }

    /// The state as the decisions of `velarx-lazy-policy-core` know it.
    pub fn core(&self) -> core::State {
        match self {
            Self::Queued => core::State::Queued,
            Self::Running => core::State::Running,
            Self::NeedsCredentials => core::State::NeedsCredentials,
            Self::WaitingForSpace => core::State::WaitingForSpace,
            Self::OnDemand => core::State::OnDemand,
            Self::Failed { .. } => core::State::Failed,
            Self::Cancelled => core::State::Cancelled,
        }
    }

    /// The state a pull is published or opened in.
    pub fn of(open: core::Open) -> Self {
        match open {
            core::Open::Queued => Self::Queued,
            core::Open::OnDemand => Self::OnDemand,
        }
    }

    /// The policy of the pull in this state (an on-demand pull is in its
    /// own state: its policy belongs to the pull).
    pub fn policy(&self) -> LazyPolicy {
        LazyPolicy::of(core::pull_policy(self.core()))
    }

    /// Why a failed pull stopped, as it is shown (a refused layer says
    /// that it is refused); none for a pull that did not fail.
    pub fn failure(&self) -> Option<String> {
        match self {
            Self::Failed {
                reason,
                contradicted: true,
            } => Some(velarx_types::ImageError::Contradicted(reason.clone()).to_string()),
            Self::Failed { reason, .. } => Some(reason.clone()),
            _ => None,
        }
    }
}

/// `state.json`: the state, when it was written and the process that
/// completes the pull (the engine service of the store).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    #[serde(flatten)]
    pub state: PullState,
    pub at: String,
    /// The pid of the process that completes it
    #[serde(default)]
    pub pid: Option<u32>,
}

/// `progress.json`: what the completion has done.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub layers_done: u64,
    pub layers_total: u64,
    /// The last error that was retried
    #[serde(default)]
    pub error: Option<String>,
    pub updated: String,
}

impl Progress {
    /// Whole percent of the bytes done.
    pub fn percent(&self) -> u64 {
        if self.bytes_total == 0 {
            return if self.layers_total > 0 && self.layers_done >= self.layers_total {
                100
            } else {
                0
            };
        }
        (self.bytes_done.min(self.bytes_total) * 100) / self.bytes_total
    }
}

/// A name a pulling image is to be given when it is committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedTag {
    pub repository: String,
    pub tag: String,
}

/// The signatures found by a pull, for the policy check of a start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedSignatures {
    pub reference: String,
    /// The JSON of the signatures (`record_pull` writes the same)
    pub signatures: Vec<u8>,
}

/// `pull.json`: the pulling image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedPull {
    /// The image id: the hex of the manifest digest
    pub id: String,
    pub manifest_digest: Digest,
    pub config_digest: Digest,
    pub manifest: String,
    pub config: String,
    /// The keys of the layers, in order
    pub layers: Vec<String>,
    pub tags: Vec<StagedTag>,
    /// `(repository, digest)` names of a pull by digest
    pub digest_names: Vec<(String, String)>,
    pub pulls: Vec<StagedSignatures>,
    /// The repository the blobs came from: `registry/repository`
    pub registry_ref: Option<String>,
    /// RFC 3339, the newest pull that named it
    pub started_at: String,
}

impl StagedPull {
    /// The record of the image as the engine's code sees an image: marked
    /// as one that is being pulled.
    pub fn image_record(&self) -> ImageRecord {
        ImageRecord {
            id: self.id.clone(),
            manifest_digest: self.manifest_digest,
            config_digest: self.config_digest,
            manifest: self.manifest.clone(),
            config: self.config.clone(),
            created_at: self.started_at.clone(),
            is_lazy: true,
        }
    }

    /// Add the names and pulls of `other` (the same image, pulled again).
    pub fn join(&mut self, other: &StagedPull) {
        for t in &other.tags {
            if !self.tags.contains(t) {
                self.tags.push(t.clone());
            }
        }
        for n in &other.digest_names {
            if !self.digest_names.contains(n) {
                self.digest_names.push(n.clone());
            }
        }
        for p in &other.pulls {
            match self.pulls.iter_mut().find(|q| q.reference == p.reference) {
                Some(q) => q.signatures = p.signatures.clone(),
                None => self.pulls.push(p.clone()),
            }
        }
        if other.started_at > self.started_at {
            self.started_at = other.started_at.clone();
        }
    }
}

/// `layer.json`: a staged layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedLayerMeta {
    pub key: String,
    pub blob: String,
    pub size: i64,
    pub registry_ref: Option<String>,
    pub reach: LayerReach,
    /// The fs-verity digest of the EROFS image, and the owners of its files
    pub erofs: String,
    pub owners: String,
    /// The inline threshold the image was made with, and the files it holds
    /// (the layer keeps them staged until it is committed)
    pub inline: i64,
    pub inlined: Vec<velarx_db::InlinedFile>,
    pub created_at: String,
}

/// A staged layer as the engine reads it: its record, its table of
/// contents, tar-split and reuse map on demand.
#[derive(Debug, Clone)]
pub struct StagedLayer {
    pub meta: StagedLayerMeta,
    dir: PathBuf,
}

impl StagedLayer {
    pub fn key(&self) -> LayerKey {
        LayerKey::parse(&self.meta.key).expect("a staged layer has a key it was written with")
    }

    /// The record as the engine's code sees a layer: marked as lazy.
    pub fn record(&self) -> LayerRecord {
        LayerRecord {
            key: self.key(),
            blob: self.meta.blob.parse().ok(),
            diff_id: None,
            other_diff_id: None,
            size: self.meta.size,
            status: velarx_db::LayerStatus::Lazy,
            created_at: self.meta.created_at.clone(),
            registry_ref: self.meta.registry_ref.clone(),
            erofs: Some(self.meta.erofs.clone()),
            owners: Some(self.meta.owners.clone()),
            stream_size: None,
            inline: self.meta.inline,
        }
    }

    /// The table of contents the layer is stored by, made from its table.
    pub fn toc(&self) -> io::Result<velarx_storage::Toc> {
        crate::pull::stored::stored_view(&self.toc_z()?, &self.key()).map_err(io::Error::other)
    }

    pub fn tarsplit(&self) -> io::Result<Vec<u8>> {
        std::fs::read(self.dir.join("tarsplit.zst"))
    }

    /// The table as the registry sent it, recorded with the layer.
    pub fn toc_z(&self) -> io::Result<Vec<u8>> {
        std::fs::read(self.dir.join("toc.zst"))
    }
}

/// What a layer is published with.
pub struct NewLayer<'a> {
    pub meta: StagedLayerMeta,
    pub tarsplit: &'a [u8],
    /// The table as the registry sent it
    pub toc_z: &'a [u8],
}

/// A pull in the area, with what is known of its completion.
#[derive(Debug, Clone)]
pub struct PullEntry {
    pub pull: StagedPull,
    pub state: StateFile,
    pub progress: Progress,
    /// A process holds its lease: an engine service completes it
    pub completer_alive: bool,
}

/// The staging area of the store whose staging directory is `staging`.
#[derive(Debug, Clone)]
pub struct Staging {
    /// `staging`
    base: PathBuf,
}

/// What a publish writes, named once all of it is written:
///
/// 1. the files of a directory nothing reads yet (those of a pull before
///    its directory has its name, the table and the tar-split of a layer
///    before its `layer.json`) are written in place;
/// 2. then the publish points (`layer.json`), written aside, are renamed
///    into place.
///
/// A publish point names files of step 1 only: one that names another
/// publish point (a pull, which names its layers) is named after the
/// commit.  Nothing of the staging area is made durable: a lazy pull is
/// transient until it is complete, a reboot discards it
/// ([`Staging::forget_earlier_boots`]), and its completion makes the
/// layers and the image durable before it names them in the store.
#[derive(Default)]
pub struct Barrier {
    /// Written aside, renamed to the path in step 2
    points: Vec<(tempfile::NamedTempFile, PathBuf)>,
    /// Held until the points are named
    leases: Vec<LayerHeld>,
}

impl Barrier {
    /// Write the file `path` of a directory nothing reads before a publish
    /// point of this barrier names it (what it had is replaced).
    fn write(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        write_private(path, bytes)?;
        Ok(())
    }

    /// Write `bytes` aside, to be the publish point `path` in step 2.
    fn publish(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut tmp = tempfile::Builder::new()
            .prefix(".tmp")
            .tempfile_in(parent(path)?)?;
        tmp.write_all(bytes)?;
        self.points.push((tmp, path.to_path_buf()));
        Ok(())
    }

    /// Hold `lease` until the commit.
    fn hold(&mut self, lease: LayerHeld) {
        self.leases.push(lease);
    }

    /// Step 2.
    pub fn commit(self) -> io::Result<()> {
        for (tmp, path) in self.points {
            tmp.persist(path).map_err(|e| e.error)?;
        }
        Ok(())
    }
}

/// Write the file `path` (mode 0600), replacing what it had.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

fn parent(path: &Path) -> io::Result<&Path> {
    path.parent()
        .ok_or_else(|| io::Error::other("a path without a directory"))
}

/// Replace the file `path` by a rename (not durable: see [`Barrier`]).
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp")
        .tempfile_in(parent(path)?)?;
    tmp.write_all(bytes)?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> io::Result<Option<T>> {
    match std::fs::read(path) {
        Ok(d) => serde_json::from_slice(&d).map(Some).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The result of removing a staging directory, whose removal a puller that
/// leases the layer again goes through: what is gone is gone, and a
/// directory that is not empty any more has a new lease file in it (the
/// lease taken before the removal is let go, the new one is the puller's).
pub(super) fn removed_or_leased(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Err(e)
        }
        _ => Ok(()),
    }
}

impl Staging {
    /// The area under `staging_dir` (`<root>/staging`); nothing is made.
    pub fn new(staging_dir: &Path) -> Self {
        Self {
            base: staging_dir.to_path_buf(),
        }
    }

    /// Make the directories of the area (0700).
    pub fn create(&self) -> io::Result<()> {
        for d in [COMPOSEFS, PULLS, LAYERS, META] {
            velarx_base::ipc::create_private_dirs(&self.base.join(d))?;
        }
        Ok(())
    }

    /// Whether the area was made in this boot: what it holds of an earlier
    /// one is not to be used, it goes ([`Self::forget_earlier_boots`]).
    pub fn is_of_this_boot(&self) -> io::Result<bool> {
        let now = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        Ok(std::fs::read_to_string(self.base.join(BOOT)).is_ok_and(|b| b == now))
    }

    /// What the area holds of an earlier boot goes: nothing of it was made
    /// durable ([`Barrier`]), so a lazy pull does not outlive a reboot (one
    /// whose engine stopped is resumed by the next).  Called by the process
    /// that is alone in the store at its start: the pulls and the layers a
    /// process holds stay (a process of this boot), everything else of the
    /// pulls, the layers and their EROFS images goes, read or not.
    pub fn forget_earlier_boots(&self) -> io::Result<()> {
        if self.is_of_this_boot()? {
            return Ok(());
        }
        let now = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let boot = self.base.join(BOOT);
        let names = |dir: &str| -> Vec<String> {
            std::fs::read_dir(self.base.join(dir))
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        };
        // (what is gone meanwhile is gone)
        let removed = removed_or_leased;
        for id in names(PULLS) {
            if id.starts_with('.') {
                removed(velarx_base::tree::remove_dir_all(
                    self.images_dir().join(&id),
                ))?;
            } else if !self.lease_held(&id) {
                self.remove_pull(&id)?;
            }
        }
        let mut stems: BTreeSet<String> = names(META).into_iter().collect();
        stems.extend(names(LAYERS));
        let mut kept = BTreeSet::new();
        for stem in stems {
            let Some(_lease) = self.lease_stem_if(&stem, false)? else {
                kept.insert(stem);
                continue;
            };
            self.remove_stem(&stem)?;
        }
        // (an image is `layer-<stem>.<format>`; the stand-in for the objects
        // is a directory that is none)
        let stand_in = self.objects_stand_in();
        for name in names(COMPOSEFS) {
            let path = self.base.join(COMPOSEFS).join(&name);
            let stem = name
                .strip_prefix("layer-")
                .and_then(|n| n.split('.').next());
            if path != stand_in && !stem.is_some_and(|stem| kept.contains(stem)) {
                removed(std::fs::remove_file(path))?;
            }
        }
        velarx_base::ipc::create_private_dirs(&self.base)?;
        write_atomic(&boot, now.as_bytes())
    }

    /// The staging directory of the store.
    pub fn root(&self) -> &Path {
        &self.base
    }

    /// The area must be on the file system of the objects of the store
    /// (`objects`): a staged file gets its name in the store by a link of
    /// its very inode, sealed with fs-verity as it is, never by a copy.  The
    /// error names both when it is not (a mount over `staging/`).
    pub fn require_store_fs(&self, objects: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        self.create()?;
        let (area, store) = (std::fs::metadata(&self.base)?, std::fs::metadata(objects)?);
        if area.dev() != store.dev() {
            return Err(io::Error::other(format!(
                "the staging area of lazy pulls {} is not on the file system of the store {}: \
                 a lazy pull needs them on one file system",
                self.base.display(),
                objects.display()
            )));
        }
        Ok(())
    }

    /// The staging directory of the layer `key`, which the fetchers stage
    /// its files in: `files/ab/cdef...` below it.
    pub fn layer_staging(&self, key: &LayerKey) -> PathBuf {
        self.base.join(LAYERS).join(key.file_stem())
    }

    /// The files staged for the layer `key`, named as in a store.
    pub fn layer_files(&self, key: &LayerKey) -> PathBuf {
        self.layer_staging(key).join("files")
    }

    /// The lease of the layer `key` (`meta/<stem>/lease`), held exclusive
    /// until the file is dropped: one process fetches into the staging of
    /// a layer at once; whoever else wants it waits for the kernel to give
    /// it the lock (no polling) and then finds what the holder staged.
    pub fn lease_layer(&self, key: &LayerKey) -> io::Result<LayerHeld> {
        self.lease_stem(&key.file_stem())
    }

    /// [`Self::lease_layer`] of the layer whose staging is named `stem`.  An
    /// eager pull removes the staging with its lease as it lets go: a lock
    /// got on a file that is not the one of the path any more is let go and
    /// the one of the path is taken (once per holder that removed it, never
    /// a loop of tries).
    pub fn lease_stem(&self, stem: &str) -> io::Result<LayerHeld> {
        Ok(self
            .lease_stem_if(stem, true)?
            .expect("a blocking lease is taken"))
    }

    /// The lease of the layer whose staging is named `stem`; with `wait`
    /// false, `None` when another holds it.
    pub(super) fn lease_stem_if(&self, stem: &str, wait: bool) -> io::Result<Option<LayerHeld>> {
        use rustix::fs::FlockOperation::{LockExclusive, NonBlockingLockExclusive};
        let dir = self.layers_dir().join(stem);
        loop {
            // (a sweep may take the directory away between the `mkdir` of
            // `DirBuilder::recursive` and its check that it is one: that
            // is `AlreadyExists` of a directory that is gone; something
            // there that is no directory is an error, not a retry)
            match velarx_base::ipc::create_private_dirs(&dir) {
                Err(e)
                    if e.kind() == io::ErrorKind::AlreadyExists
                        && !dir.symlink_metadata().is_ok_and(|m| !m.is_dir()) =>
                {
                    velarx_lock_core::traced!(did_lease(velarx_lock_core::lease::Op::MakeDir));
                    velarx_lock_core::traced!(saw_lease(|s| s.dir = Some(false)));
                    continue;
                }
                r => r?,
            }
            velarx_lock_core::traced!(did_lease(velarx_lock_core::lease::Op::MakeDir));
            let lease = match std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .open(dir.join("lease"))
            {
                Ok(lease) => {
                    velarx_lock_core::traced!(saw_lease(|s| s.dir = Some(true)));
                    velarx_lock_core::traced!(did_lease(velarx_lock_core::lease::Op::OpenLease));
                    // (let go, with its lock, when it is dropped: the sweep
                    // that does not get the lock, a retry, the end of a use)
                    LayerHeld {
                        _held: Lease::new(lease),
                    }
                }
                // (a sweep took the directory away between the two: make it
                // again; the re-check of the inode below bounds the loop)
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    velarx_lock_core::traced!(saw_lease(|s| s.dir = Some(false)));
                    continue;
                }
                Err(e) => return Err(e),
            };
            match velarx_sys::flock::flock_retrying(
                &lease._held,
                if wait {
                    LockExclusive
                } else {
                    NonBlockingLockExclusive
                },
            ) {
                Ok(()) => {
                    velarx_lock_core::traced!(saw_lease(|s| s.lock_free = Some(true)));
                    velarx_lock_core::traced!(did_lease(if wait {
                        velarx_lock_core::lease::Op::Lock
                    } else {
                        velarx_lock_core::lease::Op::TryLock
                    }));
                }
                Err(e) if !wait && e.kind() == io::ErrorKind::WouldBlock => {
                    velarx_lock_core::traced!(saw_lease(|s| s.lock_free = Some(false)));
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
            let held = rustix::fs::fstat(&lease._held).map_err(io::Error::from)?;
            let same = rustix::fs::stat(dir.join("lease"))
                .is_ok_and(|now| (now.st_dev, now.st_ino) == (held.st_dev, held.st_ino));
            velarx_lock_core::traced!(saw_lease(|s| s.same_inode = Some(same)));
            match velarx_lock_core::lease::check(same) {
                velarx_lock_core::lease::Check::Held => return Ok(Some(lease)),
                velarx_lock_core::lease::Check::Retry => continue,
            }
        }
    }

    /// A path that stands for the objects of a store whose `composefs/` is
    /// that of the area: the EROFS images of the staged layers
    /// (`fuse::composefs::layer_image_path`).
    pub fn objects_stand_in(&self) -> PathBuf {
        velarx_fuse::composefs::pool_dir(&self.base)
    }

    fn layers_dir(&self) -> PathBuf {
        self.base.join(META)
    }

    fn images_dir(&self) -> PathBuf {
        self.base.join(PULLS)
    }

    pub fn layer_dir(&self, key: &LayerKey) -> PathBuf {
        self.layers_dir().join(key.file_stem())
    }

    pub fn image_dir(&self, id: &str) -> PathBuf {
        self.images_dir().join(id)
    }

    /// Whether the area of the pulls exists (a store that never pulled
    /// lazily has none).
    pub fn exists(&self) -> bool {
        self.images_dir().is_dir()
    }

    /// Publish a layer by rename; one that is there already is the same
    /// (its key names its table of contents) and is kept, as a completer
    /// may be reading it, with the blob and reach of this pull.
    pub fn publish_layer(&self, layer: &NewLayer<'_>) -> io::Result<()> {
        let mut barrier = Barrier::default();
        self.publish_layer_in(layer, &mut barrier)?;
        barrier.commit()
    }

    /// [`Self::publish_layer`], durable and named when `barrier` commits
    /// (before the pull that names the layer is published).
    pub fn publish_layer_in(&self, layer: &NewLayer<'_>, barrier: &mut Barrier) -> io::Result<()> {
        self.create()?;
        let key = LayerKey::parse(&layer.meta.key)
            .ok_or_else(|| io::Error::other(format!("{:?} is no layer key", layer.meta.key)))?;
        let dir = self.layer_dir(&key);
        // (under the lease of the layer, as its removal is: a publish does
        // not meet a removal half made, nor a commit that takes it away)
        barrier.hold(self.lease_layer(&key)?);
        // (the directory may be there with only the lease of a fetch)
        velarx_base::ipc::create_private_dirs(&dir)?;
        if let Some(there) = read_json::<StagedLayerMeta>(&dir.join("layer.json"))? {
            // The same TOC, pulled again: the table, the tar-split and the
            // image are the same.  The blob, the registry and how it was
            // reached are those of the last pull (the fetches ask that
            // registry for that blob).
            let meta = StagedLayerMeta {
                erofs: there.erofs.clone(),
                owners: there.owners.clone(),
                inline: there.inline,
                inlined: there.inlined.clone(),
                created_at: there.created_at.clone(),
                ..layer.meta.clone()
            };
            if meta != there {
                barrier.publish(
                    &dir.join("layer.json"),
                    &serde_json::to_vec(&meta).map_err(io::Error::other)?,
                )?;
            }
            return Ok(());
        }
        // (`layer.json` is the publish point: without it, nothing reads the
        // table and the tar-split, which a publish cut short left)
        barrier.write(&dir.join("tarsplit.zst"), layer.tarsplit)?;
        barrier.write(&dir.join("token"), velarx_base::random::token().as_bytes())?;
        barrier.write(&dir.join("toc.zst"), layer.toc_z)?;
        barrier.publish(
            &dir.join("layer.json"),
            &serde_json::to_vec(&layer.meta).map_err(io::Error::other)?,
        )
    }

    /// The staged layer `key`, if it is staged.
    pub fn layer(&self, key: &LayerKey) -> io::Result<Option<StagedLayer>> {
        let dir = self.layer_dir(key);
        Ok(read_json::<StagedLayerMeta>(&dir.join("layer.json"))?
            .map(|meta| StagedLayer { meta, dir }))
    }

    /// Remove the staged layer: what the engine knows of it, then its
    /// staging directory with the files staged in it, under its lease: a
    /// fetch into it (of this process too, which holds the lease by another
    /// descriptor) ends first.  The caller holds no lock a holder of the
    /// lease waits for.
    pub fn remove_layer(&self, key: &LayerKey) -> io::Result<()> {
        let _lease = self.lease_layer(key)?;
        self.remove_layer_dirs(key)
    }

    /// [`Self::remove_layer`] unless a process fetches into the layer (holds
    /// its lease): false then, and the layer stays.
    pub fn remove_layer_unless_leased(&self, key: &LayerKey) -> io::Result<bool> {
        let Some(_lease) = self.lease_stem_if(&key.file_stem(), false)? else {
            return Ok(false);
        };
        self.remove_layer_dirs(key)?;
        Ok(true)
    }

    fn remove_layer_dirs(&self, key: &LayerKey) -> io::Result<()> {
        self.remove_stem(&key.file_stem())
    }

    /// Remove the staging of the layer `stem`, whose lease the caller holds:
    /// what the engine knows of it first, the lease file last.  (once the
    /// lease file is gone a puller makes another and leases the layer: what
    /// is removed after that would be its)
    pub(super) fn remove_stem(&self, stem: &str) -> io::Result<()> {
        let meta = self.layers_dir().join(stem);
        match std::fs::remove_file(meta.join("layer.json")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        removed_or_leased(velarx_base::tree::remove_dir_all(
            self.base.join(LAYERS).join(stem),
        ))?;
        removed_or_leased(velarx_base::tree::remove_dir_all(meta))
    }

    /// The keys of the staged layers.
    pub fn layer_keys(&self) -> Vec<LayerKey> {
        let Ok(entries) = std::fs::read_dir(self.layers_dir()) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    return None;
                }
                read_json::<StagedLayerMeta>(&e.path().join("layer.json"))
                    .ok()
                    .flatten()
                    .and_then(|m| LayerKey::parse(&m.key))
            })
            .collect()
    }

    /// Publish a pull by rename; the names and pulls are merged into one
    /// that is there already, under its lease.  Returns the pull as it is
    /// published.
    pub fn publish_pull(&self, pull: &StagedPull) -> io::Result<StagedPull> {
        self.publish_pull_as(pull, LazyPolicy::Progressive)
    }

    /// [`Self::publish_pull`] of a pull of the policy `policy`: an
    /// `on-demand` one is published as one nothing completes.
    pub fn publish_pull_as(&self, pull: &StagedPull, policy: LazyPolicy) -> io::Result<StagedPull> {
        self.publish_pull_after(pull, Barrier::default(), policy)
    }

    /// [`Self::publish_pull`] once `barrier`, which holds what the pull
    /// names (its layers), is committed together with the files of the pull,
    /// which are named after it.
    pub fn publish_pull_after(
        &self,
        pull: &StagedPull,
        barrier: Barrier,
        policy: LazyPolicy,
    ) -> io::Result<StagedPull> {
        self.create()?;
        let dir = self.image_dir(&pull.id);
        if dir.join("pull.json").is_file() {
            // (read under the lock: two pulls that join at once keep both
            // their names)
            let _lock = match self.lock_names(&pull.id) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return self.publish_new(pull, barrier, policy)
                }
                other => other?,
            };
            let Some(mut there) = read_json::<StagedPull>(&dir.join("pull.json"))? else {
                // (removed meanwhile: committed or cancelled; published anew)
                drop(_lock);
                return self.publish_new(pull, barrier, policy);
            };
            there.join(pull);
            // (the layers it names first)
            barrier.commit()?;
            write_atomic(
                &dir.join("pull.json"),
                &serde_json::to_vec(&there).map_err(io::Error::other)?,
            )?;
            // (a pull again of a failed or cancelled one starts it over; the
            // policy of one that goes on is the first pull's: a lazy pull
            // joins it as it is, a full pull completes it)
            // (one that waits for credentials was opened by a command that
            // completes it: it is opened again, whatever the new policy)
            if let Some(next) = core::join(self.state(&pull.id)?.state.core(), policy.core()) {
                self.set_state(&pull.id, PullState::of(next), None)?;
            }
            return Ok(there);
        }
        self.publish_new(pull, barrier, policy)
    }

    /// Publish a pull that is not there by the rename of a directory made
    /// aside; one published meanwhile by another command is joined.
    fn publish_new(
        &self,
        pull: &StagedPull,
        mut barrier: Barrier,
        policy: LazyPolicy,
    ) -> io::Result<StagedPull> {
        let dir = self.image_dir(&pull.id);
        let new = tempfile::Builder::new()
            .prefix(".new-")
            .tempdir_in(self.images_dir())?;
        barrier.write(
            &new.path().join("pull.json"),
            &serde_json::to_vec(pull).map_err(io::Error::other)?,
        )?;
        barrier.write(
            &new.path().join("state.json"),
            &serde_json::to_vec(&StateFile {
                state: initial_state(policy),
                at: now(),
                pid: None,
            })
            .map_err(io::Error::other)?,
        )?;
        barrier.commit()?;
        let new = new.keep();
        match std::fs::rename(&new, &dir) {
            Ok(()) => Ok(pull.clone()),
            // (published meanwhile by another command: join it)
            Err(_) if dir.join("pull.json").is_file() => {
                let _ = velarx_base::tree::remove_dir_all(&new);
                self.publish_pull_as(pull, policy)
            }
            Err(e) => {
                let _ = velarx_base::tree::remove_dir_all(&new);
                Err(e)
            }
        }
    }

    /// The lock of the names of the pull, of its own (the lease is the
    /// completer's for its whole life), which a pull that joins it takes to
    /// add its own: a completion that reads the names and removes the pull
    /// under it loses none.  `NotFound` when the pull is gone.
    pub fn lock_names(&self, id: &str) -> io::Result<velarx_sys::flock::Held> {
        use rustix::fs::{openat, FlockOperation, Mode, OFlags};
        // (relative to the directory: a pull that went is not made again)
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(self.image_dir(id))?;
        let file = File::from(openat(
            &dir,
            "names.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        velarx_sys::flock::flock_retrying(&file, FlockOperation::LockExclusive)?;
        // (removed with the pull while this waited)
        if std::os::unix::fs::MetadataExt::nlink(&file.metadata()?) == 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(velarx_sys::flock::Held::new(file))
    }

    /// The token of the staged layer `key`: what the FUSE servers of the
    /// containers of its images are handed at their start, and show to the
    /// engine that holds the layer for the files they ask
    /// (`crate::imagefetch`).  Made with the layer, readable by its owner
    /// only; it goes with the layer.
    pub fn layer_token(&self, key: &LayerKey) -> io::Result<String> {
        let text = std::fs::read_to_string(self.layer_dir(key).join("token"))?;
        match text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            true => Ok(text),
            false => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the token of the layer {key} is not one"),
            )),
        }
    }

    pub fn pull(&self, id: &str) -> io::Result<Option<StagedPull>> {
        read_json(&self.image_dir(id).join("pull.json"))
    }

    pub fn state(&self, id: &str) -> io::Result<StateFile> {
        Ok(
            read_json(&self.image_dir(id).join("state.json"))?.unwrap_or(StateFile {
                state: PullState::Queued,
                at: now(),
                pid: None,
            }),
        )
    }

    pub fn set_state(&self, id: &str, state: PullState, pid: Option<u32>) -> io::Result<()> {
        let _dir = self.lock_pull_dir(id)?;
        self.write_state(id, state, pid)
    }

    /// Record the state a completion goes on with, unless the pull was
    /// cancelled meanwhile: a cancel is not overwritten.  Whether it was
    /// recorded.
    pub fn advance_state(&self, id: &str, state: PullState, pid: Option<u32>) -> io::Result<bool> {
        let _dir = self.lock_pull_dir(id)?;
        if self.state(id)?.state == PullState::Cancelled {
            return Ok(false);
        }
        self.write_state(id, state, pid)?;
        Ok(true)
    }

    fn write_state(&self, id: &str, state: PullState, pid: Option<u32>) -> io::Result<()> {
        write_atomic(
            &self.image_dir(id).join("state.json"),
            &serde_json::to_vec(&StateFile {
                state,
                at: now(),
                pid,
            })
            .map_err(io::Error::other)?,
        )
    }

    pub fn progress(&self, id: &str) -> io::Result<Progress> {
        Ok(read_json(&self.image_dir(id).join("progress.json"))?.unwrap_or_default())
    }

    pub fn set_progress(&self, id: &str, progress: &Progress) -> io::Result<()> {
        write_atomic(
            &self.image_dir(id).join("progress.json"),
            &serde_json::to_vec(progress).map_err(io::Error::other)?,
        )
    }

    /// The lease of the pull, exclusive, if nothing holds it: held for as
    /// long as the file lives.  `NotFound` when the pull is gone (nothing is
    /// made for it: a directory made here would stay and block the next
    /// publication of the pull).
    ///
    /// The lease file is opened relative to a descriptor of the pull's
    /// directory, which is locked (briefly) while the lease is tried: a
    /// look at the lease ([`Self::lease_held`]) takes it for an instant, and
    /// without that lock a process that took it at that instant would find it
    /// held, and start no completer for a pull that has none.
    pub fn take_lease(&self, id: &str) -> io::Result<Option<Lease>> {
        self.try_lease(id).map(|(lease, _guard)| lease)
    }

    /// [`Self::take_lease`] with the lock of the directory, which the caller
    /// keeps until it let the lease go if it only looks.
    fn try_lease(&self, id: &str) -> io::Result<(Option<Lease>, Lease)> {
        use rustix::fs::{openat, FlockOperation, Mode, OFlags};
        let dir = self.lock_pull_dir(id)?;
        let file = File::from(openat(
            &dir,
            "lease",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        match velarx_sys::flock::flock_retrying(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok((Some(Lease::new(file)), dir)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok((None, dir)),
            Err(e) => Err(e),
        }
    }

    /// The directory of the pull, open and locked (exclusive): the lease is
    /// tried and the pull removed under this lock.  `NotFound` when the pull
    /// is gone.
    fn lock_pull_dir(&self, id: &str) -> io::Result<Lease> {
        use rustix::fs::FlockOperation;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(self.image_dir(id))?;
        velarx_sys::flock::flock_retrying(&dir, FlockOperation::LockExclusive)?;
        Ok(Lease::new(dir))
    }

    /// Whether a process holds the lease of the pull.
    pub fn lease_held(&self, id: &str) -> bool {
        match self.try_lease(id) {
            Ok((None, _)) => true,
            // (the lease goes before the lock of the directory does)
            Ok((Some(lease), guard)) => {
                drop(lease);
                drop(guard);
                false
            }
            Err(_) => false,
        }
    }

    /// The lease file of the pull, to wait for the end of its completion:
    /// it is held exclusive while an engine completes it, so a shared lock
    /// is got when none does.  Blocks while one does.
    pub fn wait_for_completer(&self, id: &str) -> io::Result<()> {
        let path = self.image_dir(id).join("lease");
        let file = match std::fs::OpenOptions::new().read(true).open(&path) {
            Ok(f) => f,
            // (no pull, so no completer)
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        wait_unheld(file)
    }

    /// The record (`pull.json`) of every pull in the area, in no order:
    /// nothing else of a pull is read, no lease is tried.
    pub fn pull_records(&self) -> impl Iterator<Item = StagedPull> + '_ {
        let entries = std::fs::read_dir(self.images_dir()).ok();
        entries
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let id = e.file_name().to_string_lossy().into_owned();
                (!id.starts_with('.')).then_some(id)
            })
            .filter_map(|id| self.pull(&id).ok().flatten())
    }

    /// Every pull in the area, the oldest first.
    pub fn pulls(&self) -> Vec<PullEntry> {
        let Ok(entries) = std::fs::read_dir(self.images_dir()) else {
            return Vec::new();
        };
        let mut out: Vec<PullEntry> = entries
            .flatten()
            .filter_map(|e| {
                let id = e.file_name().to_string_lossy().into_owned();
                if id.starts_with('.') {
                    return None;
                }
                let pull = self.pull(&id).ok().flatten()?;
                Some(PullEntry {
                    state: self.state(&id).ok()?,
                    progress: self.progress(&id).unwrap_or_default(),
                    completer_alive: self.lease_held(&id),
                    pull,
                })
            })
            .collect();
        out.sort_by(|a, b| a.pull.started_at.cmp(&b.pull.started_at));
        out
    }

    /// The pull that `repository:tag`, `repository@digest` or an id (or an
    /// unambiguous prefix of one) names, the newest of those that do.  An id
    /// is the pull's or the one its image has in the lists, the digest of
    /// its configuration.
    pub fn find(&self, reference: &str) -> Option<PullEntry> {
        let pulls = self.pulls();
        let by_id = |bare: &str| {
            let hits: Vec<&PullEntry> = pulls
                .iter()
                .filter(|p| !bare.is_empty() && p.pull.id.starts_with(bare))
                .collect();
            (hits.len() == 1).then(|| hits[0].clone())
        };
        let bare = reference
            .strip_prefix("sha256:")
            .or_else(|| reference.strip_prefix("sha512:"))
            .unwrap_or(reference);
        if bare.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Some(p) = by_id(bare) {
                return Some(p);
            }
            if let Some(p) = by_image_id(&pulls, bare) {
                return Some(p);
            }
        }
        // (a name as the pull recorded it: `ImageReference::name`, the
        // `latest` of a name without a tag)
        let wanted = velarx_types::reference::ImageReference::parse(reference).ok()?;
        let name = wanted.name();
        pulls
            .into_iter()
            .rfind(|p| match (&wanted.tag, &wanted.digest) {
                (Some(tag), _) => {
                    (p.pull.tags.iter()).any(|t| t.repository == name && t.tag == *tag)
                }
                // (a pull by tag is also found by its repository and the
                // digest of its manifest, as the store finds an image)
                (None, Some(d)) => {
                    (p.pull.digest_names.iter()).any(|(r, x)| *r == name && *x == d.to_string())
                        || (p.pull.manifest_digest == *d
                            && p.pull.tags.iter().any(|t| t.repository == name))
                }
                (None, None) => false,
            })
    }

    /// Remove a pull (its layers are the caller's to remove: another pull
    /// may name them).  Under the lock of its directory: a look at the lease
    /// while the files go would make a lease file again, and the directory
    /// would stay.
    pub fn remove_pull(&self, id: &str) -> io::Result<()> {
        self.remove_pull_if(id, |_| true).map(drop)
    }

    /// Remove the pull if it failed, as [`Self::remove_pull`]; whether it
    /// was removed.  The state is read under the lock of the directory: a
    /// pull that was started over meanwhile, or removed and published anew,
    /// is not removed.
    pub fn remove_failed_pull(&self, id: &str) -> io::Result<bool> {
        self.remove_pull_if(id, |s| matches!(s, PullState::Failed { .. }))
    }

    fn remove_pull_if(&self, id: &str, remove: impl Fn(&PullState) -> bool) -> io::Result<bool> {
        let _dir = match self.lock_pull_dir(id) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            other => other?,
        };
        if !remove(&self.state(id)?.state) {
            return Ok(false);
        }
        match velarx_base::tree::remove_dir_all(self.image_dir(id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(true),
        }
    }

    /// The keys of the layers that the pulls which are not cancelled name:
    /// what the garbage collection keeps, in the store (the complete layers
    /// of a pulling image) and in the area.
    pub fn pinned_layers(&self) -> BTreeSet<String> {
        self.pulls()
            .into_iter()
            .filter(|p| p.state.state != PullState::Cancelled)
            .flat_map(|p| p.pull.layers)
            .collect()
    }

    /// The staged layers no pull names.
    pub fn unnamed_layers(&self) -> Vec<LayerKey> {
        let named: BTreeSet<String> = self
            .pulls()
            .into_iter()
            .flat_map(|p| p.pull.layers)
            .collect();
        self.layer_keys()
            .into_iter()
            .filter(|k| !named.contains(&k.to_string()))
            .collect()
    }

    /// The files the tables of contents of the staged layers of the pulls
    /// that are not cancelled name, by fs-verity digest, with their sizes.
    pub fn wanted_files(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        let live: BTreeSet<String> = self.pinned_layers();
        for key in self.layer_keys() {
            if !live.contains(&key.to_string()) {
                continue;
            }
            let Ok(Some(layer)) = self.layer(&key) else {
                continue;
            };
            let Ok(toc) = layer.toc() else {
                continue;
            };
            for e in &toc.entries {
                if let Some(d) = e.verity() {
                    out.insert(d, e.size);
                }
            }
        }
        out
    }
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// The newest of `pulls` whose image has the id `bare` (the digest of its
/// configuration, or a prefix that is of one configuration alone).  A
/// pull that was cancelled or that failed is not an image: an image of the
/// store may have that id, and a container is made on it.
fn by_image_id(pulls: &[PullEntry], bare: &str) -> Option<PullEntry> {
    let mut hits = pulls.iter().filter(|p| {
        !bare.is_empty()
            && !matches!(
                p.state.state,
                PullState::Cancelled | PullState::Failed { .. }
            )
            && p.pull.config_digest.hex().starts_with(bare)
    });
    let newest = hits.next_back()?;
    hits.all(|p| p.pull.config_digest == newest.pull.config_digest)
        .then(|| newest.clone())
}

/// Wait until nothing holds `file` exclusive, and hold nothing of it after:
/// the shared lock got is let go for every copy of the descriptor
/// ([`velarx_sys::flock::Held`]).  A process another thread forked while
/// this waited holds a copy until it executes, and by a close alone the
/// lease would look held for that long.
fn wait_unheld(file: File) -> io::Result<()> {
    velarx_sys::flock::flock_retrying(&file, rustix::fs::FlockOperation::LockShared)?;
    drop(velarx_sys::flock::Held::new(file));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lease waited for is free when the wait returns, though a copy of
    /// the descriptor that waited lives (that of a child being spawned).
    #[test]
    fn a_wait_for_a_lease_leaves_no_lock_with_a_copy_of_its_descriptor() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("lease");
        let file = File::create(&path).unwrap();
        let copy = file.try_clone().unwrap();
        wait_unheld(file).unwrap();
        let again = File::open(&path).unwrap();
        rustix::fs::flock(&again, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .expect("the lease is free");
        drop(copy);
    }

    fn digest(n: u8) -> Digest {
        Digest::of(velarx_types::digest::Algorithm::Sha256, &[n])
    }

    fn pull(n: u8, tag: &str) -> StagedPull {
        StagedPull {
            id: digest(n).hex().to_string(),
            manifest_digest: digest(n),
            config_digest: digest(n + 100),
            manifest: "{}".into(),
            config: "{}".into(),
            layers: vec![format!("toc:{}", digest(n + 1))],
            tags: vec![StagedTag {
                repository: "library/nginx".into(),
                tag: tag.into(),
            }],
            digest_names: Vec::new(),
            pulls: Vec::new(),
            registry_ref: None,
            started_at: "2026-01-01T00:00:00+00:00".into(),
        }
    }

    fn layer(n: u8) -> (StagedLayerMeta, LayerKey) {
        let key = LayerKey::Toc(digest(n));
        (
            StagedLayerMeta {
                key: key.to_string(),
                blob: digest(n + 50).to_string(),
                size: 10,
                registry_ref: Some("docker.io/library/nginx:latest".into()),
                reach: LayerReach::default(),
                erofs: "sha256:00".into(),
                owners: "[[0],[0]]".into(),
                inline: 0,
                inlined: Vec::new(),
                created_at: now(),
            },
            key,
        )
    }

    /// A staging made before the pull stopped telling what may be shared
    /// still has the fields it wrote: they are ignored.
    #[test]
    fn an_old_staging_is_read() {
        let mut pull_json = serde_json::to_value(pull(1, "a")).unwrap();
        pull_json["shareable"] = true.into();
        assert_eq!(
            serde_json::from_value::<StagedPull>(pull_json).unwrap(),
            pull(1, "a")
        );
        let (meta, _) = layer(2);
        let mut layer_json = serde_json::to_value(&meta).unwrap();
        layer_json["public"] = true.into();
        assert_eq!(
            serde_json::from_value::<StagedLayerMeta>(layer_json).unwrap(),
            meta
        );
    }

    /// The layer a second pull publishes again is the first's: the image it
    /// was made with, the threshold and the files that image holds are kept.
    #[test]
    fn a_layer_published_again_keeps_the_threshold_it_was_made_with() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let (mut meta, key) = layer(1);
        meta.inline = 64;
        meta.inlined = vec![velarx_db::InlinedFile {
            digest: "fsverity-sha256-12:aa".into(),
            offset: 4096,
            size: 3,
        }];
        let first = meta.clone();
        let publish = |meta| {
            area.publish_layer(&NewLayer {
                meta,
                tarsplit: b"ts",
                toc_z: b"tz",
            })
            .unwrap()
        };
        publish(meta.clone());
        (meta.erofs, meta.inline, meta.inlined) = ("sha256:11".into(), 0, Vec::new());
        publish(meta);
        let kept = area.layer(&key).unwrap().unwrap();
        assert_eq!(kept.meta, first);
        assert_eq!(kept.record().inline, 64);
    }

    #[test]
    fn a_layer_in_a_barrier_is_named_when_it_commits() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let mut barrier = Barrier::default();
        let keys: Vec<LayerKey> = (1..4)
            .map(|n| {
                let (meta, key) = layer(n);
                area.publish_layer_in(
                    &NewLayer {
                        meta,
                        tarsplit: b"ts",
                        toc_z: b"tz",
                    },
                    &mut barrier,
                )
                .unwrap();
                key
            })
            .collect();
        assert!(keys.iter().all(|k| area.layer(k).unwrap().is_none()));
        let p = pull(1, "latest");
        area.publish_pull_after(&p, barrier, LazyPolicy::Progressive)
            .unwrap();
        for k in &keys {
            assert_eq!(area.layer(k).unwrap().unwrap().tarsplit().unwrap(), b"ts");
        }
        assert_eq!(area.pull(&p.id).unwrap().unwrap(), p);
        assert!(keys.iter().all(|k| area.layer_token(k).is_ok()));
    }

    /// The table, the tar-split and the table as sent are written before
    /// `layer.json` names them, which is when the barrier commits.
    #[test]
    fn the_files_of_a_layer_are_written_before_it_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let (meta, key) = layer(1);
        let mut barrier = Barrier::default();
        area.publish_layer_in(
            &NewLayer {
                meta,
                tarsplit: b"ts",
                toc_z: b"tz",
            },
            &mut barrier,
        )
        .unwrap();
        let dir = area.layer_dir(&key);
        for (name, bytes) in [("tarsplit.zst", &b"ts"[..]), ("toc.zst", b"tz")] {
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), bytes);
        }
        assert!(area.layer(&key).unwrap().is_none());
        barrier.commit().unwrap();
        assert!(area.layer(&key).unwrap().is_some());
    }

    /// The removal of a staged layer lets go of its lease file last: one
    /// that stops on the staged files has taken the layer from the engine
    /// and leaves the lease file, so a puller that comes meanwhile waits for
    /// the remover instead of staging into what it removes.
    #[test]
    fn a_removal_takes_the_lease_file_last() {
        use std::os::unix::fs::PermissionsExt;
        // (root removes what it cannot write)
        if rustix::process::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let (meta, key) = layer(1);
        area.publish_layer(&NewLayer {
            meta,
            tarsplit: b"ts",
            toc_z: b"tz",
        })
        .unwrap();
        let stuck = area.layer_staging(&key).join("stuck");
        std::fs::create_dir_all(&stuck).unwrap();
        std::fs::write(stuck.join("f"), b"").unwrap();
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(area.remove_layer(&key).is_err());
        assert!(area.layer(&key).unwrap().is_none());
        assert!(area.layer_dir(&key).join("lease").exists());
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o700)).unwrap();
        area.remove_layer(&key).unwrap();
        assert!(!area.layer_dir(&key).exists());
        assert!(!area.layer_staging(&key).exists());
    }

    /// What the area holds of an earlier boot goes at the start of the
    /// next, read or not, but what a process holds; what this boot staged
    /// stays.
    #[test]
    fn a_reboot_discards_the_pulls_and_their_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let (meta, key) = layer(1);
        area.publish_layer(&NewLayer {
            meta,
            tarsplit: b"ts",
            toc_z: b"tz",
        })
        .unwrap();
        let old = pull(1, "old");
        area.publish_pull(&old).unwrap();
        let held = pull(2, "held");
        area.publish_pull(&held).unwrap();
        let _lease = area.take_lease(&held.id).unwrap().unwrap();
        // (one a crash left unreadable, and its EROFS image)
        std::fs::create_dir_all(area.image_dir("cut")).unwrap();
        std::fs::write(area.image_dir("cut").join("pull.json"), b"").unwrap();
        let image = tmp
            .path()
            .join(COMPOSEFS)
            .join(format!("layer-{}.v1.erofs", key.file_stem()));
        std::fs::write(&image, b"erofs").unwrap();
        std::fs::write(tmp.path().join(BOOT), b"an earlier boot\n").unwrap();
        assert!(!area.is_of_this_boot().unwrap());
        area.forget_earlier_boots().unwrap();
        assert!(area.is_of_this_boot().unwrap());
        assert!(area.pull(&old.id).unwrap().is_none());
        assert!(area.pull(&held.id).unwrap().is_some());
        assert!(!area.image_dir("cut").exists());
        assert!(area.layer(&key).unwrap().is_none());
        assert!(!image.exists());
        // the same boot: nothing goes
        area.publish_pull(&old).unwrap();
        drop(_lease);
        area.forget_earlier_boots().unwrap();
        assert!(area.pull(&old.id).unwrap().is_some());
        assert!(area.pull(&held.id).unwrap().is_some());
    }

    #[test]
    fn a_published_layer_and_pull_are_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let (meta, key) = layer(1);
        area.publish_layer(&NewLayer {
            meta: meta.clone(),
            tarsplit: b"ts",
            toc_z: b"tz",
        })
        .unwrap();
        let got = area.layer(&key).unwrap().unwrap();
        assert_eq!(got.meta, meta);
        assert_eq!(got.tarsplit().unwrap(), b"ts");
        assert_eq!(got.record().status, velarx_db::LayerStatus::Lazy);
        let p = pull(1, "latest");
        area.publish_pull(&p).unwrap();
        assert_eq!(area.pull(&p.id).unwrap().unwrap(), p);
        // a layer has a token of its own, kept when it is published again
        let token = area.layer_token(&key).unwrap();
        assert_eq!(token.len(), 32);
        area.publish_layer(&NewLayer {
            meta,
            tarsplit: b"ts",
            toc_z: b"tz",
        })
        .unwrap();
        assert_eq!(area.layer_token(&key).unwrap(), token);
        assert_eq!(area.state(&p.id).unwrap().state, PullState::Queued);
        // nothing is left of the directories a publish makes
        let names: Vec<_> = std::fs::read_dir(area.root().join(PULLS))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.starts_with('.')), "{names:?}");
    }

    #[test]
    fn a_pull_of_the_same_image_joins_it() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        area.publish_pull(&pull(1, "latest")).unwrap();
        let mut again = pull(1, "stable");
        again.started_at = "2026-02-01T00:00:00+00:00".into();
        let joined = area.publish_pull(&again).unwrap();
        assert_eq!(joined.tags.len(), 2);
        assert_eq!(joined.started_at, "2026-02-01T00:00:00+00:00");
        assert_eq!(area.pulls().len(), 1);
        // a failed one starts over
        let id = joined.id;
        area.set_state(
            &id,
            PullState::Failed {
                reason: "x".into(),
                contradicted: false,
            },
            None,
        )
        .unwrap();
        area.publish_pull(&pull(1, "latest")).unwrap();
        assert_eq!(area.state(&id).unwrap().state, PullState::Queued);
    }

    #[test]
    fn only_a_failed_pull_is_removed_as_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        assert!(!area.remove_failed_pull(&p.id).unwrap());
        area.publish_pull(&p).unwrap();
        for state in [PullState::Queued, PullState::Running, PullState::Cancelled] {
            area.set_state(&p.id, state, None).unwrap();
            assert!(!area.remove_failed_pull(&p.id).unwrap());
            assert!(area.pull(&p.id).unwrap().is_some());
        }
        area.set_state(
            &p.id,
            PullState::Failed {
                reason: "x".into(),
                contradicted: false,
            },
            None,
        )
        .unwrap();
        assert!(area.remove_failed_pull(&p.id).unwrap());
        assert!(area.pull(&p.id).unwrap().is_none());
    }

    #[test]
    fn a_crash_during_a_publish_leaves_no_pull() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        area.create().unwrap();
        // what a process that died before the rename leaves
        let dead = area.root().join(PULLS).join(".new-dead");
        std::fs::create_dir(&dead).unwrap();
        std::fs::write(dead.join("pull.json"), b"{}").unwrap();
        assert!(area.pulls().is_empty());
        assert!(area.pinned_layers().is_empty());
    }

    #[test]
    fn names_resolve_to_the_newest_pull() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let old = pull(1, "latest");
        let mut new = pull(2, "latest");
        new.started_at = "2026-03-01T00:00:00+00:00".into();
        area.publish_pull(&old).unwrap();
        area.publish_pull(&new).unwrap();
        for name in ["nginx", "nginx:latest", "docker.io/library/nginx:latest"] {
            assert_eq!(area.find(name).unwrap().pull.id, new.id, "{name}");
        }
        assert_eq!(area.find(&old.id[..12]).unwrap().pull.id, old.id);
        assert!(area.find("alpine").is_none());
        // the id its image has in the lists, whole or a prefix of it
        let image = old.config_digest.hex().to_string();
        for id in [&image[..], &image[..12], &format!("sha256:{image}")[..]] {
            assert_eq!(area.find(id).unwrap().pull.id, old.id, "{id}");
        }
        // two pulls of one configuration: the newest
        let mut again = pull(4, "again");
        again.config_digest = old.config_digest;
        again.started_at = "2026-04-01T00:00:00+00:00".into();
        area.publish_pull(&again).unwrap();
        assert_eq!(area.find(&image).unwrap().pull.id, again.id);
        // one that failed is not the image of that id, and is found by its own
        let failed = PullState::Failed {
            reason: "gone".into(),
            contradicted: false,
        };
        area.set_state(&again.id, failed, None).unwrap();
        assert_eq!(area.find(&image).unwrap().pull.id, old.id);
        assert_eq!(area.find(&again.id).unwrap().pull.id, again.id);
        area.remove_pull(&again.id).unwrap();
        // a pull by digest, found by that digest with or without a tag
        let mut by_digest = pull(3, "latest");
        by_digest.tags.clear();
        by_digest.digest_names = vec![("quay.io/a/b".into(), digest(3).to_string())];
        area.publish_pull(&by_digest).unwrap();
        for name in [
            format!("quay.io/a/b@{}", digest(3)),
            format!("quay.io/a/b:v1@{}", digest(3)),
        ] {
            assert_eq!(area.find(&name).unwrap().pull.id, by_digest.id, "{name}");
        }
        assert!(area.find(&format!("quay.io/a/c@{}", digest(3))).is_none());
        // a pull by tag, found by its repository and manifest digest
        let by_manifest = format!("docker.io/library/nginx@{}", digest(1));
        assert_eq!(area.find(&by_manifest).unwrap().pull.id, old.id);
        assert!(area.find(&format!("alpine@{}", digest(1))).is_none());
    }

    #[test]
    fn the_lease_is_held_by_one() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        area.publish_pull(&p).unwrap();
        assert!(!area.lease_held(&p.id));
        let held = area.take_lease(&p.id).unwrap().unwrap();
        assert!(area.lease_held(&p.id));
        assert!(area.take_lease(&p.id).unwrap().is_none());
        assert!(area.pulls()[0].completer_alive);
        drop(held);
        assert!(!area.lease_held(&p.id));
    }

    /// A file where the staging of a layer goes is an error of its lease,
    /// not a lease retried forever (every command that starts sweeps).
    #[test]
    fn a_file_in_place_of_a_staging_fails_its_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        std::fs::create_dir_all(area.layers_dir()).unwrap();
        std::fs::write(area.layers_dir().join("x"), b"").unwrap();
        let e = area.lease_stem_if("x", false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
    }

    /// Asking whether a completer runs for a pull that is gone (committed or
    /// cancelled meanwhile) makes no directory for it: one left there made the
    /// next pull of the image fail to publish (a rename onto a directory
    /// that is not empty).
    #[test]
    fn the_lease_of_a_pull_that_is_gone_makes_no_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        area.publish_pull(&p).unwrap();
        std::fs::remove_dir_all(area.image_dir(&p.id)).unwrap();
        assert!(!area.lease_held(&p.id));
        let e = area.take_lease(&p.id).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(!area.image_dir(&p.id).exists());
        area.publish_pull(&p).unwrap();
        assert!(area.pull(&p.id).unwrap().is_some());
    }

    /// A look at the lease while the pull is removed makes no lease file
    /// again in the directory being emptied: the removal does not fail, and
    /// no directory is left to block the next publication.
    #[test]
    fn a_probe_of_the_lease_does_not_stop_a_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = {
            let (area, id, stop) = (area.clone(), p.id.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    area.lease_held(&id);
                }
            })
        };
        let mut failed = 0;
        for _ in 0..2000 {
            if area.publish_pull(&p).is_err()
                || area.remove_pull(&p.id).is_err()
                || area.image_dir(&p.id).exists()
            {
                failed += 1;
                let _ = std::fs::remove_dir_all(area.image_dir(&p.id));
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        probe.join().unwrap();
        assert_eq!(failed, 0, "a removal left the directory of the pull");
    }

    /// Looking at the lease (`pulls`, `lease_held`) must not make a
    /// process that takes it at that moment think a completer runs: with
    /// nobody holding it, every take gets it, whatever the probes do.
    #[test]
    fn a_probe_of_the_lease_does_not_make_a_take_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        area.publish_pull(&p).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probes: Vec<_> = (0..2)
            .map(|_| {
                let (area, id, stop) = (area.clone(), p.id.clone(), stop.clone());
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        area.lease_held(&id);
                    }
                })
            })
            .collect();
        let mut refused = 0;
        for _ in 0..3000 {
            match area.take_lease(&p.id).unwrap() {
                Some(l) => drop(l),
                None => refused += 1,
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for t in probes {
            t.join().unwrap();
        }
        assert_eq!(refused, 0, "a take saw a lease no completer held");
    }

    /// A completion that read the state before a cancel does not write over
    /// it.
    #[test]
    fn a_completion_does_not_overwrite_a_cancel() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        area.publish_pull(&p).unwrap();
        assert!(area.advance_state(&p.id, PullState::Running, None).unwrap());
        area.set_state(&p.id, PullState::Cancelled, None).unwrap();
        assert!(!area.advance_state(&p.id, PullState::Running, None).unwrap());
        assert_eq!(area.state(&p.id).unwrap().state, PullState::Cancelled);
        // (a pull again of it starts it over)
        area.set_state(&p.id, PullState::Queued, None).unwrap();
        assert!(area.advance_state(&p.id, PullState::Running, None).unwrap());
    }

    /// An on-demand pull is published as one nothing completes (it is not
    /// open, so no completer takes it); a lazy pull of another policy joins
    /// a pull that goes on as it is (the first policy wins).
    #[test]
    fn an_on_demand_pull_is_not_open_until_a_pull_asks() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        area.publish_pull_as(&p, LazyPolicy::OnDemand).unwrap();
        assert_eq!(area.state(&p.id).unwrap().state, PullState::OnDemand);
        assert!(!PullState::OnDemand.is_open());
        area.publish_pull_as(&p, LazyPolicy::OnDemand).unwrap();
        assert_eq!(area.state(&p.id).unwrap().state, PullState::OnDemand);
        // (a lazy pull joins the pull as it is: the first policy wins)
        area.publish_pull_as(&p, LazyPolicy::Progressive).unwrap();
        assert_eq!(area.state(&p.id).unwrap().state, PullState::OnDemand);
        area.set_state(&p.id, PullState::Queued, None).unwrap();
        area.publish_pull_as(&p, LazyPolicy::OnDemand).unwrap();
        assert_eq!(area.state(&p.id).unwrap().state, PullState::Queued);
        // (a failed one starts over as the new pull says)
        area.set_state(&p.id, PullState::Cancelled, None).unwrap();
        area.publish_pull_as(&p, LazyPolicy::OnDemand).unwrap();
        assert_eq!(area.state(&p.id).unwrap().state, PullState::OnDemand);
    }

    /// A pull that loses the race to publish joins the one that won with
    /// its own policy, not a default one.
    #[test]
    fn a_pull_that_loses_the_publish_race_keeps_its_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        area.publish_pull_as(&p, LazyPolicy::OnDemand).unwrap();
        area.set_state(&p.id, PullState::Cancelled, None).unwrap();
        // (the rename of `publish_new` fails: the directory is there)
        area.publish_new(&p, Barrier::default(), LazyPolicy::OnDemand)
            .unwrap();
        assert_eq!(area.state(&p.id).unwrap().state, PullState::OnDemand);
        // (a pull that waits for credentials is opened again, as it was)
        area.set_state(&p.id, PullState::NeedsCredentials, None)
            .unwrap();
        area.publish_pull_as(&p, LazyPolicy::OnDemand).unwrap();
        assert_eq!(area.state(&p.id).unwrap().state, PullState::Queued);
    }

    /// What a pull of each policy does to the pull it finds in each state,
    /// by a table written apart from the code that decides it: one in
    /// progress is kept as it is (the first policy wins), one that waits for
    /// credentials is opened again, one that stopped starts over as the new
    /// pull says.
    #[test]
    fn a_pull_meets_a_pull_in_every_state_as_the_rules_say() {
        use PullState::{Cancelled, NeedsCredentials, OnDemand, Queued, Running, WaitingForSpace};
        let failed = PullState::Failed {
            reason: "x".into(),
            contradicted: false,
        };
        let policies = [
            LazyPolicy::Full,
            LazyPolicy::Progressive,
            LazyPolicy::OnDemand,
        ];
        let table = [
            (Queued, [Queued, Queued, Queued]),
            (Running, [Running, Running, Running]),
            (
                WaitingForSpace,
                [WaitingForSpace, WaitingForSpace, WaitingForSpace],
            ),
            (OnDemand, [OnDemand, OnDemand, OnDemand]),
            (NeedsCredentials, [Queued, Queued, Queued]),
            (failed, [Queued, Queued, OnDemand]),
            (Cancelled, [Queued, Queued, OnDemand]),
        ];
        for (there, after) in table {
            for (policy, expected) in policies.into_iter().zip(after) {
                let tmp = tempfile::tempdir().unwrap();
                let area = Staging::new(tmp.path());
                let p = pull(1, "latest");
                area.publish_pull_as(&p, LazyPolicy::Progressive).unwrap();
                area.set_state(&p.id, there.clone(), None).unwrap();
                area.publish_pull_as(&p, policy).unwrap();
                assert_eq!(
                    area.state(&p.id).unwrap().state,
                    expected,
                    "a {policy} pull meets {there:?}"
                );
            }
        }
        // (and one that is not there is published as its policy says)
        for (policy, expected) in policies.into_iter().zip([Queued, Queued, OnDemand]) {
            let tmp = tempfile::tempdir().unwrap();
            let area = Staging::new(tmp.path());
            let p = pull(1, "latest");
            area.publish_pull_as(&p, policy).unwrap();
            assert_eq!(area.state(&p.id).unwrap().state, expected);
        }
    }

    /// The states a completer takes, and the policy a state means, by a
    /// table written apart from the code.
    #[test]
    fn the_states_a_completer_takes_and_the_policy_they_mean() {
        use PullState::{Cancelled, NeedsCredentials, OnDemand, Queued, Running, WaitingForSpace};
        let failed = PullState::Failed {
            reason: "x".into(),
            contradicted: true,
        };
        for (state, open, policy) in [
            (Queued, true, LazyPolicy::Progressive),
            (Running, true, LazyPolicy::Progressive),
            (WaitingForSpace, true, LazyPolicy::Progressive),
            (NeedsCredentials, false, LazyPolicy::Progressive),
            (OnDemand, false, LazyPolicy::OnDemand),
            (failed, false, LazyPolicy::Progressive),
            (Cancelled, false, LazyPolicy::Progressive),
        ] {
            assert_eq!(state.is_open(), open, "{state:?}");
            assert_eq!(state.policy(), policy, "{state:?}");
        }
    }

    #[test]
    fn cancelled_pulls_pin_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let p = pull(1, "latest");
        area.publish_pull(&p).unwrap();
        assert_eq!(area.pinned_layers().len(), 1);
        area.set_state(&p.id, PullState::Cancelled, None).unwrap();
        assert!(area.pinned_layers().is_empty());
    }

    /// Pulls of one image that join at once keep every name: the names are
    /// read and written under the lock of the pull.
    #[test]
    fn pulls_that_join_at_once_keep_every_name() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        area.publish_pull(&pull(1, "first")).unwrap();
        std::thread::scope(|s| {
            for n in 0..8 {
                let area = area.clone();
                s.spawn(move || area.publish_pull(&pull(1, &format!("t{n}"))).unwrap());
            }
        });
        let tags = area.pull(&pull(1, "x").id).unwrap().unwrap().tags;
        assert_eq!(tags.len(), 9, "{tags:?}");
    }

    /// A pull that joins one whose completion holds the lock of the names
    /// waits for it: the names it adds are those the completion reads, or,
    /// once it removed the pull, the pull is published anew with them.
    #[test]
    fn a_pull_that_joins_a_completion_loses_no_name() {
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let id = area.publish_pull(&pull(1, "first")).unwrap().id;
        let names = area.lock_names(&id).unwrap();
        let joining = {
            let area = area.clone();
            std::thread::spawn(move || area.publish_pull(&pull(1, "second")).unwrap())
        };
        // (asleep in the lock: a thread that never ran would prove nothing)
        assert!(
            velarx_base::testing::wait_lock_waiter(
                &area.image_dir(&id).join("names.lock"),
                std::time::Duration::from_secs(10)
            ),
            "the joining pull never waited for the lock"
        );
        let read = area.pull(&id).unwrap().unwrap();
        assert_eq!(read.tags.len(), 1, "joined under the lock");
        area.remove_pull(&id).unwrap();
        drop(names);
        let published = joining.join().unwrap();
        assert_eq!(published.tags.len(), 1);
        assert_eq!(published.tags[0].tag, "second");
        assert!(area.pull(&id).unwrap().is_some(), "published anew");
        assert!(matches!(
            area.lock_names(&pull(2, "x").id),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        ));
    }

    /// The area is on the file system of the objects, or a pull is refused
    /// by name.
    #[test]
    fn the_area_must_be_on_the_file_system_of_the_store() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let objects = tmp.path().join("objects");
        std::fs::create_dir(&objects).unwrap();
        let area = Staging::new(&tmp.path().join("staging"));
        area.require_store_fs(&objects).unwrap();
        // (another file system, where the machine has one: /dev/shm)
        let shm = std::path::Path::new("/dev/shm");
        if shm
            .metadata()
            .is_ok_and(|m| m.dev() != objects.metadata().unwrap().dev())
        {
            let Ok(other) = tempfile::tempdir_in(shm) else {
                return;
            };
            let err = Staging::new(other.path())
                .require_store_fs(&objects)
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("not on the file system of the store"),
                "{err}"
            );
        }
    }

    #[test]
    fn progress_is_a_percent_of_the_bytes() {
        let p = Progress {
            bytes_done: 62,
            bytes_total: 100,
            ..Progress::default()
        };
        assert_eq!(p.percent(), 62);
        assert_eq!(Progress::default().percent(), 0);
    }
}
