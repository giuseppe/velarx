// SPDX-License-Identifier: Apache-2.0
//! The storage driver: what holds the content of the images of the store and
//! makes the root file system of a container from it.
//!
//! A storage driver owns the whole on-disk layout of image content: how a
//! layer is pulled (stored, deduplicated, made durable), what artifacts it
//! gets, how it is read back as the tar stream of its diff id (push, save),
//! how an image is read without a container (`image_view`, an
//! [`ImageTree`]), how the root file system of a container is described
//! (`roots`: the driver gives its layers as detached mounts, the engine makes
//! the overlay, the monitor attaches it), how the changes of a container's layer are read, and how it is
//! checked,
//! repaired, collected and measured.  The design is in the tracker (the
//! storage driver abstraction).  What every driver must pass is the
//! conformance suite (`conformance`, a feature of this package): a new
//! driver registers itself with a factory (`conformance`).
//!
//! The driver of the engine is `ComposefsDriver` (name
//! `velarx_config::StoreKind::Composefs`: the objects named by their
//! fs-verity digest, a table of contents and a tar-split for each layer, one
//! reproducible EROFS image for each layer made at pull time, and the
//! overlay, the kernel's for root and FUSE for the rest, the monitor makes of
//! them).  A store in another process is reached over `org.velarx.Storage`,
//! the two traits as varlink ([`varlink`]).
//!
//! What stays in the engine (`services::image` and friends), whatever the
//! driver: the registry transport and the fetchers, the manifests and
//! configurations by digest, the database of images, tags and names (and the
//! generic columns of the layers), signatures and policy, pull policy, the
//! annotations of a sealed image, the wire protocols of the store service and of the peers,
//! the sharing policy, and the check of the diff ids a driver reports against
//! the configuration of the image.
//!
//! What a driver can do is said by its [`Capabilities`]; the engine negotiates
//! with them (`negotiate`): an option a driver lacks (images mounted in a
//! container, a user namespace, an unprivileged engine, a size limit, enforced
//! digests, lazy images) is refused up front with what to do, never replaced by
//! another behaviour without a word.  The capabilities do not assume overlay,
//! EROFS or fs-verity at run time: a driver whose verity is checked only at
//! pull (`VerityEnforcement::PullOnly`) is described by them.
//!
//! Two traits hold the groups the engine routes through a driver today:
//! [`LayerStore`] the layers, images, maintenance and availability,
//! [`ContainerRoots`] the writable layer of a container and the mounts made
//! for it.  They are apart because what a container has can be made in
//! another way (a copy, a snapshot) over the same layers.  [`StorageDriver`]
//! is a driver that has both: the engine holds one and hands each caller the
//! part it uses.
//! The writable layer is named by [`Writable`] and answered by
//! [`ContainerRoots::writable_create`], `writable_paths`, `writable_size` and
//! `writable_remove`: the engine builds no path of the upper and work
//! directories itself.  What a container changed in the layer is read by the
//! engine from `ContainerRoots::writable_root`, in the form of the overlay
//! it makes ([`writable`]: `diff`, the tar stream of the layer for `commit`, a
//! build step and the rootfs diff of a checkpoint; `changes`, the list of
//! `container diff`; `apply`, the restore of that rootfs diff;
//! `stopped_view`, the layer over its image for `cp`, `export` and the
//! working directory of a stopped container): whiteouts, opaque
//! directories, metadata only files and redirects (the last two need the
//! image below, an [`ImageTree`]).  [`DiffOptions`] says what to leave out,
//! the id maps and the times.  `upper` is the directory the container's own
//! files are in (the engine writes its `/etc/hosts` there at create, the
//! stats measure its file system): the upper directory of an overlay.  What
//! reads the changes as a directory, the squash of `commit --squash` and of
//! a build, asks [`WritableDiff::directory`]: the upper directory itself.
//! The merged tree is still the bundle's `rootfs` the engine names.
//! The plan is the driver's: `velarx_fuse::plan::RootfsPlan`, one kind per
//! way to make the root file system (`MountFd`), in the
//! bundle file `rootfs.json`; [`ContainerRoots::roots`] answers the layers of
//! the root and of each image mount as detached mounts ([`Lowers`]), and the
//! engine makes the overlay of them: the [`Rootfs`] it hands to the monitor
//! (new at every call: the monitor uses it once).  The engine reads and writes the
//! files of a root through `ContainerRoots::writable_root`, a directory
//! descriptor, not through `WritablePaths::upper`.  The performance rules stay: no driver call
//! per file at run time (`roots` gets layer records without their table
//! of contents, so its cost cannot depend on the number of files), the EROFS of
//! a layer is made once at pull and reused, a pull makes durable with one
//! barrier.
//!
//! The pull is the engine's ([`pull()`]): its [`PullFeed`] is the network (the
//! registry, the peers, the merge of the ranges, the checks), the bytes go to
//! a staging session ([`Incoming`]) that asks the store only whether it has a
//! file, the engine verifies every file and makes the identity and the image
//! of every layer, and the store only takes what it is given
//! ([`LayerStore::put`], [`LayerStore::sync`]); [`feed`] has the flow.
//!
//! What the engine does itself, whatever the driver, is not in the traits: the
//! stream of a layer's diff id (`velarx_graph::objects::open_layer`, the
//! engine's tar-split over [`LayerStore::open_object`]), the owners of the
//! files of the layers, the digest of the merged image of a sealed manifest,
//! the objects of the store service and the scan of the objects for leftovers.
//! What the engine records of a layer is [`LayerArtifact`] (the columns `erofs`
//! and `owners`, which the engine still reads for the digests a start checks).
//! `docs/STORAGE.md` describes the interface.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use velarx_content::layer::dirtar::{self, Change, IdRange, Mtime};
use velarx_content::layer::holes::HoleWrite;
use velarx_db::{ImageRecord, LayerKey, LayerRecord};
use velarx_fuse::plan::RootfsPlan;
use velarx_fuse::view::ImageTree;
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::ImageError;
use zlink::introspect;

mod blocking;
pub mod cpview;
pub mod directory;
pub mod feed;
pub mod imagecopy;
pub mod images;
pub mod negotiate;
pub mod objects;
pub mod prefs;
pub mod unused;
pub mod varlink;
pub mod writable;
pub use blocking::blocking;
pub use cpview::StoppedView;
pub use feed::{
    pull, to_fetch, Check, Checked, ContentFeed, FeedLayer, Identities, ImageBytes, Incoming,
    Inlining, LayerDone, MadeImage, Pull, PullFeed, Pulled, SessionIncoming, Settlement, StoreHeld,
};
pub use imagecopy::TreeSource;
pub use images::NewLayer;
pub use prefs::Prefs;

#[cfg(any(test, feature = "conformance"))]
pub mod forward;

#[cfg(any(test, feature = "conformance"))]
pub mod conformance;

/// What enforces the fs-verity digests of what a container runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum VerityEnforcement {
    /// Checked when the content is stored (at pull), and nothing more is
    /// promised afterwards (best effort).
    PullOnly,
    /// Checked when a file is opened, by the file system server (FUSE).
    OnOpen,
    /// By the kernel (`verity=` of the overlay, on mounts of root).
    Kernel,
}

/// How a container with a user namespace gets the layers owned by its ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum IdmapWay {
    /// The driver hands over one mount whose files carry the ids of the
    /// image, and the monitor puts the container's mapping on the clone it
    /// attaches (`IdmapDone::Mount`): for a driver whose mount of a
    /// container is made in constant time and a chown of it would not be
    /// (a snapshot, a remote clone).  Needs root of the initial user
    /// namespace and a file system that takes idmapped mounts.
    MonitorMount,
    /// The driver idmaps its own mounts (the lowers of an overlay) and
    /// hands over the result (`IdmapDone::Applied`).
    DriverMount,
    /// A file system server translates the ids.
    Translate,
}

/// What a driver does for one purpose of a mount, a container's root or an
/// image mounted in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
pub struct MountCaps {
    /// How user namespaces are supported, in the order the driver prefers.
    /// Empty: a mapping is not supported.
    pub idmap: Prefs<IdmapWay>,
}

/// What a driver can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
pub struct Capabilities {
    /// Containers of an image whose content is partly missing (`--lazy`).
    pub lazy: bool,
    /// Answers content lookups (sha256 of files and chunks), layer indexes
    /// and profiles for the store service, so that peers can be served.
    /// A driver without it serves nothing to peers.
    pub serve_content: bool,
    /// Works for an unprivileged engine.
    pub rootless: bool,
    /// What enforces the fs-verity digests (`PullOnly`: only when the
    /// content is stored), in the order the
    /// driver prefers.
    pub verity: Prefs<VerityEnforcement>,
    /// The most layers (and data-only layers) of one container.
    pub max_layers: Option<usize>,
    /// `WritableOptions::size_limit` is supported.  A driver without it
    /// answers `Unsupported` to a limit that is asked for, and the engine
    /// refuses the request up front.
    pub writable_size_limit: bool,
    /// The root file system of a container.
    pub root: MountCaps,
    /// The images mounted in a container (`--mount type=image`); none: the
    /// driver has no such mount and `negotiate` refuses it up front.
    pub volume: Option<MountCaps>,
    /// The most engines (tenants) the store keeps at once: 1 is a store of
    /// one engine.  Only a store in another process says more than 1.
    pub tenants: usize,
}

/// What the engine records with a layer of what the driver made of it (the
/// columns `layers.erofs` and `layers.owners` today; the stage that gives
/// drivers tables of their own writes them through the driver's transaction).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
pub struct LayerArtifact {
    /// The digest the driver's image of the layer has (composefs: the
    /// fs-verity digest of its EROFS image): the identity of what it made.
    pub image_digest: String,
    /// The owners of the files, `[[uids], [gids]]` as JSON.
    pub owners: String,
}

/// What kind of problem a check found with what a driver made of an image.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, introspect::CustomType,
)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum ProblemKind {
    ArtifactMissing,
    ArtifactUnreadable,
    ArtifactWritable,
    ArtifactIdMismatch,
    ArtifactDiffers,
    ArtifactSealMismatch,
    AnnotationMissing,
    AnnotationMismatch,
    IdentityMissing,
    TocMissing,
    TocDiffers,
    ObjectMissing,
    ObjectDiffers,
}

impl ProblemKind {
    /// The name of the kind: what `system check` reports.
    pub fn as_str(self) -> &'static str {
        match self {
            ProblemKind::ArtifactMissing => "artifact_missing",
            ProblemKind::ArtifactUnreadable => "artifact_unreadable",
            ProblemKind::ArtifactWritable => "artifact_writable",
            ProblemKind::ArtifactIdMismatch => "artifact_id_mismatch",
            ProblemKind::ArtifactDiffers => "artifact_differs",
            ProblemKind::ArtifactSealMismatch => "artifact_seal_mismatch",
            ProblemKind::AnnotationMissing => "annotation_missing",
            ProblemKind::AnnotationMismatch => "annotation_mismatch",
            ProblemKind::IdentityMissing => "identity_missing",
            ProblemKind::TocMissing => "toc_missing",
            ProblemKind::TocDiffers => "toc_differs",
            ProblemKind::ObjectMissing => "object_missing",
            ProblemKind::ObjectDiffers => "object_differs",
        }
    }
}

/// A problem a check found with what a driver made of an image.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Problem {
    pub kind: ProblemKind,
    pub message: String,
    /// The layer it is about, when it is about one.
    pub layer: Option<LayerKey>,
    /// The file it is about, when the driver has one.
    pub path: Option<PathBuf>,
    /// Making the artifacts again mends it (not a manifest that states
    /// another digest).
    pub repair: bool,
}

/// A file the scan of the driver's own files found that nothing accounts
/// for, and that has been unchanged for the grace period.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Leftover {
    pub path: PathBuf,
    /// Why it is one.
    pub why: String,
    /// The scan removed it (a scan that repairs).
    pub repaired: bool,
}

impl Leftover {
    pub fn new(path: PathBuf, why: impl Into<String>) -> Self {
        Self {
            path,
            why: why.into(),
            repaired: false,
        }
    }
}

/// What a scan of the driver's own files found.
#[derive(Debug, Clone, Default)]
pub struct Leftovers {
    /// Temporary files, with why each is one.
    pub stray: Vec<Leftover>,
    /// Content files no row of the database names.
    pub orphans: Vec<Leftover>,
    /// The files the rows name whose content is gone, with where it was.
    pub gone: Vec<(String, PathBuf)>,
}

/// What is wrong with a file of the driver's, as `system check` reports it.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct FileFinding {
    /// The kind of the report.
    pub kind: String,
    pub message: String,
    pub path: PathBuf,
    /// Enabling fs-verity on it mends it (`LayerStore::enable_verity`).
    pub mendable: bool,
}

/// What the check of one file found.
#[derive(Debug, Clone, Default, Serialize, Deserialize, introspect::CustomType)]
pub struct FileCheck {
    pub findings: Vec<FileFinding>,
    /// The file is not there.
    pub missing: bool,
    /// The deadline came before the file was read: it has no verdict.
    pub unread: bool,
}

/// What the check of files found, [`LayerStore::check_files`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, introspect::Type)]
pub struct FilesChecked {
    /// One for each file asked, in order.
    pub files: Vec<FileCheck>,
    /// The bytes read to judge them.
    pub bytes_read: u64,
}

/// Why a file did not get fs-verity (`LayerStore::enable_verity`).
#[derive(Debug, Clone)]
pub enum Unenabled {
    /// It cannot have it here: the message says why.
    Cannot(String),
    /// It has it now, and the kernel's digest is not its name: the message
    /// is the finding.
    Damaged(String),
}

/// What [`LayerStore::sync`] answers: the store a driver keeps the layers in
/// when it is another process's, and the generation of the engine in it, how
/// many syncs made layers of the engine durable.  The engine records both
/// with the rows that name the layers, so that it finds out when the store
/// went back.  A driver of this process keeps no count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Synced {
    pub store: Option<String>,
    pub generation: Option<u64>,
}

/// What a collection keeps: the driver removes the rest of what it holds,
/// except the writable layers of the containers, which it never removes.
#[derive(Debug, Clone, Default, Serialize, Deserialize, introspect::CustomType)]
pub struct Keep {
    /// The layers the store has (those of the images, and so of the live
    /// containers, which are made of images: a layer in use is always named
    /// here).
    pub layers: Vec<LayerKey>,
    /// The images the store has, by id.
    pub images: Vec<String>,
    /// The pulls in progress, by id: whatever the driver holds for them (a
    /// staging area, a startup profile) is kept until they end.
    pub pulls: Vec<String>,
}

/// The answer of [`LayerStore::lock_unused_layers`]: the layers a mount or
/// a server uses, and the hold on the others.
#[derive(Default)]
pub struct UnusedLayers {
    /// The layers something uses (an image mounted by a kernel that holds its
    /// lock, a FUSE file system that serves it): the collection keeps them and
    /// their files.  A use the driver cannot see (a kernel mount that holds
    /// no lock) is not in it.
    pub in_use: HashSet<LayerKey>,
    /// What keeps the other layers from being taken while they are removed:
    /// one lease, a descriptor that holds a lock, for each of them.  Closed
    /// when the collection is done with them.
    pub hold: Vec<std::os::fd::OwnedFd>,
}

/// What a collection of a driver removed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, introspect::Type)]
pub struct Collected {
    pub bytes_freed: u64,
    pub errors: Vec<String>,
}

/// What the driver holds on the disk: (files, bytes) of each kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// The content of the layers, each file once.
    pub files: (u64, u64),
    /// What the driver makes of the content (the images of the layers).
    pub artifacts: (u64, u64),
}

/// The most layers a mount of the driver takes for an image of a pull, and
/// why (`Capabilities::max_image_layers`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, introspect::CustomType)]
pub struct Mountable {
    pub limit: usize,
    /// The most layers of one mount, the data-only layers included.
    pub overlay: usize,
    /// The stores whose objects are data-only layers.
    pub stores: usize,
    pub lazy: bool,
}

/// What a sweep of the files of the driver removed ([`LayerStore::sweep`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize, introspect::Type)]
pub struct Swept {
    /// The files removed that no key named (a dry run: that would be).
    pub files: u64,
    pub bytes_freed: u64,
    pub errors: Vec<String>,
}

/// Who put the container's id mapping on a mount: what the engine reads in
/// the answer to know whether the files show the ids of the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum IdmapDone {
    /// No mapping was asked (the container has no user namespace of its own).
    None,
    /// The driver delivers the container's ids itself (the copy was made
    /// with them, a file system server translates them, its lowers are
    /// idmapped): the monitor puts nothing on the mount.
    Applied,
    /// The mount carries the ids of the image, and the monitor puts the
    /// mapping on the clone it attaches (`MountFd { idmap: true }`).  Only
    /// asked for when `MountRequest::idmap_mount` is true.
    Mount,
}

pub use velarx_fuse::plan::VerityDone;

/// Whether the SELinux label that was asked for is on the mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum LabelDone {
    /// The driver did nothing about the label (or none was asked): the engine
    /// labels the files of the root through `ContainerRoots::writable_root`
    /// when one was asked.
    None,
    /// The mount carries the label as its `context=`.
    MountContext,
    /// The driver labelled the files itself.
    Files,
}

/// What a mount is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The root file system of the container.
    Root,
    /// The image mounted in the container as the `index`-th `--mount
    /// type=image` (counted from 0 in the order of the container's mounts).
    Volume { index: u32 },
}

/// Whether the digests of what is mounted are enforced.
#[derive(Debug, Clone, Copy)]
pub enum VerityAsk<'a> {
    Off,
    /// `--security-opt verity=enforce`, `[storage] fsverity_require` or
    /// `composefs_digests = "require"`.  `accepted` is, for each layer of the
    /// request in order, the fs-verity digests the engine accepts of its
    /// EROFS image (the manifest's, checked): what a driver that measures
    /// compares its images with.
    /// A driver that measures an image none of its digests accept refuses
    /// the mount with the layer said ([`DriverError::unaccepted`]); the
    /// engine says the links of the chain of trust from the answer.
    Enforce {
        accepted: &'a [Vec<String>],
    },
}

impl VerityAsk<'_> {
    pub fn enforced(&self) -> bool {
        matches!(self, VerityAsk::Enforce { .. })
    }
}

/// One mount of a container, its root file system or an image mounted in it:
/// the same fields for both.
#[derive(Clone)]
pub struct MountRequest<'a> {
    /// The container the mount belongs to: every mount does, a root is its
    /// writable layer and a volume is removed with it.
    pub container: &'a Writable,
    pub purpose: Purpose,
    pub image: &'a ImageRecord,
    /// The layers of the image, without their tables of contents.
    pub layers: &'a [LayerRecord],
    /// The user namespace of the container, if it has one of its own (none:
    /// the container runs with the ids of the engine, and nothing is mapped).
    pub mapping: Option<&'a velarx_fuse::IdTranslate>,
    /// How the owners of the files of the image are shown by a driver that
    /// serves the files itself (a FUSE file system): the mapping of the
    /// container's user namespace when it has one, else the identity of the
    /// ids the engine has.  A driver that mounts with the kernel (`mapping`)
    /// does not read it.
    pub translate: Option<&'a velarx_fuse::IdTranslate>,
    /// The monitor can put the mapping on the mount (the engine is root of
    /// the initial user namespace) and there is a mapping: the driver may
    /// answer `IdmapDone::Mount`.  False otherwise, and then it never does.
    pub idmap_mount: bool,
    /// The SELinux context of the mount of the container (`context=`).
    pub label: Option<&'a str>,
    pub verity: VerityAsk<'a>,
    /// The root of a container whose changes are thrown away (`--rm`): its
    /// upper is not synced.  Never set for a volume.
    pub volatile: bool,
}

/// What the descriptors and plans of a container are asked of at a start.
pub struct MountsRequest<'a> {
    /// The root file system (none: a container of a directory the user gave,
    /// `--rootfs`, which has no image root; its image mounts are asked all the
    /// same).
    pub root: Option<MountRequest<'a>>,
    /// The image mounts, in the order of their index.
    pub volumes: Vec<MountRequest<'a>>,
}

/// What the engine makes of the answer of [`ContainerRoots::roots`]: the root
/// file system when it was asked, and the volumes in the order they were
/// asked.
#[derive(Debug, Default)]
pub struct Mounts {
    pub root: Option<Rootfs>,
    pub volumes: Vec<Rootfs>,
}

/// One directory of the stack of an overlay: the directory `sub` (empty: the
/// root) of the detached mount `mount`.  Lowers of one driver may share a
/// mount (the directories of one FUSE file system).
#[derive(Debug, Clone)]
pub struct Lower {
    pub mount: Arc<std::os::fd::OwnedFd>,
    pub sub: String,
    /// The owners of the files it shows are the ids of the container: the
    /// mount is idmapped, or its server translates them.
    pub mapped: bool,
}

/// What serves a mount that a process serves (FUSE).
#[derive(Debug)]
pub enum Server {
    /// A process: its pidfd.
    Process(std::os::fd::OwnedFd),
    /// Nothing yet: the mount is made, and the engine has it served before it
    /// uses it (the monitor of the container, or
    /// [`Lowers::serve_alone`]).  Never in a [`Rootfs`].
    Waiting(Box<velarx_wire::fsserve::FsJob>),
    /// The monitor of the container, which the engine asked to serve it.
    Monitor,
}

impl Server {
    /// The pidfd of the process that serves; none when nothing does yet.
    pub fn pidfd(&self) -> Option<&std::os::fd::OwnedFd> {
        match self {
            Server::Process(fd) => Some(fd),
            Server::Waiting(_) | Server::Monitor => None,
        }
    }

    /// [`Server::pidfd`], taken.
    pub fn into_pidfd(self) -> Option<std::os::fd::OwnedFd> {
        match self {
            Server::Process(fd) => Some(fd),
            Server::Waiting(_) | Server::Monitor => None,
        }
    }
}

/// What the engine makes the overlay of a root file system or of an image
/// mount from ([`Root::Lowers`]).  The driver mounts nothing but what it
/// stores, and gives it as detached mounts; the engine adds the writable
/// layer, the label and the options.
#[derive(Debug)]
pub struct Lowers {
    /// The layers of the image, the top one first.
    pub lowers: Vec<Lower>,
    /// The data-only layers, in the order the overlay looks for a file in
    /// them.
    pub datas: Vec<Lower>,
    /// The `verity` option of the overlay: off, on or require.
    pub verity: String,
    /// Which layers' stubs the overlay follows into the data-only layers.
    pub stubs: velarx_fuse::erofs_tree::Stubs,
    /// For enforced digests: the fs-verity digest the driver measured on the
    /// image of each layer, the lowest first.  None when none are enforced.
    pub measured: Option<Vec<String>>,
    /// What serves the mounts, if a process does.
    pub server: Option<Server>,
    /// A descriptor that keeps the images of the layers locked while it is
    /// open (the kernel's mounts do not hold their locks).
    pub lease: Option<std::os::fd::OwnedFd>,
}

impl Lowers {
    /// Have a mount that nothing serves yet served by a process of its own
    /// (`velarx-monitor --fs-server`): for a mount that no monitor of a
    /// container serves.  The error is that of the driver `driver`.
    pub fn serve_alone(&mut self, driver: &str) -> DriverResult<()> {
        self.server = match self.server.take() {
            Some(Server::Waiting(job)) => {
                let failure = job.failure.clone();
                let pidfd = velarx_wire::fsserve::start_alone(*job)
                    .map_err(|e| DriverError::storage(driver, format!("{failure}: {e}")))?;
                Some(Server::Process(pidfd))
            }
            served => served,
        };
        Ok(())
    }
}

/// What the driver answers for a root file system or an image mount.
#[derive(Debug)]
pub enum Root {
    /// The layers, for the engine to stack.
    Lowers(Lowers),
    /// The mount, ready (a driver that keeps a directory of its own for the
    /// container and makes no overlay).
    Tree(Rootfs),
}

/// What [`ContainerRoots::roots`] answers: the root file system when it was
/// asked, and the volumes in the order they were asked.
#[derive(Debug, Default)]
pub struct Roots {
    pub root: Option<Root>,
    pub volumes: Vec<Root>,
}

/// What a mount is going to be, as the driver says it when it makes what it
/// keeps for the container ([`ContainerRoots::writable_create`],
/// [`ContainerRoots::image_volume_create`]): the engine writes the plan of the
/// bundle from it, with no descriptor made.  The driver answers the same plan
/// at every start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub plan: RootfsPlan,
    pub idmap: IdmapDone,
    pub label: LabelDone,
}

impl Planned {
    /// The mount that is the overlay of [`Lowers`] (`mapped`: their ids are
    /// the container's; `labelled`: it has the label as its `context=`).
    pub fn overlay(mapped: bool, labelled: bool) -> Self {
        Self {
            plan: RootfsPlan::MountFd(velarx_fuse::plan::MountFd {
                fd_index: 0,
                idmap: false,
                server: false,
                served: false,
                lease: false,
            }),
            idmap: if mapped {
                IdmapDone::Applied
            } else {
                IdmapDone::None
            },
            label: if labelled {
                LabelDone::MountContext
            } else {
                LabelDone::None
            },
        }
    }
}

/// What a mount is made as: the plan the monitor executes, and the
/// descriptor it names, if it names one.
///
/// `fd` is `Some` exactly when the plan is [`RootfsPlan::MountFd`]: the
/// detached mount, which the engine hands to the monitor at the spawn
/// (`SpawnOptions::rootfs_fds`).  A monitor uses its descriptor once, so the
/// engine asks the driver again at **every** start, restart of the engine and
/// restore ([`ContainerRoots::roots`]), and never keeps a descriptor: each
/// call gives a new one (a plan with no descriptor, `None`, is the same plan
/// every time).
///
/// The descriptor is a **new** mount for each answer: whoever makes it closes
/// every copy of it it holds after it has handed it over, and never hands the
/// same mount twice.  The monitor attaches a clone of it, and a mount the
/// engine kept would pin the superblock (and the server of a FUSE one) after
/// the container has stopped.
#[derive(Debug)]
pub struct Rootfs {
    pub plan: RootfsPlan,
    pub fd: Option<std::os::fd::OwnedFd>,
    /// Who put the container's id mapping on it.
    pub idmap: IdmapDone,
    /// Whether the label that was asked is on it.
    pub label: LabelDone,
    /// What enforces the digests of what is mounted.  Not
    /// [`VerityDone::None`] exactly for a [`RootfsPlan::MountFd`] when the
    /// request was [`VerityAsk::Enforce`] (the engine refuses a mount that
    /// carries none then; the other kinds of plan are measured by the
    /// monitor).
    pub verity: VerityDone,
    /// With `verity` not `None`: the fs-verity digest the driver measured on
    /// the EROFS image of each layer of the request, in the order of the
    /// layers, each one of the digests the request accepted for it.  The
    /// engine checks that, and says the links of the chain of trust from it.
    pub measured: Vec<String>,
    /// What serves the mount, if a process does.  The engine refuses an
    /// answer that has one until it can place the process with the monitor.
    pub server: Option<Server>,
    /// A descriptor that keeps the images of the layers locked while it is
    /// open, for a mount the kernel makes from them (it does not hold the
    /// locks itself); the engine passes it to the monitor after the mount's
    /// descriptor and its server's pidfd.
    pub lease: Option<std::os::fd::OwnedFd>,
}

impl Rootfs {
    /// The mount without its descriptor.
    pub fn planned(&self) -> Planned {
        Planned {
            plan: self.plan.clone(),
            idmap: self.idmap,
            label: self.label,
        }
    }
}

impl From<RootfsPlan> for Rootfs {
    /// A plan that names no descriptor (`Directory`), and no
    /// mapping or label done.
    fn from(plan: RootfsPlan) -> Self {
        Self {
            plan,
            fd: None,
            idmap: IdmapDone::None,
            label: LabelDone::None,
            verity: VerityDone::None,
            measured: Vec::new(),
            server: None,
            lease: None,
        }
    }
}

/// The writable layer of one container: what the driver is asked to make,
/// find, measure and remove.  It names the container and its bundle; where
/// the layer is, and what it is made of, is the driver's to say
/// ([`ContainerRoots::writable_paths`]): the engine never builds those paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writable {
    id: String,
    bundle: PathBuf,
    for_caller: bool,
}

impl Writable {
    /// The writable layer of the container `id`, whose bundle is `bundle`.
    pub fn new(id: impl Into<String>, bundle: impl Into<PathBuf>) -> Self {
        Self {
            id: id.into(),
            bundle: bundle.into(),
            for_caller: false,
        }
    }

    /// The stand-in of a mount made for a caller of the engine, outside any
    /// container (`ImageMount`): `bundle` is where its server logs.  The
    /// mount is not tied to a monitor, so a driver serves its layers with a
    /// process that lives as long as the mount, never with the kernel's
    /// mounts that only a lease keeps in place.
    pub fn for_caller(id: impl Into<String>, bundle: impl Into<PathBuf>) -> Self {
        Self {
            for_caller: true,
            ..Self::new(id, bundle)
        }
    }

    /// Whether this is [`Writable::for_caller`].
    pub fn is_for_caller(&self) -> bool {
        self.for_caller
    }

    /// The id of the container.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The bundle of the container.
    pub fn bundle(&self) -> &Path {
        &self.bundle
    }
}

/// Where the writable layer of a container is, as the driver lays it out
/// (for the monitor's mount, the files the engine writes into the container
/// at create, and the file system the stats measure).  The paths are those of
/// the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct WritablePaths {
    /// The directory the container's own files are in: the files the
    /// container wrote (the upper directory of an overlay).
    pub upper: PathBuf,
    /// The scratch directory of the mount (the work directory of an
    /// overlay); none for a driver whose layer needs no mount.
    pub work: Option<PathBuf>,
    /// Where the merged root file system is mounted.
    pub merged: PathBuf,
}

/// What a writable layer is made with (`CreateReadWrite`'s `StorageOpt` of
/// containers/storage).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
pub struct WritableOptions {
    /// The most bytes the layer may hold (`--storage-opt size=`; the
    /// quota itself is a driver's own mechanism).  A driver that has none
    /// refuses a limit that is asked for: an explicit request is never
    /// silently weakened.  None: no limit (all the engine asks today).
    pub size_limit: Option<u64>,
}

/// How the changes of a writable layer are read ([`writable`]): what
/// `commit`, `diff`, a build step and a checkpoint ask.
#[derive(Debug, Clone, Default)]
pub struct DiffOptions {
    /// Paths (`/etc/hosts`, the mount points of a RUN) that are not
    /// changes.
    pub exclude: Vec<String>,
    /// The mappings of the user namespace of the container: the files get
    /// the ids the container sees (and `apply` does the opposite).  Empty:
    /// the ids are used as they are.
    pub uid_map: Vec<IdRange>,
    pub gid_map: Vec<IdRange>,
    /// The times of the files of the layer.
    pub mtime: Mtime,
    /// When the layer has an entry for the root (`./`).
    pub root: dirtar::Root,
}

impl From<&dirtar::Options> for DiffOptions {
    /// The options of a walk, but the image below.
    fn from(o: &dirtar::Options) -> Self {
        Self {
            exclude: o.exclude.clone(),
            uid_map: o.uid_map.clone(),
            gid_map: o.gid_map.clone(),
            mtime: o.mtime,
            root: o.root,
        }
    }
}

impl DiffOptions {
    /// The maps of the user namespace, as the extraction of a layer takes
    /// them (`apply`, the squash of a driver without an overlay upper).
    pub fn id_maps(&self) -> velarx_wire::cp::IdMaps {
        let ranges = |r: &[IdRange]| r.iter().map(|r| (r.container, r.host, r.size)).collect();
        velarx_wire::cp::IdMaps {
            uids: ranges(&self.uid_map),
            gids: ranges(&self.gid_map),
            capabilities: false,
        }
    }

    /// The owner of what an extraction makes where the archive's owner is
    /// not mapped: the root of the container as the host sees it.
    pub fn root_owner(&self) -> (u32, u32) {
        self.id_maps().to_host(0, 0).unwrap_or((0, 0))
    }

    /// The options of a walk of a directory, with the image below it when the
    /// overlay needs it.
    pub fn walk(&self, lower: Option<Arc<dirtar::Lower>>) -> dirtar::Options {
        dirtar::Options {
            lower,
            exclude: self.exclude.clone(),
            uid_map: self.uid_map.clone(),
            gid_map: self.gid_map.clone(),
            mtime: self.mtime,
            root: self.root,
            ..Default::default()
        }
    }
}

/// The changes of the writable layer of a container, as the engine asks for
/// them: the store that has the layer, the layer, and the image below it
/// (what tells a metadata only file or a redirect).  The options of a walk
/// are given by each call (a build step adds its mount points, a build its
/// times).
#[derive(Clone)]
pub struct WritableDiff {
    driver: Arc<dyn StorageDriver>,
    writable: Writable,
    lower: Option<Arc<dyn ImageTree>>,
}

impl WritableDiff {
    pub fn new(
        driver: Arc<dyn StorageDriver>,
        writable: Writable,
        lower: Option<Arc<dyn ImageTree>>,
    ) -> Self {
        Self {
            driver,
            writable,
            lower,
        }
    }

    /// The changes as the tar stream of a layer ([`writable::diff`]).
    pub fn write(&self, walk: &dirtar::Options, out: &mut dyn HoleWrite) -> std::io::Result<()> {
        writable::diff(
            &self.driver,
            &self.writable,
            self.lower.clone(),
            &walk.into(),
            out,
        )
        .map_err(DriverError::into_io)
    }

    /// The list of the changes, sorted by path ([`writable::changes`]).
    pub fn changes(&self, walk: &dirtar::Options) -> std::io::Result<Vec<(String, Change)>> {
        writable::changes(
            &self.driver,
            &self.writable,
            self.lower.clone(),
            &walk.into(),
        )
        .map_err(DriverError::into_io)
    }

    /// Write the layer `tar` into the writable layer ([`writable::apply`]).
    pub fn apply(&self, walk: &dirtar::Options, tar: &mut dyn Read) -> std::io::Result<()> {
        writable::apply(&*self.driver, &self.writable, &walk.into(), tar)
            .map_err(DriverError::into_io)
    }

    /// The changes as a directory in the overlay's form (whiteouts, opaque
    /// directories), for what reads them as a directory itself: `commit
    /// --squash` and the squash of a build (`squash::Upper`, `squash::merge`):
    /// the upper directory of the overlay.
    pub fn directory(&self, walk: &dirtar::Options) -> std::io::Result<ChangesDir> {
        let upper = self
            .driver
            .writable_paths(&self.writable)
            .map_err(DriverError::into_io)?
            .upper;
        let lower = self.lower.clone().map(|tree| {
            Arc::new(dirtar::Lower {
                tree,
                objects: Arc::new(DriverObjects::new(self.driver.clone())),
            })
        });
        let mut o = walk.clone();
        o.lower = lower;
        Ok(ChangesDir {
            path: upper,
            walk: o,
        })
    }
}

/// A directory of the changes of a writable layer in the overlay's form, and
/// the options to walk it.
pub struct ChangesDir {
    pub path: PathBuf,
    pub walk: dirtar::Options,
}

/// What mends an artifact that is missing or wrong, a volume that is gone or a
/// layer the store does not have: the words of the message end with it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, introspect::CustomType,
)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum Remedy {
    /// The image is pulled again.
    PullAgain,
    /// `velarx system check --repair` makes the artifacts again from what the
    /// driver keeps.
    Repair,
    /// The container is removed and created again: what it wrote in its
    /// writable layer is lost with it.
    RecreateContainer,
}

impl Remedy {
    /// The words a message ends with; `many`: it is about several artifacts.
    pub fn text(self, many: bool) -> &'static str {
        match (self, many) {
            (Remedy::PullAgain, _) => "pull the image again",
            (Remedy::Repair, false) => "`velarx system check --repair` makes it again",
            (Remedy::Repair, true) => "`velarx system check --repair` makes them again",
            (Remedy::RecreateContainer, _) => {
                "remove the container and create it again (what it wrote is lost with it)"
            }
        }
    }
}

/// Why a driver failed.  The message is what the user reads (it carries the
/// remedy where there is one); the kind is what the engine matches on.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct DriverError {
    pub driver: String,
    pub kind: DriverErrorKind,
    /// The layer it is about.
    pub layer: Option<String>,
    /// The image of a layer of an enforced mount is none of the digests the
    /// start accepts: the link of the chain of trust that broke.
    pub unaccepted: Option<Box<Unaccepted>>,
    message: String,
}

/// The EROFS image of a layer of a mount whose digests are enforced is none
/// of those accepted for it ([`VerityAsk::Enforce`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unaccepted {
    pub purpose: Purpose,
    /// The layer, counted from 1, the lowest.
    pub layer: usize,
    /// The fs-verity digest it has (none: it could not be opened, or has
    /// none).
    pub found: Option<String>,
}

/// The kinds of error of a driver.  `Contradicted`, `DigestEnforced` and
/// `Refused` are verdicts of the engine.
#[derive(Debug)]
pub enum DriverErrorKind {
    /// An artifact is not there or not recorded; `remedy` mends it.
    Missing { remedy: Remedy },
    /// An artifact is not the one recorded or cannot be read; `remedy`
    /// mends it.
    Corrupt { remedy: Remedy },
    /// The driver cannot do what was asked (a capability it lacks).
    Unsupported,
    /// What was made again is not what the pull recorded.
    Contradicted,
    /// The digests of the artifacts are enforced and cannot be.
    DigestEnforced,
    /// Something the driver was asked for is not there (a pull).
    NotFound,
    /// The call conflicts with one in progress (two creations of one
    /// container's root, a collection while another engine process commits):
    /// it is made again later.
    Busy,
    /// An operation of the file system failed.
    Io(std::io::Error),
    /// The engine's own verdict (a check it handed to the driver), passed
    /// through unchanged.
    Refused(Box<ImageError>),
    /// A call before the engine named its tenant (a bug of the client).
    Unclaimed,
    /// The store is another engine's: the tenant belongs to another user, or
    /// the store keeps no more tenants.
    Claimed,
    /// Anything else the driver could not do.
    Storage,
}

impl DriverError {
    fn new(driver: &str, kind: DriverErrorKind, layer: Option<&LayerKey>, message: String) -> Self {
        Self {
            driver: driver.to_owned(),
            kind,
            layer: layer.map(ToString::to_string),
            unaccepted: None,
            message,
        }
    }

    /// The same error, about the layer whose image an enforced mount does not
    /// accept.
    pub fn with_unaccepted(self, unaccepted: Unaccepted) -> Self {
        Self {
            unaccepted: Some(Box::new(unaccepted)),
            ..self
        }
    }

    /// An artifact that is not there, with its remedy at the end of the
    /// message.
    pub fn missing(
        driver: &str,
        layer: Option<&LayerKey>,
        what: impl std::fmt::Display,
        remedy: Remedy,
    ) -> Self {
        Self::new(
            driver,
            DriverErrorKind::Missing { remedy },
            layer,
            format!("{what}: {}", remedy.text(false)),
        )
    }

    /// Artifacts that cannot be read or are not the recorded ones.
    pub fn corrupt(driver: &str, what: impl std::fmt::Display, remedy: Remedy) -> Self {
        Self::new(
            driver,
            DriverErrorKind::Corrupt { remedy },
            None,
            format!("{what}: {}", remedy.text(true)),
        )
    }

    pub fn storage(driver: &str, message: impl Into<String>) -> Self {
        Self::new(driver, DriverErrorKind::Storage, None, message.into())
    }

    pub fn of(driver: &str, kind: DriverErrorKind, message: impl Into<String>) -> Self {
        Self::new(driver, kind, None, message.into())
    }

    pub fn io(driver: &str, e: std::io::Error) -> Self {
        let message = e.to_string();
        Self::new(driver, DriverErrorKind::Io(e), None, message)
    }

    /// The engine's verdict, which came back through the driver.
    pub fn refused(driver: &str, e: ImageError) -> Self {
        let message = e.to_string();
        Self::new(driver, DriverErrorKind::Refused(Box::new(e)), None, message)
    }

    /// The text the user reads.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The remedy the message ends with, if it has one.
    pub fn remedy(&self) -> Option<Remedy> {
        match self.kind {
            DriverErrorKind::Missing { remedy } | DriverErrorKind::Corrupt { remedy } => {
                Some(remedy)
            }
            _ => None,
        }
    }

    /// As the I/O error it is (or wraps), for the callers of streams.
    pub fn into_io(self) -> std::io::Error {
        match self.kind {
            DriverErrorKind::Io(e) => e,
            _ => std::io::Error::other(self.message),
        }
    }
}

impl From<DriverError> for ImageError {
    fn from(e: DriverError) -> Self {
        match e.kind {
            DriverErrorKind::Missing { .. }
            | DriverErrorKind::Corrupt { .. }
            | DriverErrorKind::Unsupported
            | DriverErrorKind::Busy
            | DriverErrorKind::Unclaimed
            | DriverErrorKind::Claimed
            | DriverErrorKind::Storage => ImageError::Storage(e.message),
            DriverErrorKind::Contradicted => ImageError::Contradicted(e.message),
            DriverErrorKind::DigestEnforced => ImageError::ComposefsDigest(e.message),
            DriverErrorKind::NotFound => ImageError::NotFound(e.message),
            DriverErrorKind::Io(e) => ImageError::Io(e),
            DriverErrorKind::Refused(e) => *e,
        }
    }
}

/// The result of a driver call.
pub type DriverResult<T> = Result<T, DriverError>;

/// The objects a driver holds, as what reads a layer back from its table of
/// contents takes them ([`velarx_storage::ObjectOpener`]): every read goes
/// through the driver ([`LayerStore::open_object`]), never to a path of
/// the engine's own store.
#[derive(Clone)]
pub struct DriverObjects {
    driver: Arc<dyn LayerStore>,
}

impl DriverObjects {
    pub fn new(driver: Arc<dyn LayerStore>) -> Self {
        Self { driver }
    }
}

impl velarx_storage::ObjectOpener for DriverObjects {
    fn object_file(&self, key: &str, size: u64) -> std::io::Result<std::fs::File> {
        self.driver.open_object(key, size).map_err(|e| {
            let kind = match e.kind {
                DriverErrorKind::Missing { .. } | DriverErrorKind::NotFound => {
                    std::io::ErrorKind::NotFound
                }
                DriverErrorKind::Corrupt { .. } => std::io::ErrorKind::InvalidData,
                _ => return e.into_io(),
            };
            std::io::Error::new(kind, e.message().to_string())
        })
    }
}

/// A layer the engine asks the driver about (`LayerStore::has_layers`):
/// the key the driver stores it under, the diff id its image's
/// configuration states for it, and its chain id.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, introspect::CustomType)]
pub struct LayerRef {
    pub key: LayerKey,
    pub diff_id: Digest,
    /// The OCI ChainID of the layer as the top of its stack, computed by the
    /// engine from the diff ids of the image (`velarx_types::chain_ids`);
    /// composefs keys layers on their content and ignores it.
    pub chain_id: Digest,
}

/// A layer of a lazy pull whose files the completion staged, for
/// [`LayerStore::verify_staged`].
#[derive(Debug)]
pub struct StagedLayer {
    pub key: LayerKey,
    /// The files to name in the store (fs-verity digests) that are asked of
    /// the staging of this layer: a content is staged once, in one layer
    pub wanted: Vec<String>,
    /// The EROFS image the pull made for the layer while it was staged is
    /// to be named in the store too: the digest the pull recorded for it
    pub image: Option<String>,
}

/// The files of [`StagedLayer`]s, verified ([`LayerStore::verify_staged`]).
pub use velarx_content::pull::commit::Verified as StagedVerified;

/// A file of the staging of a layer that the commit did not name.
#[derive(Debug)]
pub struct StagedRefusal {
    /// The index of the layer in the call
    pub at: usize,
    /// The file's fs-verity digest
    pub key: String,
    pub why: velarx_content::pull::commit::Refusal,
}

/// What [`LayerStore::commit_staged`] named.
#[derive(Debug)]
pub struct StagedCommit {
    /// The objects of the store the files are now, each once
    pub objects: Vec<velarx_storage::Object>,
    /// What became of the staged image of each layer that had one
    pub images: Vec<velarx_content::pull::commit::ImageStep>,
    pub refused: Vec<StagedRefusal>,
}

/// The refusal of the calls of the lazy pull by a driver that has none.
fn not_lazy(driver: &str) -> DriverError {
    DriverError::of(
        driver,
        DriverErrorKind::Unsupported,
        "the driver has no lazy layers",
    )
}

/// The layer part of a storage driver: pull, the layers it keeps, reading
/// them back, checks and collection.  See the module documentation.
///
/// The methods that work on files are `async` where they cross onto the
/// blocking pool (they take it themselves, as the code they replace did);
/// the others are plain calls.
#[async_trait]
pub trait LayerStore: Send + Sync + 'static {
    /// The name of the driver: the `kind` of its `[[store]]`.
    fn name(&self) -> &str;

    /// The name `info` and `inspect` report as the graph driver in the
    /// surfaces of podman and Docker, which tools key on: the name of the
    /// driver in podman's terms (`overlay` for composefs, which in podman is
    /// an option of the overlay driver).
    fn graph_name(&self) -> &str;

    fn capabilities(&self) -> &Capabilities;

    /// What the driver reports of itself, as (name, value) pairs.
    fn status(&self) -> DriverResult<Vec<(String, String)>>;

    // layers

    /// Take the layers of a pull the engine verified and made the images of:
    /// every file of `put`, a directory (open for reading) laid out like the
    /// objects of a store, is linked by its name into the store (the engine linked each there by
    /// the descriptor it measured, and hands no other directory to a
    /// fetcher), and the image of each of `layers` is written.  The names
    /// and the images are durable after [`LayerStore::sync`], not before.
    /// The same files and layers put again are no harm.  Called on a thread
    /// that may block.
    fn put(&self, put: BorrowedFd<'_>, layers: &[NewLayer]) -> DriverResult<()>;

    /// Make durable what `put` took, with one barrier: the engine writes
    /// what it keeps beside it (the tables of contents and the tar-splits)
    /// before, and the rows after.  Says which store it made it durable in,
    /// and how far, when the store keeps count ([`Synced`]).  Called on a
    /// thread that may block.
    fn sync(&self) -> DriverResult<Synced>;

    /// Whether the store has the object `key` whole as a file of its own,
    /// `size` bytes long (and with fs-verity where it keeps it): a file a
    /// pull does not fetch.  One call for one file, made for each file of a
    /// pull.
    fn holds_object(&self, key: &str, size: u64) -> DriverResult<bool>;

    /// Which of `layers` the driver has: one answer for each layer asked,
    /// in the order asked (`result[i]` is about `layers[i]`, and the lengths
    /// are equal), true for a layer that is **committed and complete** (what
    /// a pull put and the engine recorded, or a lazy layer's
    /// completion).  The driver answers the same for equal keys (and diff
    /// ids).  This is the layer-level "already
    /// stored" question of a pull, answered by the driver and not by the
    /// engine's look at the store: the engine fetches nothing at all of a
    /// layer the driver has (not even its table of contents).
    ///
    /// A layer that is only staged (its pull is not committed: an interrupted
    /// or lazy one), unknown, committed with another diff id than the one
    /// asked (a key is the layer of one content: a layer is the one asked
    /// only when it was proven against that diff id), or committed without
    /// what the engine needs to read it back later (its tar-split: a layer
    /// that push and archives cannot rebuild is pulled again) is not
    /// reported, nor is a layer only a read-only image store has (the images
    /// of this store refer to its layers, whose files it keeps).  A layer in
    /// doubt is fetched again (the pull repairs the store), never reported.
    ///
    /// The answer is one call for a whole pull (the layers of an image,
    /// every one once), with no work of its own for a layer: the drivers of
    /// the engine's files answer from their records, not from the bytes (the
    /// bytes are what `check` reads).  A per-layer artifact that can be made
    /// again from what the layer keeps (the EROFS image of a composefs layer,
    /// from its table of contents) is not looked at either, so a lost one does
    /// not show here by itself: it is made again by `repair` (`system check
    /// --repair`).  A create or an image mount that finds one lost marks the
    /// layer incomplete (the engine clears its tar-split), and then the layer
    /// is not reported: the next pull fetches it again and makes the artifact
    /// (the objects the store has are not downloaded again).  The engine still checks that the layers it is told of
    /// have the index it records an image from, whatever the driver says.
    async fn has_layers(&self, layers: &[LayerRef]) -> DriverResult<Vec<bool>>;

    /// Make the artifacts of `layers` again from what the driver keeps (a
    /// repair; the driver reads the tables of contents it needs itself) and
    /// return them for the engine to record, which it checks against the
    /// identities it makes from the tables of contents.  Made again without
    /// harm when they are there: the call is idempotent.
    async fn repair(&self, layers: &[LayerRef]) -> DriverResult<HashMap<LayerKey, LayerArtifact>>;

    /// Make the artifacts of the staged layers of the pull `pull` again:
    /// they must be the ones the pull recorded.  A driver without
    /// [`Capabilities::lazy`] has no staged layers: `Unsupported`.
    async fn remake_staged(&self, pull: &str) -> DriverResult<()> {
        let _ = pull;
        Err(not_lazy(self.name()))
    }

    /// Verify the files and the images that the completion of lazy layers
    /// staged ([`StagedLayer`]): every file is measured against its name,
    /// once, and nothing is named in the store.  Takes no lock and may read a
    /// whole file; called on a thread that may block.  A driver without
    /// [`Capabilities::lazy`]: `Unsupported`.
    fn verify_staged(&self, layers: &[StagedLayer]) -> DriverResult<StagedVerified> {
        let _ = layers;
        Err(not_lazy(self.name()))
    }

    /// Name what [`LayerStore::verify_staged`] verified in the store, by the
    /// descriptors it measured: the files are linked, the staged images
    /// renamed into the store and the files of `done` (the table of contents
    /// and the tar-split of each layer) written, all made durable by one
    /// barrier.  The caller holds the locks of the commit; this only links,
    /// renames and syncs.  Called on a thread that may block.  A driver
    /// without [`Capabilities::lazy`]: `Unsupported`.
    fn commit_staged(
        &self,
        layers: &[StagedLayer],
        verified: StagedVerified,
        done: &[LayerDone],
    ) -> DriverResult<StagedCommit> {
        let _ = (layers, verified, done);
        Err(not_lazy(self.name()))
    }

    /// The object `key`, which the index says has `size` bytes, as a regular
    /// file that holds exactly them (what reads it with a file's calls: the
    /// stream of a layer, the copy of a file out of an image, holes seen).
    /// This is how the engine reads what a driver stores (it never opens a
    /// path of the driver's own): the tar of a layer is rebuilt from the
    /// engine's index (the table of contents and the tar-split) and these
    /// bytes, for push, save and export; peers are served from them; one
    /// file of an image is read for `cp`.  The engine checks what it needs
    /// of the bytes (the diff id of a layer, the key of a file it copies):
    /// a driver is trusted to store, not to be right.  Called on a thread
    /// that may block.
    ///
    /// An object that is not there, or a key that is no object's name, is
    /// `Missing` with the remedy [`Remedy::PullAgain`]; an object that has
    /// fewer bytes than `size`, or that is not a regular file, is `Corrupt`.
    fn open_object(&self, key: &str, size: u64) -> DriverResult<std::fs::File>;

    /// Where the content of the file `key` is, as a range of a file: the
    /// object whole, or, for a file that the image of a layer holds itself,
    /// the extent of the image.  The file is opened as `open_object` opens
    /// it.  `Missing` when the store has none.  A file is the content of a
    /// key whatever the layer that has it, so no layer is asked for.
    fn open_file(&self, key: &str) -> DriverResult<velarx_storage::ChunkFile>;

    /// Open the roots `roots` (the additional stores of `[[store]]`) of
    /// other stores of this driver's kind, read-only.  The driver finds a layer or a file by its key in its own
    /// root first, then in these in the order given; it never writes to
    /// one, never takes a lock on it and never makes a file of its own
    /// depend on one (a file only an additional root has is copied or
    /// reflinked into its own root, so that its images keep working when
    /// the other store goes away).  A layer that no root reaches any more
    /// is `Missing` with a message that names the layer and the roots.
    /// The same roots again are no harm (each engine process a store serves
    /// asks); other roots are an error.
    fn open_additional(&self, roots: &[PathBuf]) -> DriverResult<()>;

    /// Which of the files `keys` the store has as files of their own (this
    /// store or a read-only one), in the order asked: a file a layer image
    /// holds is not one, it is not fetched or copied for a lazy layer of
    /// another.  The answer is one call for many keys.
    fn holds(&self, keys: &[String]) -> DriverResult<Vec<bool>>;

    /// Forget what the driver keeps of a removed image (its startup profile;
    /// the artifacts of its layers go with the layers, at a collection).
    fn remove_image(&self, image_id: &str) -> DriverResult<()>;

    /// The startup profile of the image `image_id`: the file, opened
    /// read-only, when the driver has one (`fuse::profile` reads it).
    fn profile(&self, image_id: &str) -> DriverResult<Option<std::fs::File>>;

    /// The EROFS images of the layers of the image `image_id`, one for each
    /// of `layers` in the order given, open read-only: what the engine reads
    /// the root file system of the image from ([`LayerStore::image_view`]).
    /// A layer that has none is `Missing` with its remedy.  Each is opened
    /// for this call alone: the view lets go the lock of each when it is
    /// done, also for what else has a copy of the descriptor.
    fn image_files(
        &self,
        image_id: &str,
        layers: &[LayerRecord],
    ) -> DriverResult<Vec<std::fs::File>>;

    /// The root file system of the image as its containers see it, read
    /// without mounting a lookup at a time, from the images of its layers
    /// ([`LayerStore::image_files`]).
    fn image_view(
        &self,
        image_id: &str,
        layers: &[LayerRecord],
    ) -> DriverResult<Arc<dyn ImageTree>> {
        let files = self.image_files(image_id, layers)?;
        let view = velarx_fuse::view::ImageView::from_files(files).map_err(|e| {
            DriverError::corrupt(
                self.name(),
                format!("the EROFS images of the layers cannot be read: {e}"),
                Remedy::Repair,
            )
        })?;
        Ok(Arc::new(view))
    }

    // maintenance

    /// What is wrong with what the driver made of the layers of `image`;
    /// `full` reads it and compares it with what the tables of contents
    /// make.
    async fn check(
        &self,
        image: &ImageRecord,
        layers: &[LayerRecord],
        full: bool,
    ) -> DriverResult<Vec<Problem>>;

    /// The files of the driver that nothing accounts for and that have not
    /// changed for `grace` (a pull that runs may be writing one), with why
    /// each is one: temporary files and the content files none of `recorded`
    /// (the keys the rows name) names; and the recorded files whose content
    /// is gone.  With `repair` the driver removes what it names, under the
    /// store's exclusive lock, and says which it did.
    async fn leftovers(
        &self,
        recorded: &HashSet<String>,
        grace: std::time::Duration,
        repair: bool,
    ) -> DriverResult<Leftovers>;

    /// What is wrong with the files `files` (key and size, as the tables of
    /// contents of the layers say): each is there and as long as it should
    /// be and, with `full`, its content is the one its key names and has
    /// the fs-verity the store asks for.  The files are read until
    /// `deadline`; those it came before are `unread`.  Blocking.
    fn check_files(
        &self,
        files: &[(String, u64)],
        full: bool,
        deadline: Option<std::time::Instant>,
    ) -> DriverResult<FilesChecked>;

    /// Enable fs-verity on the files `keys`, which `check_files` found whole
    /// without it (the store is locked: nothing is being written), and say
    /// what became of each, in the order asked.  Blocking.
    fn enable_verity(&self, keys: &[String]) -> DriverResult<Vec<Result<(), Unenabled>>>;

    /// Which of the layers `layers` have the EROFS image of a pull in
    /// progress, in the order asked.
    fn staged_images(&self, layers: &[LayerKey]) -> DriverResult<Vec<bool>>;

    /// Which of `layers` have an image that the kernel measures as the
    /// fs-verity digest recorded for it, with the parameters of the image
    /// (one ioctl for each, no read): the layers to seal.  Blocking.
    fn measure_layers(&self, layers: &[LayerRecord]) -> DriverResult<Vec<LayerKey>>;

    /// Whether the files of the store can have fs-verity with the hash of
    /// `alg`: Err with why not.  `required`: a file system without fs-verity
    /// is an error too; else it is not (its files get none), but one that
    /// takes it without that hash is.
    fn probe_verity(&self, alg: Algorithm, required: bool) -> Result<(), String>;

    /// The most layers an image of a pull can have to be mounted, if the
    /// driver has a limit (`Capabilities::max_image_layers`).
    fn mountable(&self, lazy: bool) -> DriverResult<Option<Mountable>>;

    /// Remove what the driver holds that is not of what `keep` names, and
    /// what an interrupted pull left.
    fn collect(&self, keep: &Keep) -> DriverResult<Collected>;

    /// Remove the files `keys`, which the engine forgot because no layer
    /// names them any more: one lookup for each, not a scan of the store.  A
    /// file that is gone is none to remove.
    fn remove_files(&self, keys: &[String]) -> DriverResult<Collected>;

    /// Remove the files of the store that none of the keys `live` names and
    /// the temporary files of writers that died (a dry run only counts the
    /// files): the files no layer names any more and what a pull that died
    /// left.  The engine tells the live keys, the ones its rows and the pulls
    /// in progress name; a key that is no name of a file is an error, and
    /// nothing is removed.
    fn sweep(&self, live: &HashSet<String>, dry_run: bool) -> DriverResult<Swept>;

    /// Remove everything the driver keeps in the store: the files of its
    /// layers, their images and whatever else it made.  The engine calls it
    /// once, when it resets the store, after it removed every image and
    /// container; the engine never removes a driver's data by itself.  The
    /// driver is not used afterwards.
    fn destroy(&self) -> DriverResult<()>;

    /// Which of `layers` something uses right now (a kernel mount of the
    /// image of the layer, a FUSE file system that serves it), found without
    /// waiting and without a race with a mount: for the others it takes
    /// what a new use would have to take first and gives it back in
    /// [`UnusedLayers::hold`], so the caller removes them with no mount made
    /// meanwhile.  A failure to tell is an error: a layer is never taken for
    /// unused when it is not known to be.  A driver that mounts nothing uses
    /// none.
    fn lock_unused_layers(&self, layers: &[LayerKey]) -> DriverResult<UnusedLayers> {
        let _ = layers;
        Ok(UnusedLayers::default())
    }

    /// What the driver holds on the disk.
    fn usage(&self) -> DriverResult<Usage>;
}

/// The container part of a storage driver: the writable layer of each
/// container, the root file system and the image volumes it is mounted
/// from, and the changes of the writable layer.
pub trait ContainerRoots: Send + Sync + 'static {
    /// What `inspect` of a container reports as `GraphDriver.Data`, as
    /// (name, value) pairs.
    fn graph_data(&self, w: &Writable) -> DriverResult<Vec<(String, String)>>;

    /// Make what the driver keeps for the image mounted in a container as
    /// its `--mount type=image` number `req.purpose` when the container is
    /// created (a per-container copy of the image; nothing for a driver
    /// whose mount is made of the layers at each start), and say what the
    /// mount is ([`Planned`]: the kind of plan and who maps the ids, with no
    /// descriptor made: the engine writes the plan of the bundle from it and
    /// counts the descriptors a start will pass).  Made again without harm
    /// when it is there.  Costs what a copy costs: this is create time, the
    /// start only calls [`ContainerRoots::roots`].  The volume is removed by
    /// [`ContainerRoots::writable_remove`].
    ///
    /// A driver whose `Capabilities::volume` is `None` answers `Unsupported`
    /// (the engine does not ask it: `negotiate` refuses the mount first), and a
    /// request whose purpose is not a volume is a `Storage` error.
    fn image_volume_create(&self, req: &MountRequest<'_>) -> DriverResult<Planned>;

    /// The root file system of a container and the images mounted in it, as
    /// the layers the engine stacks for this start: **the only source of mount
    /// descriptors**.  Called at every start, restart of the engine and
    /// restore (never kept: the engine makes a new overlay of them each time),
    /// costs O(layers), never O(files).  A [`Root::Lowers`] is detached mounts
    /// (new at each call, `O_CLOEXEC`), each [`Lower`] saying whether its ids
    /// are the container's ([`Lower::mapped`]: the driver idmaps or translates
    /// them when a mapping was asked, never the overlay); a [`Root::Tree`] is
    /// a mount the driver made ready.  The root is answered when it was asked,
    /// and the volumes in the order asked; a volume that was never made is
    /// `Missing` with the remedy [`Remedy::RecreateContainer`].
    fn roots(&self, req: &MountsRequest<'_>) -> DriverResult<Roots>;

    // the writable layer of a container
    //
    // These are plain calls that touch the disk (the callers are on the
    // blocking pool, or do it for a few files).

    /// Make the writable layer of a container, owned by `owner` (the uid and
    /// gid of the root of its user namespace, as the host sees them) when it
    /// has one: the root of the merged tree is the root of the layer.  It is
    /// made again without harm when it is there.  A `size_limit` that
    /// `Capabilities::writable_size_limit` does not allow is `Unsupported`
    /// and leaves no layer.
    ///
    /// `base` is the root file system of the container asked as a mount
    /// request (none: a container of a directory the user gave, `--rootfs`;
    /// its container is `w`).  The overlay's upper directory makes nothing of
    /// the image; with no image its layer is an empty directory.  The
    /// answer is what the root will be ([`Planned`], none when there was no
    /// `base`), made with no descriptor.
    fn writable_create(
        &self,
        w: &Writable,
        owner: Option<(u32, u32)>,
        opts: &WritableOptions,
        base: Option<&MountRequest<'_>>,
    ) -> DriverResult<Option<Planned>>;

    /// Where the writable layer is (it need not exist yet).  The engine
    /// reads `upper` as the overlay's upper directory; it
    /// reaches the files of the root through `ContainerRoots::writable_root`.
    fn writable_paths(&self, w: &Writable) -> DriverResult<WritablePaths>;

    /// The root of the writable layer as a directory descriptor: the root
    /// file system as the container sees it, for what the engine writes into
    /// it itself (the user files at create, the label).  The engine opens
    /// everything below it relative to the descriptor, beneath it, and follows
    /// no link (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), so a
    /// path of the host is never resolved again while it is used.
    ///
    /// A directory (`O_PATH` or not) or a detached mount, `O_CLOEXEC`, that
    /// stays valid when the directory it is open on is renamed.  Every call
    /// gives a descriptor of its own.  An error for a layer that was never made
    /// or is removed (`writable_exists` is false).  Costs nothing for a driver
    /// whose layer is a directory of this host (an `open` of it).
    fn writable_root(&self, w: &Writable) -> DriverResult<std::os::fd::OwnedFd>;

    /// The bytes of the files the container wrote (their sizes, nothing is
    /// followed; zero when there are none, and for a layer that was never
    /// made or is removed: the reads of the layer's changes are errors then,
    /// its size is not).  An error is what the driver could not measure at
    /// all; what it could not read of the layer counts as nothing.
    fn writable_size(&self, w: &Writable) -> DriverResult<u64>;

    /// Remove the writable layer and what the driver keeps with it, the
    /// container's image volumes included; nothing is an error when it is not
    /// there.
    fn writable_remove(&self, w: &Writable) -> DriverResult<()>;

    /// Whether the container has a writable layer made (a container that was
    /// never set up has none: it has no changes, and a commit of it makes no
    /// layer).
    fn writable_exists(&self, w: &Writable) -> DriverResult<bool>;
}

/// A storage driver: both parts.  The engine holds one and hands each caller
/// the part it uses.
pub trait StorageDriver: LayerStore + ContainerRoots {}

impl<T: LayerStore + ContainerRoots> StorageDriver for T {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The remedy of today's messages is in the text the user reads and is
    /// said by the error; the kinds map to the errors of the engine they
    /// were before the trait.
    #[test]
    fn errors_keep_their_remedy_and_their_engine_kind() {
        let key: LayerKey = LayerKey::Whole(format!("sha256:{}", "ab".repeat(32)).parse().unwrap());
        let e = DriverError::missing(
            "composefs",
            Some(&key),
            format!("image 1234: the EROFS image of the layer {key} is not there"),
            Remedy::Repair,
        );
        assert_eq!(e.remedy(), Some(Remedy::Repair));
        assert_eq!(e.layer.as_deref(), Some(key.to_string().as_str()));
        assert!(e
            .to_string()
            .ends_with("`velarx system check --repair` makes it again"));
        match ImageError::from(e) {
            ImageError::Storage(m) => assert!(m.contains("is not there")),
            other => panic!("{other:?}"),
        }
        let e = DriverError::corrupt(
            "composefs",
            "the EROFS images cannot be read",
            Remedy::Repair,
        );
        assert!(e.message().ends_with("makes them again"));
        assert!(matches!(ImageError::from(e), ImageError::Storage(_)));
        assert!(matches!(
            ImageError::from(DriverError::of("d", DriverErrorKind::Contradicted, "x")),
            ImageError::Contradicted(_)
        ));
        assert!(matches!(
            ImageError::from(DriverError::of("d", DriverErrorKind::DigestEnforced, "x")),
            ImageError::ComposefsDigest(_)
        ));
        assert!(matches!(
            ImageError::from(DriverError::of("d", DriverErrorKind::NotFound, "x")),
            ImageError::NotFound(_)
        ));
        // the engine's own verdict comes back as it went
        let verdict = ImageError::Manifest("the manifest says no".into());
        let e = DriverError::refused("composefs", verdict);
        assert!(
            matches!(ImageError::from(e), ImageError::Manifest(m) if m == "the manifest says no")
        );
        // an I/O error stays one
        let e = DriverError::io("composefs", std::io::Error::from_raw_os_error(2));
        assert!(matches!(&e.kind, DriverErrorKind::Io(_)));
        assert_eq!(e.into_io().raw_os_error(), Some(2));
    }
}
