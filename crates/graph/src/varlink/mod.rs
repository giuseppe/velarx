// SPDX-License-Identifier: Apache-2.0
//! A store in another process: the interface `org.velarx.Storage`
//! (`interfaces/org.velarx.Storage.varlink`), which is [`LayerStore`](crate::LayerStore) and
//! [`ContainerRoots`](crate::ContainerRoots) as varlink.  [`serve`] serves a driver of this process
//! on a socket; [`Remote`] is the driver the engine holds of a store it
//! reaches by a socket, a blocking client.
//!
//! The types of the traits that are plain data cross as they are (their
//! derives); the ones that hold descriptors, borrow, or have no varlink
//! form (a tuple, an enum with data) have a small mirror here.  A descriptor
//! is a field of type `int` whose value is its position among the
//! descriptors of the message.
//!
//! What is not on the wire: the calls of a lazy pull (`remake_staged`,
//! `verify_staged`, `commit_staged`): a store over the wire has no lazy
//! layers, and says so ([`Capabilities::lazy`] is false).

use crate::{
    Capabilities, DriverError, DriverErrorKind, IdmapDone, LabelDone, LayerArtifact, Leftover,
    Leftovers, Lower, Lowers, MountRequest, Planned, Purpose, Remedy, Root, Rootfs, Unaccepted,
    Unenabled, UnusedLayers, Usage, VerityAsk, Writable,
};
use serde::{Deserialize, Serialize};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use velarx_db::{ImageRecord, LayerKey, LayerRecord, LayerStatus};
use velarx_fuse::erofs_tree::Stubs;
use velarx_fuse::plan::{MountFd, RootfsPlan, VerityDone};
use velarx_proto::descriptors::Descriptors;
use velarx_proto::pod::IdMapping;
use zlink::introspect;

mod remote;
mod serve;
pub use remote::{answer, probe, Failed, Remote};
pub use serve::{forget, is_tenant_name, main, serve, serve_listener, Served, Tenancy};

/// The interface.
pub const INTERFACE: &str = "org.velarx.Storage";

/// The version of the interface: it changes only for a deliberate break, in
/// the same commit as every store of the tree.  A change of the shape of a
/// call, or of its meaning, is a break, and so is a field added to an answer.
pub const PROTO: u32 = 2;

/// The most layers of a mount of a store over the wire: the descriptors of
/// its layers (and of its data-only layers, its server and its lease) are in
/// one reply, and a message carries at most
/// [`velarx_wire::varlink::MAX_MESSAGE_FDS`].
pub const MAX_LAYERS: usize = 240;

/// The most layers of one `Put`: each has two descriptors.
const PUT_LAYERS: usize = 100;

/// The largest message of the interface (the lists of every key of a store:
/// `Leftovers`, `Sweep`).
const MAX_MESSAGE: usize = 100 << 20;

/// What a call that returns nothing answers.
#[derive(Debug, Clone, Default, Serialize, Deserialize, introspect::Type)]
pub struct Ack {}

/// Who the store is and what it can do.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Info {
    /// The name of the driver: what errors and `info` say.
    pub name: String,
    /// The name of the graph driver podman's and Docker's surfaces report.
    pub graph_name: String,
    /// The version of the interface the store speaks: `PROTO`.
    pub proto: u32,
    pub capabilities: Capabilities,
}

/// What `Claim` answers: who the store is, and how far the tenant's layers
/// were made durable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Claim {
    /// The id of the store, random, written at its first start.
    pub store: String,
    /// The tenant's generation: how many `Sync` made its layers durable.
    pub generation: u64,
}

/// What `Sync` answers: the store, and the tenant's generation after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Synced {
    /// The id of the store, as `Claim` said.
    pub store: String,
    /// How many syncs made layers of the tenant durable, this one included
    /// when it had any.
    pub generation: u64,
}

/// A name and its value.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Pair {
    pub name: String,
    pub value: String,
}

/// What a call answers with a list of names and values.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Pairs {
    pub pairs: Vec<Pair>,
}

impl Pairs {
    fn of(pairs: Vec<(String, String)>) -> Self {
        Self {
            pairs: pairs
                .into_iter()
                .map(|(name, value)| Pair { name, value })
                .collect(),
        }
    }

    fn into_pairs(self) -> Vec<(String, String)> {
        self.pairs.into_iter().map(|p| (p.name, p.value)).collect()
    }
}

/// What a call that answers yes or no answers.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Flag {
    pub yes: bool,
}

/// One answer of yes or no for each item asked, in order.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Flags {
    pub yes: Vec<bool>,
}

/// What a call that answers a number answers.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Count {
    pub count: u64,
}

/// Layer keys.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Keys {
    pub keys: Vec<LayerKey>,
}

/// An image of a layer the engine made, for `Put`: the image and its index
/// of stubs, each a file the store reads from its start.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct NewLayer {
    pub key: LayerKey,
    pub image: u32,
    pub index: u32,
    pub artifact: LayerArtifact,
}

/// The artifact a repair made of a layer.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Artifact {
    pub key: LayerKey,
    pub artifact: LayerArtifact,
}

/// What `Repair` answers.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Artifacts {
    pub artifacts: Vec<Artifact>,
}

/// A range of the file `file` of the reply: `OpenFile`.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Range {
    pub file: u32,
    pub offset: u64,
    pub len: u64,
}

/// A file of the reply, or none.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct MaybeFile {
    pub file: Option<u32>,
}

/// A file (or a directory, a socket) of the reply.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Opened {
    pub file: u32,
}

/// Files of the reply, in the order asked.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Files {
    pub files: Vec<u32>,
}

/// What `Check` answers.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Problems {
    pub problems: Vec<crate::Problem>,
}

/// A recorded file whose content is gone, with where it was.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Gone {
    pub key: String,
    pub path: PathBuf,
}

/// What `Leftovers` answers: `Leftovers`.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Found {
    pub stray: Vec<Leftover>,
    pub orphans: Vec<Leftover>,
    pub gone: Vec<Gone>,
}

impl From<Leftovers> for Found {
    fn from(l: Leftovers) -> Self {
        Self {
            stray: l.stray,
            orphans: l.orphans,
            gone: (l.gone.into_iter())
                .map(|(key, path)| Gone { key, path })
                .collect(),
        }
    }
}

impl From<Found> for Leftovers {
    fn from(f: Found) -> Self {
        Self {
            stray: f.stray,
            orphans: f.orphans,
            gone: f.gone.into_iter().map(|g| (g.key, g.path)).collect(),
        }
    }
}

/// A file and its size, as a table of contents says.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct FileSize {
    pub key: String,
    pub size: u64,
}

/// What became of a file that was to get fs-verity: neither field, it has
/// it (`Unenabled`).
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Enabled {
    pub cannot: Option<String>,
    pub damaged: Option<String>,
}

impl From<Result<(), Unenabled>> for Enabled {
    fn from(r: Result<(), Unenabled>) -> Self {
        let (cannot, damaged) = match r {
            Ok(()) => (None, None),
            Err(Unenabled::Cannot(m)) => (Some(m), None),
            Err(Unenabled::Damaged(m)) => (None, Some(m)),
        };
        Self { cannot, damaged }
    }
}

impl From<Enabled> for Result<(), Unenabled> {
    fn from(e: Enabled) -> Self {
        match (e.cannot, e.damaged) {
            (Some(m), _) => Err(Unenabled::Cannot(m)),
            (None, Some(m)) => Err(Unenabled::Damaged(m)),
            (None, None) => Ok(()),
        }
    }
}

/// What `EnableVerity` answers, in the order asked.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Enablings {
    pub files: Vec<Enabled>,
}

/// What `ProbeVerity` answers: why the files cannot have it, if they cannot.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Probed {
    pub refused: Option<String>,
}

/// What `Mountable` answers.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Limit {
    pub limit: Option<crate::Mountable>,
}

/// What `LockUnusedLayers` answers: the layers in use, and the leases on
/// the others, descriptors of the reply.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Unused {
    pub in_use: Vec<LayerKey>,
    pub hold: Vec<u32>,
}

/// Files and bytes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, introspect::CustomType)]
pub struct Amount {
    pub files: u64,
    pub bytes: u64,
}

/// What `Usage` answers: `Usage`.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Used {
    pub files: Amount,
    pub artifacts: Amount,
}

impl From<Usage> for Used {
    fn from(u: Usage) -> Self {
        let amount = |(files, bytes)| Amount { files, bytes };
        Self {
            files: amount(u.files),
            artifacts: amount(u.artifacts),
        }
    }
}

impl From<Used> for Usage {
    fn from(u: Used) -> Self {
        Self {
            files: (u.files.files, u.files.bytes),
            artifacts: (u.artifacts.files, u.artifacts.bytes),
        }
    }
}

/// The writable layer of a container: `Writable`.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Container {
    pub id: String,
    pub bundle: PathBuf,
}

impl From<&Writable> for Container {
    fn from(w: &Writable) -> Self {
        Self {
            id: w.id().to_string(),
            bundle: w.bundle().to_path_buf(),
        }
    }
}

impl Container {
    fn writable(&self) -> Writable {
        Writable::new(self.id.clone(), self.bundle.clone())
    }
}

/// The owner of the root of a writable layer.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, introspect::CustomType)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// An id mapping: `velarx_fuse::IdTranslate`.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Ids {
    pub uid: Vec<IdMapping>,
    pub gid: Vec<IdMapping>,
    pub squash: bool,
}

impl From<&velarx_fuse::IdTranslate> for Ids {
    fn from(t: &velarx_fuse::IdTranslate) -> Self {
        Self {
            uid: t.uid.clone(),
            gid: t.gid.clone(),
            squash: t.squash,
        }
    }
}

impl From<&Ids> for velarx_fuse::IdTranslate {
    fn from(i: &Ids) -> Self {
        Self {
            uid: i.uid.clone(),
            gid: i.gid.clone(),
            squash: i.squash,
        }
    }
}

/// One mount of a container: `MountRequest`.  `volume`: the index of the
/// image mount (absent: the root file system); `accepted`: the digests of
/// an enforced mount (`VerityAsk::Enforce`, absent: none enforced).
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct MountAsk {
    pub container: Container,
    pub volume: Option<u32>,
    pub image: ImageRecord,
    pub layers: Vec<LayerRecord>,
    pub mapping: Option<Ids>,
    pub translate: Option<Ids>,
    pub idmap_mount: bool,
    pub label: Option<String>,
    pub accepted: Option<Vec<Vec<String>>>,
    pub volatile: bool,
}

/// The mount of a purpose: absent for the root.
fn volume_of(purpose: Purpose) -> Option<u32> {
    match purpose {
        Purpose::Root => None,
        Purpose::Volume { index } => Some(index),
    }
}

fn purpose_of(volume: Option<u32>) -> Purpose {
    volume.map_or(Purpose::Root, |index| Purpose::Volume { index })
}

impl From<&MountRequest<'_>> for MountAsk {
    fn from(m: &MountRequest<'_>) -> Self {
        Self {
            container: m.container.into(),
            volume: volume_of(m.purpose),
            image: m.image.clone(),
            layers: m.layers.to_vec(),
            mapping: m.mapping.map(Ids::from),
            translate: m.translate.map(Ids::from),
            idmap_mount: m.idmap_mount,
            label: m.label.map(str::to_string),
            accepted: match m.verity {
                VerityAsk::Off => None,
                VerityAsk::Enforce { accepted } => Some(accepted.to_vec()),
            },
            volatile: m.volatile,
        }
    }
}

impl MountAsk {
    /// `f` of the request this is.
    pub fn with<R>(&self, f: impl FnOnce(&MountRequest<'_>) -> R) -> R {
        let container = self.container.writable();
        let mapping = self.mapping.as_ref().map(velarx_fuse::IdTranslate::from);
        let translate = self.translate.as_ref().map(velarx_fuse::IdTranslate::from);
        f(&MountRequest {
            container: &container,
            purpose: purpose_of(self.volume),
            image: &self.image,
            layers: &self.layers,
            mapping: mapping.as_ref(),
            translate: translate.as_ref(),
            idmap_mount: self.idmap_mount,
            label: self.label.as_deref(),
            verity: match &self.accepted {
                Some(accepted) => VerityAsk::Enforce { accepted },
                None => VerityAsk::Off,
            },
            volatile: self.volatile,
        })
    }
}

/// The plan of a mount the monitor attaches: `RootfsPlan::MountFd`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, introspect::CustomType)]
pub struct Plan {
    pub fd_index: u32,
    pub idmap: bool,
    pub server: bool,
    pub lease: bool,
}

impl From<&RootfsPlan> for Plan {
    fn from(p: &RootfsPlan) -> Self {
        let RootfsPlan::MountFd(m) = p;
        Self {
            fd_index: m.fd_index,
            idmap: m.idmap,
            server: m.server,
            lease: m.lease,
        }
    }
}

impl From<Plan> for RootfsPlan {
    fn from(p: Plan) -> Self {
        RootfsPlan::MountFd(MountFd {
            fd_index: p.fd_index,
            idmap: p.idmap,
            server: p.server,
            served: false,
            lease: p.lease,
        })
    }
}

/// What a mount is going to be: `Planned`.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Planning {
    pub plan: Plan,
    pub idmap: IdmapDone,
    pub label: LabelDone,
}

impl From<&Planned> for Planning {
    fn from(p: &Planned) -> Self {
        Self {
            plan: (&p.plan).into(),
            idmap: p.idmap,
            label: p.label,
        }
    }
}

impl From<Planning> for Planned {
    fn from(p: Planning) -> Self {
        Self {
            plan: p.plan.into(),
            idmap: p.idmap,
            label: p.label,
        }
    }
}

/// What `ImageVolumeCreate` answers.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Plans {
    pub planned: Planning,
}

/// What `WritableCreate` answers.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct MaybePlans {
    pub planned: Option<Planning>,
}

/// What enforces the digests of a mount: `VerityDone`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, introspect::CustomType)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum Enforced {
    None,
    Kernel,
    OnOpen,
}

impl From<VerityDone> for Enforced {
    fn from(v: VerityDone) -> Self {
        match v {
            VerityDone::None => Self::None,
            VerityDone::Kernel => Self::Kernel,
            VerityDone::OnOpen => Self::OnOpen,
        }
    }
}

impl From<Enforced> for VerityDone {
    fn from(v: Enforced) -> Self {
        match v {
            Enforced::None => Self::None,
            Enforced::Kernel => Self::Kernel,
            Enforced::OnOpen => Self::OnOpen,
        }
    }
}

/// Which layers' stubs the overlay follows: `Stubs`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, introspect::CustomType)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum Followed {
    Every,
    Lowest,
}

/// One directory of the stack: `Lower`.  `mount`: which of the `mounts`
/// of its `Layers`.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Layer {
    pub mount: u32,
    pub sub: String,
    pub mapped: bool,
}

/// The layers of a mount for the engine to stack: `Lowers`.  `mounts` are
/// the detached mounts, descriptors of the reply, each once (lowers may
/// share one); `server` the pidfd of the process that serves them, `lease`
/// the descriptor that keeps their images locked.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Layers {
    pub mounts: Vec<u32>,
    pub lowers: Vec<Layer>,
    pub datas: Vec<Layer>,
    pub verity: String,
    pub stubs: Followed,
    pub measured: Option<Vec<String>>,
    pub server: Option<u32>,
    pub lease: Option<u32>,
}

/// A mount the store made ready: `Rootfs`.  `fd`, `server` and `lease`
/// are descriptors of the reply.
#[derive(Debug, Clone, Serialize, Deserialize, introspect::CustomType)]
pub struct Tree {
    pub plan: Plan,
    pub fd: Option<u32>,
    pub idmap: IdmapDone,
    pub label: LabelDone,
    pub verity: Enforced,
    pub measured: Vec<String>,
    pub server: Option<u32>,
    pub lease: Option<u32>,
}

/// What `Mount` answers: one of the two (`Root`).
#[derive(Debug, Clone, Serialize, Deserialize, introspect::Type)]
pub struct Mounted {
    pub lowers: Option<Layers>,
    pub tree: Option<Tree>,
}

/// The descriptors of a reply as they are put in it.
#[derive(Default)]
struct Out(Vec<OwnedFd>);

impl Out {
    fn put(&mut self, fd: OwnedFd) -> u32 {
        self.0.push(fd);
        (self.0.len() - 1) as u32
    }

    fn put_opt(&mut self, fd: Option<OwnedFd>) -> Option<u32> {
        fd.map(|fd| self.put(fd))
    }
}

impl Mounted {
    /// The answer of a store for the wire, with its descriptors.
    fn of(root: Root) -> std::io::Result<(Self, Vec<OwnedFd>)> {
        let mut out = Out::default();
        let mounted = match root {
            Root::Lowers(l) => {
                let mut mounts: Vec<Arc<OwnedFd>> = Vec::new();
                let mut layer = |lower: &Lower| {
                    let at = match mounts.iter().position(|m| Arc::ptr_eq(m, &lower.mount)) {
                        Some(at) => at,
                        None => {
                            mounts.push(lower.mount.clone());
                            mounts.len() - 1
                        }
                    };
                    Layer {
                        mount: at as u32,
                        sub: lower.sub.clone(),
                        mapped: lower.mapped,
                    }
                };
                let lowers = l.lowers.iter().map(&mut layer).collect();
                let datas = l.datas.iter().map(&mut layer).collect();
                let mounts = (mounts.iter())
                    .map(|m| Ok(out.put(m.try_clone()?)))
                    .collect::<std::io::Result<_>>()?;
                Self {
                    lowers: Some(Layers {
                        mounts,
                        lowers,
                        datas,
                        verity: l.verity,
                        stubs: match l.stubs {
                            Stubs::Every => Followed::Every,
                            Stubs::Lowest => Followed::Lowest,
                        },
                        measured: l.measured,
                        server: out.put_opt(l.server.and_then(crate::Server::into_pidfd)),
                        lease: out.put_opt(l.lease),
                    }),
                    tree: None,
                }
            }
            Root::Tree(r) => Self {
                lowers: None,
                tree: Some(Tree {
                    plan: (&r.plan).into(),
                    fd: out.put_opt(r.fd),
                    idmap: r.idmap,
                    label: r.label,
                    verity: r.verity.into(),
                    measured: r.measured,
                    server: out.put_opt(r.server.and_then(crate::Server::into_pidfd)),
                    lease: out.put_opt(r.lease),
                }),
            },
        };
        Ok((mounted, out.0))
    }

    /// The answer with the descriptors `fds` of its reply.
    pub fn root(self, fds: Vec<OwnedFd>) -> Result<Root, String> {
        let mut fds = Descriptors::new(fds);
        let root = match (self.lowers, self.tree) {
            (Some(l), None) => {
                let mounts: Vec<Arc<OwnedFd>> = (l.mounts.iter())
                    .map(|at| fds.take("a mount of the layers", *at).map(Arc::new))
                    .collect::<Result<_, _>>()?;
                let lower = |layer: Layer| {
                    let mount = mounts.get(layer.mount as usize).ok_or_else(|| {
                        format!("a layer is mount {}, of {}", layer.mount, mounts.len())
                    })?;
                    Ok::<_, String>(Lower {
                        mount: mount.clone(),
                        sub: layer.sub,
                        mapped: layer.mapped,
                    })
                };
                Root::Lowers(Lowers {
                    lowers: l.lowers.into_iter().map(lower).collect::<Result<_, _>>()?,
                    datas: l.datas.into_iter().map(lower).collect::<Result<_, _>>()?,
                    verity: l.verity,
                    stubs: match l.stubs {
                        Followed::Every => Stubs::Every,
                        Followed::Lowest => Stubs::Lowest,
                    },
                    measured: l.measured,
                    server: fds
                        .take_opt("the server", l.server)?
                        .map(crate::Server::Process),
                    lease: fds.take_opt("the lease", l.lease)?,
                })
            }
            (None, Some(t)) => Root::Tree(Rootfs {
                plan: t.plan.into(),
                fd: fds.take_opt("the mount", t.fd)?,
                idmap: t.idmap,
                label: t.label,
                verity: t.verity.into(),
                measured: t.measured,
                server: fds
                    .take_opt("the server", t.server)?
                    .map(crate::Server::Process),
                lease: fds.take_opt("the lease", t.lease)?,
            }),
            _ => return Err("a mount is either layers or a tree".into()),
        };
        fds.finish()?;
        Ok(root)
    }
}

/// The kinds of failure of a store: `DriverErrorKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
#[serde(rename_all = "snake_case")]
#[zlink(rename_all = "snake_case")]
pub enum FailureKind {
    Missing,
    Corrupt,
    Unsupported,
    Contradicted,
    DigestEnforced,
    NotFound,
    Busy,
    Io,
    Storage,
    Unclaimed,
    Claimed,
}

/// The layer of an enforced mount whose image the store does not accept:
/// `Unaccepted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
pub struct Refused {
    pub volume: Option<u32>,
    pub layer: u64,
    pub found: Option<String>,
}

/// Why a call failed: `DriverError`.  `remedy` with `missing` and
/// `corrupt`; `errno` with `io`, when the error has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
pub struct Failure {
    pub kind: FailureKind,
    pub reason: String,
    pub remedy: Option<Remedy>,
    pub errno: Option<i32>,
    pub layer: Option<String>,
    pub unaccepted: Option<Refused>,
}

/// The errors of the interface.
#[derive(Debug, Clone, PartialEq, zlink::ReplyError, introspect::ReplyError)]
#[zlink(interface = "org.velarx.Storage")]
pub enum StorageError {
    /// The call failed: what kind, and why.
    Failed { failure: Failure },
}

impl From<DriverError> for StorageError {
    fn from(e: DriverError) -> Self {
        let (kind, remedy, errno) = match &e.kind {
            DriverErrorKind::Missing { remedy } => (FailureKind::Missing, Some(*remedy), None),
            DriverErrorKind::Corrupt { remedy } => (FailureKind::Corrupt, Some(*remedy), None),
            DriverErrorKind::Unsupported => (FailureKind::Unsupported, None, None),
            DriverErrorKind::Contradicted => (FailureKind::Contradicted, None, None),
            DriverErrorKind::DigestEnforced => (FailureKind::DigestEnforced, None, None),
            DriverErrorKind::NotFound => (FailureKind::NotFound, None, None),
            DriverErrorKind::Busy => (FailureKind::Busy, None, None),
            DriverErrorKind::Unclaimed => (FailureKind::Unclaimed, None, None),
            DriverErrorKind::Claimed => (FailureKind::Claimed, None, None),
            DriverErrorKind::Io(io) => (FailureKind::Io, None, io.raw_os_error()),
            // (the engine's verdicts cross as their words)
            DriverErrorKind::Refused(_) | DriverErrorKind::Storage => {
                (FailureKind::Storage, None, None)
            }
        };
        Self::Failed {
            failure: Failure {
                kind,
                reason: e.message,
                remedy,
                errno,
                layer: e.layer,
                unaccepted: e.unaccepted.map(|u| Refused {
                    volume: volume_of(u.purpose),
                    layer: u.layer as u64,
                    found: u.found,
                }),
            },
        }
    }
}

impl Failure {
    /// The error of the store `driver` this is.
    fn into_error(self, driver: &str) -> DriverError {
        let kind = match (self.kind, self.remedy) {
            (FailureKind::Missing, Some(remedy)) => DriverErrorKind::Missing { remedy },
            (FailureKind::Corrupt, Some(remedy)) => DriverErrorKind::Corrupt { remedy },
            (FailureKind::Unsupported, _) => DriverErrorKind::Unsupported,
            (FailureKind::Contradicted, _) => DriverErrorKind::Contradicted,
            (FailureKind::DigestEnforced, _) => DriverErrorKind::DigestEnforced,
            (FailureKind::NotFound, _) => DriverErrorKind::NotFound,
            (FailureKind::Busy, _) => DriverErrorKind::Busy,
            (FailureKind::Unclaimed, _) => DriverErrorKind::Unclaimed,
            (FailureKind::Claimed, _) => DriverErrorKind::Claimed,
            (FailureKind::Io, _) => DriverErrorKind::Io(match self.errno {
                Some(errno) => std::io::Error::from_raw_os_error(errno),
                None => std::io::Error::other(self.reason.clone()),
            }),
            // (a missing or corrupt artifact without its remedy is no kind
            // the engine can act on)
            (FailureKind::Missing | FailureKind::Corrupt | FailureKind::Storage, _) => {
                DriverErrorKind::Storage
            }
        };
        DriverError {
            driver: driver.to_string(),
            kind,
            layer: self.layer,
            unaccepted: self.unaccepted.map(|u| {
                Box::new(Unaccepted {
                    purpose: purpose_of(u.volume),
                    layer: u.layer as usize,
                    found: u.found,
                })
            }),
            message: self.reason,
        }
    }
}

/// The capabilities of a store over the wire: what the store says, without
/// what the wire does not carry (lazy layers) and within what one reply
/// carries ([`MAX_LAYERS`]).
fn over_the_wire(c: Capabilities) -> Capabilities {
    Capabilities {
        lazy: false,
        max_layers: Some(c.max_layers.map_or(MAX_LAYERS, |n| n.min(MAX_LAYERS))),
        ..c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An error of a store crosses the wire as it is: its kind, remedy,
    /// errno, layer and unaccepted layer, its words, and the store's name.
    #[test]
    fn an_error_crosses_as_it_is() {
        let key: LayerKey = LayerKey::Whole(format!("sha256:{}", "ab".repeat(32)).parse().unwrap());
        let crossed = |e: DriverError| {
            let StorageError::Failed { failure } = StorageError::from(e);
            let json = serde_json::to_string(&failure).unwrap();
            serde_json::from_str::<Failure>(&json)
                .unwrap()
                .into_error("there")
        };
        let e = crossed(DriverError::missing(
            "here",
            Some(&key),
            "gone",
            Remedy::Repair,
        ));
        assert!(matches!(
            e.kind,
            DriverErrorKind::Missing {
                remedy: Remedy::Repair
            }
        ));
        assert_eq!(e.layer, Some(key.to_string()));
        assert_eq!(e.driver, "there");
        assert!(e.message().starts_with("gone: "), "{e}");
        let e = crossed(DriverError::io(
            "here",
            std::io::Error::from_raw_os_error(libc::ENOENT),
        ));
        assert_eq!(e.into_io().raw_os_error(), Some(libc::ENOENT));
        let unaccepted = Unaccepted {
            purpose: Purpose::Volume { index: 2 },
            layer: 3,
            found: Some("sha256:x".into()),
        };
        let e = crossed(DriverError::storage("here", "no").with_unaccepted(unaccepted.clone()));
        assert!(matches!(e.kind, DriverErrorKind::Storage));
        assert_eq!(e.unaccepted.as_deref(), Some(&unaccepted));
        for (kind, expected) in [
            (DriverErrorKind::Unclaimed, FailureKind::Unclaimed),
            (DriverErrorKind::Claimed, FailureKind::Claimed),
        ] {
            let StorageError::Failed { failure } =
                StorageError::from(DriverError::of("here", kind, "no tenant"));
            assert_eq!(failure.kind, expected);
            let e = failure.into_error("there");
            assert_eq!(e.message(), "no tenant");
            assert!(matches!(
                (expected, e.kind),
                (FailureKind::Unclaimed, DriverErrorKind::Unclaimed)
                    | (FailureKind::Claimed, DriverErrorKind::Claimed)
            ));
        }
        let e = crossed(DriverError::refused(
            "here",
            velarx_types::ImageError::Manifest("no".into()),
        ));
        assert!(matches!(e.kind, DriverErrorKind::Storage));
    }
}
