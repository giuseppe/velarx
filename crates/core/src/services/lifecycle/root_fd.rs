// SPDX-License-Identifier: Apache-2.0
//! The descriptors and plans of the root file system and of the image mounts
//! (`--mount type=image`) of a container at a start: what the storage driver
//! answers to [`velarx_graph::ContainerRoots::roots`], made into mounts, checked, and written
//! in the bundle for the monitor to read.
//!
//! The monitor uses a descriptor (`RootfsPlan::MountFd`) once, for the start of
//! the monitor that got it.  So the engine never keeps one: at every start of a
//! container (a start after a stop, a restore, a start by an engine that was
//! restarted, a container that is made in its monitor again) it asks the driver
//! once for the root and all the image mounts, and passes the descriptors that
//! come with the answer.  The plan files of the bundle say what the engine
//! needs to go on across a restart of its process (that the root is a
//! descriptor the driver hands over); they hold no descriptor and no path of a
//! mount, and every start writes all of them again from the answer, so a plan
//! of an earlier start is never read.
//!
//! Every answer is checked before the monitor sees it (fail closed): a
//! descriptor exactly for a mount plan, and the mapping: `Mount` only when the
//! engine allowed the monitor to put it on the mount and the plan says it
//! does, `None` never when a mapping was asked, and `Applied` never when none
//! was.

use super::{ContainerError, ContainerResult};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use velarx_fuse::plan::RootfsPlan;
use velarx_graph::{
    IdmapDone, LabelDone, MountRequest, Mounts, MountsRequest, Rootfs, Server, Unaccepted,
    VerityAsk, VerityDone,
};
use velarx_wire::chain::Chain;

fn invalid(why: String) -> ContainerError {
    ContainerError::InvalidArgument(why)
}

/// What the engine asked of one mount, for the check of the answer.
#[derive(Debug, Clone, Copy)]
pub(in crate::services) struct Ask<'a> {
    /// The container has a user namespace of its own: a mapping was asked.
    pub mapped: bool,
    /// The monitor may put the mapping on the mount.
    pub idmap_mount: bool,
    /// An SELinux label was asked for: the mount may carry it.
    pub label: bool,
    /// The digests are enforced, with those accepted for each layer: a
    /// mount the driver hands over must carry that enforcement.
    pub verity: VerityAsk<'a>,
}

impl<'a> From<&MountRequest<'a>> for Ask<'a> {
    fn from(m: &MountRequest<'a>) -> Self {
        Self {
            mapped: m.mapping.is_some(),
            idmap_mount: m.idmap_mount,
            label: m.label.is_some(),
            verity: m.verity,
        }
    }
}

/// Whether the monitor may put the container's id mapping on a mount: the
/// container has a user namespace of its own (`mapped`; one that runs with the
/// engine's ids has no mapping to put, and the engine's translation of it is the
/// identity of the ids it was granted, which would show every other id as the
/// overflow id) and the engine is root of the initial user namespace (a host
/// file system takes no idmapped mount from anyone else).
pub(in crate::services) fn may_idmap_mounts(mapped: bool) -> bool {
    mapped && velarx_base::ids::rootful().unwrap_or(false)
}

/// Whether the plan of the bundle says that the root file system is a mount
/// descriptor that the driver gives at each start.
pub(in crate::services) fn wants_fd(bundle: &Path) -> ContainerResult<bool> {
    match velarx_fuse::plan::read(bundle, "")? {
        Some(RootfsPlan::MountFd(m)) => {
            // (an index no monitor gets is no plan, whoever wrote the file)
            m.validate().map_err(|why| {
                invalid(format!(
                    "{}: {why}",
                    velarx_fuse::plan::file(bundle, "").display()
                ))
            })?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// One more image mount of a container at its create, `planned` as the driver
/// says it will be: a mount the driver hands over as a descriptor is counted in
/// `count`, and one more than a monitor takes is refused now, before the
/// container exists, not at every start.
pub(in crate::services) fn count_volume_fd(
    driver: &str,
    planned: &velarx_graph::Planned,
    count: &mut usize,
) -> ContainerResult<()> {
    if !matches!(planned.plan, RootfsPlan::MountFd(_)) {
        return Ok(());
    }
    *count += 1;
    if *count > velarx_fuse::plan::MAX_VOLUME_FDS as usize {
        return Err(invalid(format!(
            "--mount type=image: the storage driver {driver} hands over the image mounts as mount descriptors, and a container has at most {} of them",
            velarx_fuse::plan::MAX_VOLUME_FDS
        )));
    }
    Ok(())
}

/// An image mount carries the label that was asked, or the driver says it
/// does not: the engine cannot label the files of an image mount itself (all
/// it gets of the mount is a read-only clone at each start), so a mount that
/// is not labelled would be a container that cannot read it.  Failed closed,
/// naming the driver.
fn volume_label(driver: &str, what: &str, ask_label: bool, done: LabelDone) -> ContainerResult<()> {
    if velarx_answer_core::label_missing(ask_label, done != LabelDone::None) {
        return Err(invalid(format!(
            "the storage driver {driver} does not put the container's SELinux label on the {what}, and the engine cannot label it afterwards (the container could not read it): use a driver that labels image mounts (a mount with `context=`, or labelled files), or run the container without a label"
        )));
    }
    Ok(())
}

/// The label of an image mount at its create: the driver's `planned` carries
/// what was asked (`label`) or the create is refused.
pub(in crate::services) fn require_volume_label(
    driver: &str,
    planned: &velarx_graph::Planned,
    label: Option<&str>,
) -> ContainerResult<()> {
    volume_label(driver, "image mount", label.is_some(), planned.label)
}

/// The plan of an answer as the monitor reads it: the driver's, with the
/// mapping the monitor puts on the mount said by the answer (`Mount`, and no
/// other), whether a server's pidfd follows the mount's descriptor and
/// whether a lease does (the answer has one), whatever flags the driver set
/// in its plan.
pub(in crate::services) fn plan_of(
    plan: &RootfsPlan,
    idmap: IdmapDone,
    server: Option<&Server>,
    lease: bool,
) -> RootfsPlan {
    let RootfsPlan::MountFd(m) = plan;
    RootfsPlan::MountFd(velarx_fuse::plan::MountFd {
        idmap: velarx_answer_core::plan_idmap(idmap_of(idmap)),
        server: server.is_some_and(|s| s.pidfd().is_some()),
        served: matches!(server, Some(Server::Monitor)),
        lease,
        ..*m
    })
}

/// The descriptors a mount of the answer is passed with: its own, then its
/// server's pidfd and its lease if it has them (the monitor finds them
/// after the mount's, in that order).
fn with_followers(
    fd: OwnedFd,
    server: Option<OwnedFd>,
    lease: Option<OwnedFd>,
) -> Vec<Arc<OwnedFd>> {
    std::iter::once(fd)
        .chain(server)
        .chain(lease)
        .map(Arc::new)
        .collect()
}

fn idmap_of(done: IdmapDone) -> velarx_answer_core::Idmap {
    match done {
        IdmapDone::None => velarx_answer_core::Idmap::None,
        IdmapDone::Applied => velarx_answer_core::Idmap::Applied,
        IdmapDone::Mount => velarx_answer_core::Idmap::Mount,
    }
}

/// The answer's mapping against what was asked.
fn check_idmap(
    short: &str,
    driver: &str,
    what: &str,
    ask: &Ask,
    r: &Rootfs,
) -> ContainerResult<()> {
    use velarx_answer_core::IdmapRefused as No;
    let plan_maps = matches!(&r.plan, RootfsPlan::MountFd(m) if m.idmap);
    let asked = velarx_answer_core::AskedIds {
        mapped: ask.mapped,
        idmap_mount: ask.idmap_mount,
        label: ask.label,
    };
    let refused = velarx_answer_core::check_idmap(
        asked,
        plan_maps,
        idmap_of(r.idmap),
        r.label != LabelDone::None,
    );
    let Err(why) = refused else {
        return Ok(());
    };
    Err(invalid(match why {
        No::LabelNotAsked => format!(
            "container {short}: the storage driver {driver} says it put an SELinux label on the {what}, and none was asked"
        ),
        No::MountNotAllowed => format!(
            "container {short}: the storage driver {driver} left the id mapping of the {what} to the monitor, which it was not asked to do (the container has no user namespace of its own, or the engine is not root of the initial one)"
        ),
        No::MountNotPlanned => format!(
            "container {short}: the storage driver {driver} left the id mapping of the {what} to the monitor, and its plan does not ask the monitor to put one on the mount"
        ),
        No::NoneForMapped => format!(
            "container {short}: the container has a user namespace and the storage driver {driver} maps no ids of its {what}: the files would show the owners of the image"
        ),
        No::AppliedNotAsked => format!(
            "container {short}: the storage driver {driver} says it mapped the ids of the {what}, and no mapping was asked (the container has no user namespace of its own)"
        ),
        No::AppliedAndPlanned => format!(
            "container {short}: the plan of the {what} of the storage driver {driver} asks the monitor to map the ids, and the driver says it did"
        ),
    }))
}

/// The answer for a mount against what was asked: the id mapping and the
/// enforcement of the digests.
pub(in crate::services) fn check_answer(
    short: &str,
    driver: &str,
    what: &str,
    ask: &Ask,
    r: &Rootfs,
) -> ContainerResult<()> {
    check_idmap(short, driver, what, ask, r)?;
    check_verity(short, driver, what, ask, r)
}

/// What enforces the digests of an accepted mount, for the chain of trust and
/// the monitor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Enforcement {
    pub verity: VerityDone,
    /// With `verity` not `None`: the digest measured on the EROFS image of
    /// each layer, the lowest first.
    pub measured: Vec<String>,
}

/// What a mount that was checked (`check_verity`) enforces.
fn enforcement(r: &Rootfs) -> Enforcement {
    Enforcement {
        verity: r.verity,
        measured: r.measured.clone(),
    }
}

/// What a start passes on of the checked answer of the driver: the
/// descriptors for the monitor, and what enforces the digests of the root
/// and of each image mount (in the order they were asked).
#[derive(Debug)]
pub struct Accepted {
    pub fds: Vec<Arc<OwnedFd>>,
    pub root: Option<Enforcement>,
    pub volumes: Vec<Enforcement>,
}

/// The answer's enforcement of the digests against what was asked, and its
/// serving process.  A mount the driver hands over as a descriptor carries
/// the enforcement when the digests are enforced: the monitor cannot measure
/// what it did not mount, so a mount that says none is refused, and the
/// digests the driver says it measured must be some the manifest's lists
/// accept, layer by layer (the engine does not take a bare claim).
fn check_verity(
    short: &str,
    driver: &str,
    what: &str,
    ask: &Ask,
    r: &Rootfs,
) -> ContainerResult<()> {
    use velarx_answer_core::VerityRefused as No;
    let (enforce, accepted): (bool, &[Vec<String>]) = match ask.verity {
        VerityAsk::Off => (false, &[]),
        VerityAsk::Enforce { accepted } => (true, accepted),
    };
    let bytes = |s: &String| s.as_bytes().to_vec();
    let accepted_bytes: Vec<Vec<Vec<u8>>> = accepted
        .iter()
        .map(|layer| layer.iter().map(bytes).collect())
        .collect();
    let measured: Vec<Vec<u8>> = r.measured.iter().map(bytes).collect();
    let refused = velarx_answer_core::check_verity(
        enforce,
        &accepted_bytes,
        r.verity.done(),
        &measured,
        (r.fd.is_some(), r.server.is_some(), r.lease.is_some()),
    );
    let Err(why) = refused else {
        return Ok(());
    };
    Err(invalid(match why {
        // (the server is passed to the monitor after the descriptor of the
        // mount it serves: no mount, no place for it)
        No::FollowerWithoutMount => format!(
            "container {short}: the storage driver {driver} gave a process that serves the {what}, or a lease of its images, which is no mount descriptor it hands over: the monitor takes the pidfd of a server and the lease with the mount they are for"
        ),
        No::NotAsked => format!(
            "container {short}: the storage driver {driver} says it enforced the digests of the {what}, and they are not enforced"
        ),
        No::NoneDone => format!(
            "container {short}: the digests are enforced and the storage driver {driver} hands over the {what} as a mount that enforces none: the monitor cannot check what it did not mount"
        ),
        // (a mount checked when a file is opened is checked by the process
        // that serves it, and it gave none: nothing would check the files)
        No::NoServer => format!(
            "container {short}: the storage driver {driver} says a process that serves the {what} checks its digests, and gave none"
        ),
        No::Count => format!(
            "container {short}: the storage driver {driver} measured {} images for the {what}, which has {} layers",
            r.measured.len(),
            accepted.len()
        ),
        No::Unaccepted(n) => format!(
            "container {short}: the storage driver {driver} measured the image of layer {} of the {what} as {}, which the digests of the manifest do not accept ({})",
            n + 1,
            r.measured[n],
            accepted[n].join(", ")
        ),
    }))
}

/// The descriptors of the image mounts of a container, after the `first`
/// descriptors already passed (the root file system's): `volumes` are the
/// answers of the driver for this start, by the index of each among the image
/// mounts and with what was asked, and the plan written for the monitor to
/// read in `imagevol/N.rootfs.json` is the answer's: a mount names the place
/// the descriptor has in the list (which depends on whether the root file
/// system has one).  Every mount must be what the monitor can
/// attach, with its descriptor: a volume it cannot is a start that fails
/// here, not one that runs without it.  At most
/// [`velarx_fuse::plan::MAX_VOLUME_FDS`] descriptors.
pub(in crate::services) fn accept_volumes(
    bundle: &Path,
    container: &str,
    driver: &str,
    first: usize,
    mut volumes: Vec<(usize, Ask, Rootfs)>,
) -> ContainerResult<Vec<Arc<OwnedFd>>> {
    let short = &container[..container.len().min(12)];
    volumes.sort_by_key(|(n, _, _)| *n);
    if let Some(w) = volumes.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(invalid(format!(
            "container {short}: the storage driver {driver} gave image mount {} twice",
            w[0].0
        )));
    }
    let descriptors = volumes.iter().filter(|(_, _, r)| r.fd.is_some()).count();
    if descriptors > velarx_fuse::plan::MAX_VOLUME_FDS as usize {
        return Err(invalid(format!(
            "container {short}: the storage driver {driver} gave {descriptors} image mounts as mount descriptors, and a monitor gets at most {}",
            velarx_fuse::plan::MAX_VOLUME_FDS
        )));
    }
    let mut staged = Vec::new();
    for (n, ask, r) in volumes {
        check_answer(short, driver, &format!("image mount {n}"), &ask, &r)?;
        volume_label(driver, &format!("image mount {n}"), ask.label, r.label)
            .map_err(|e| invalid(format!("container {short}: {e}")))?;
        let plan = plan_of(&r.plan, r.idmap, r.server.as_ref(), r.lease.is_some());
        match (plan, r.fd) {
            (RootfsPlan::MountFd(m), Some(fd)) => staged.push((n, m, fd, r.server, r.lease)),
            (RootfsPlan::MountFd(_), None) => {
                return Err(invalid(format!(
                    "container {short}: image mount {n} is a mount that the storage driver {driver} hands over at each start, and it gave none this time: remove the container and create it again"
                )))
            }
        }
    }
    let shapes: Vec<_> = staged
        .iter()
        .map(|(_, _, _, server, lease)| velarx_answer_core::Shape {
            server: server.as_ref().is_some_and(|s| s.pidfd().is_some()),
            lease: lease.is_some(),
        })
        .collect();
    let first = u32::try_from(first).unwrap_or(u32::MAX);
    let places = velarx_answer_core::places(first, &shapes, velarx_fuse::plan::MAX_MOUNT_FDS)
        .map_err(|i| {
            invalid(format!(
                "container {short}: no place for the mount descriptor of image mount {}",
                staged[i].0
            ))
        })?;
    let mut fds = Vec::new();
    let mut plans = Vec::new();
    for ((n, m, fd, server, lease), place) in staged.into_iter().zip(places) {
        let mount = velarx_fuse::plan::MountFd {
            fd_index: place,
            ..m
        };
        plans.push((n, RootfsPlan::MountFd(mount)));
        fds.extend(with_followers(
            fd,
            server.and_then(Server::into_pidfd),
            lease,
        ));
    }
    let dir = bundle.join("imagevol");
    if !plans.is_empty() {
        std::fs::create_dir_all(&dir)?;
    }
    for (n, plan) in &plans {
        velarx_fuse::plan::write(&dir, &format!("{n}."), plan)?;
    }
    Ok(fds)
}

/// The descriptors to pass to the monitor for the root `fresh` that the driver
/// `driver` made for this start, and the plan written in the bundle for the
/// monitor to read (its index may have changed).  `expects_fd` is whether the
/// plan of the bundle says `mount-fd`: the driver must still give a mount then,
/// and must not when it does not say so (the store was changed, or the driver
/// was), and the start fails rather than running the container on a root the
/// plan file did not say.
pub(in crate::services) fn accept_root(
    bundle: &Path,
    container: &str,
    driver: &str,
    expects_fd: bool,
    ask: &Ask,
    fresh: Rootfs,
) -> ContainerResult<Vec<Arc<OwnedFd>>> {
    let short = &container[..container.len().min(12)];
    check_answer(short, driver, "root file system", ask, &fresh)?;
    let plan = plan_of(
        &fresh.plan,
        fresh.idmap,
        fresh.server.as_ref(),
        fresh.lease.is_some(),
    );
    let (server, lease) = (fresh.server, fresh.lease);
    let fds = match (&plan, fresh.fd, expects_fd) {
        (RootfsPlan::MountFd(m), Some(fd), true) => {
            // (the monitor gets the root's descriptor first)
            if m.fd_index != 0 {
                return Err(invalid(format!(
                    "container {short}: the storage driver {driver} gave the root file system as the mount descriptor {}, and only one is passed to the monitor (the index must be 0)",
                    m.fd_index
                )));
            }
            with_followers(fd, server.and_then(Server::into_pidfd), lease)
        }
        (RootfsPlan::MountFd(_), None, _) => {
            return Err(invalid(format!(
                "container {short}: the root file system is a mount that the storage driver {driver} hands over at each start, and it gave none this time: the container cannot start (the driver was changed, or it cannot make the mount again); remove the container and create it again"
            )))
        }
        (RootfsPlan::MountFd(_), Some(_), false) => {
            return Err(invalid(format!(
                "container {short}: its bundle says that the root file system is not a mount that the storage driver {driver} hands over, and the driver now makes one: the store was modified or the driver was changed; remove the container and create it again"
            )))
        }
    };
    velarx_fuse::plan::write(bundle, "", &plan)?;
    Ok(fds)
}

/// Everything a start asked of the driver (`root`: the root file system with
/// whether the plan of the bundle says it is a mount; none for a `--rootfs` or
/// a root nothing is asked of, `volumes`: the image mounts by index) checked and
/// written in the bundle, and the descriptors for the monitor, the root's
/// first, then the volumes' in the order of their index.
pub(in crate::services) fn accept_mounts(
    bundle: &Path,
    container: &str,
    driver: &str,
    root: Option<(&Ask, bool)>,
    volumes: &[(usize, Ask)],
    answer: Mounts,
) -> ContainerResult<Accepted> {
    let short = &container[..container.len().min(12)];
    let wrong = |what: &str| {
        invalid(format!(
            "container {short}: the storage driver {driver} answered {what}"
        ))
    };
    if answer.volumes.len() != volumes.len() {
        return Err(wrong(&format!(
            "{} image mounts for the {} asked",
            answer.volumes.len(),
            volumes.len()
        )));
    }
    let root_enforced = answer.root.as_ref().map(enforcement);
    let volumes_enforced = answer.volumes.iter().map(enforcement).collect();
    let mut fds = match (root, answer.root) {
        (None, None) => Vec::new(),
        (Some((ask, expects_fd)), Some(r)) => {
            accept_root(bundle, container, driver, expects_fd, ask, r)?
        }
        (Some(_), None) => return Err(wrong("no root file system, which was asked")),
        (None, Some(_)) => return Err(wrong("a root file system, which was not asked")),
    };
    let vols = volumes
        .iter()
        .zip(answer.volumes)
        .map(|((n, ask), r)| (*n, *ask, r))
        .collect();
    let more = accept_volumes(bundle, container, driver, fds.len(), vols)?;
    fds.extend(more);
    Ok(Accepted {
        fds,
        root: root_enforced,
        volumes: volumes_enforced,
    })
}

/// What a start has to ask the driver for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::services) struct Needs {
    /// The root file system: its plan is a mount the driver hands over.
    /// Never for a `--rootfs`, whose root is the user's directory.
    pub expects_fd: bool,
}

/// What a start asks of the driver, given the bundle's plan of the root and the
/// number of image mounts of the container: none (`None`) when the root is
/// nothing the driver hands over and the container has no image mount.  **The
/// image mounts are asked for whatever the root is** (a `--rootfs` as well as
/// a mount): the mounts the driver makes for them
/// are descriptors of this start, written in the bundle whatever the plan of
/// the root is.
pub(in crate::services) fn needs(
    bundle: &Path,
    from_layers: bool,
    image_mounts: usize,
) -> ContainerResult<Option<Needs>> {
    let expects_fd = from_layers && wants_fd(bundle)?;
    Ok((expects_fd || image_mounts > 0).then_some(Needs { expects_fd }))
}

/// The one call of a start: the driver's answer for `root` and `volumes` (the
/// image mounts, in the order of their index), checked and written in the
/// bundle, and the descriptors for the monitor.  `root` carries whether the
/// plan of the bundle says the root is a mount.  `chains` are the chains of
/// trust of the mounts asked, the root first: the links of the layers of an
/// enforced mount are said on them from the answer, or the layer whose image
/// the driver did not accept.
pub fn start_mounts(
    driver: &dyn velarx_graph::StorageDriver,
    bundle: &Path,
    container: &velarx_graph::Writable,
    root: Option<(MountRequest<'_>, bool)>,
    volumes: Vec<MountRequest<'_>>,
    chains: &[Option<Chain>],
) -> ContainerResult<Accepted> {
    ask_mounts(driver, root, volumes, chains)?.stack(driver, bundle, container, chains)
}

/// The first half of [`start_mounts`]: the driver answered, nothing is
/// stacked, so that the caller can serve what waits for a server.
pub(in crate::services) struct Asking<'r> {
    req: MountsRequest<'r>,
    root_ask: Option<(Ask<'r>, bool)>,
    volume_asks: Vec<(usize, Ask<'r>)>,
    answer: crate::storage_driver::overlay::Asked,
}

/// The error of a mount of `req` as the engine says it, with the link of the
/// chain it broke.
fn refused(
    req: &MountsRequest<'_>,
    chains: &[Option<Chain>],
    e: velarx_graph::DriverError,
) -> ContainerError {
    if let Some(u) = &e.unaccepted {
        say_unaccepted(req, chains, u);
    }
    velarx_types::ImageError::from(e).into()
}

/// Ask the driver for the mounts of a start ([`start_mounts`]).
pub(in crate::services) fn ask_mounts<'r>(
    driver: &dyn velarx_graph::StorageDriver,
    root: Option<(MountRequest<'r>, bool)>,
    volumes: Vec<MountRequest<'r>>,
    chains: &[Option<Chain>],
) -> ContainerResult<Asking<'r>> {
    let root_ask = root
        .as_ref()
        .map(|(m, expects_fd)| (Ask::from(m), *expects_fd));
    let volume_asks: Vec<_> = volumes
        .iter()
        .enumerate()
        .map(|(n, v)| (n, Ask::from(v)))
        .collect();
    let req = velarx_graph::MountsRequest {
        root: root.map(|(m, _)| m),
        volumes,
    };
    let answer =
        crate::storage_driver::overlay::ask(driver, &req).map_err(|e| refused(&req, chains, e))?;
    Ok(Asking {
        req,
        root_ask,
        volume_asks,
        answer,
    })
}

impl Asking<'_> {
    /// See [`crate::storage_driver::overlay::Asked::take_waiting`].
    pub(in crate::services) fn take_waiting(&mut self) -> Vec<velarx_wire::fsserve::FsJob> {
        self.answer.take_waiting()
    }

    /// The second half of [`start_mounts`]: the overlays, checked and written
    /// in the bundle.
    pub(in crate::services) fn stack(
        self,
        driver: &dyn velarx_graph::StorageDriver,
        bundle: &Path,
        container: &velarx_graph::Writable,
        chains: &[Option<Chain>],
    ) -> ContainerResult<Accepted> {
        let Asking {
            req,
            root_ask,
            volume_asks,
            answer,
        } = self;
        let answer = answer
            .stack(driver, &req)
            .map_err(|e| refused(&req, chains, e))?;
        let accepted = accept_mounts(
            bundle,
            container.id(),
            driver.name(),
            root_ask.as_ref().map(|(a, e)| (a, *e)),
            &volume_asks,
            answer,
        )?;
        say_measured(&req, chains, &accepted);
        Ok(accepted)
    }
}

/// The mounts of `req`, the root first: the order of the chains of a start.
fn asked<'r>(req: &'r MountsRequest<'_>) -> impl Iterator<Item = &'r MountRequest<'r>> {
    req.root.iter().chain(&req.volumes)
}

/// The link that broke on the chain of the mount whose layer `u` the driver
/// did not accept.
fn say_unaccepted(req: &MountsRequest<'_>, chains: &[Option<Chain>], u: &Unaccepted) {
    let Some((m, Some(chain))) = asked(req).zip(chains).find(|(m, _)| m.purpose == u.purpose)
    else {
        return;
    };
    // (the layer is the driver's word: one the request has not is no link)
    let VerityAsk::Enforce { accepted } = m.verity else {
        return;
    };
    if let Some(accepted) = u.layer.checked_sub(1).and_then(|i| accepted.get(i)) {
        chain.layer_broken(u.layer, accepted, || u.found.clone());
    }
}

/// The links of the layers of each enforced mount of the accepted answer,
/// the top layer first as the overlay lists them: the blob of each layer
/// (the one its descriptor names, else its key) to the digest the driver
/// measured on its image, which the check of the answer held to the
/// manifest's.  Where the overlay follows the stubs of the lowest layer only,
/// the files of the others are the server's to check.
fn say_measured(req: &MountsRequest<'_>, chains: &[Option<Chain>], accepted: &Accepted) {
    let enforced = accepted.root.iter().chain(&accepted.volumes);
    for ((m, chain), e) in asked(req).zip(chains).zip(enforced) {
        let Some(chain) = chain else {
            continue;
        };
        if e.verity == VerityDone::None {
            continue;
        }
        let blobs = m.image.layer_blobs();
        for (i, (layer, measured)) in m.layers.iter().zip(&e.measured).enumerate().rev() {
            let blob = blobs
                .get(i)
                .map_or_else(|| layer.key.to_string(), Clone::clone);
            chain.layer_measured(i + 1, &blob, measured);
        }
        if e.verity == VerityDone::OnOpen {
            chain.files_by_fuse(m.layers.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_fuse::plan::MountFd;
    use velarx_graph::IdmapDone;

    fn mfd(fd_index: u32, idmap: bool) -> MountFd {
        MountFd {
            server: false,
            served: false,
            lease: false,
            fd_index,
            idmap,
        }
    }

    /// A container with no user namespace of its own.
    const PLAIN: Ask = Ask {
        verity: VerityAsk::Off,
        mapped: false,
        idmap_mount: false,
        label: false,
    };

    /// What a driver gives: a new descriptor of the directory `root` at every
    /// call (a driver that mounts gives a new detached clone, which needs a
    /// privilege the unit tests do not take: the plan and the descriptor are
    /// what is looked at here).
    fn driver_root(root: &Path) -> Rootfs {
        let fd = rustix::fs::open(
            root,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        Rootfs {
            fd: Some(fd),
            ..Rootfs::from(RootfsPlan::MountFd(mfd(0, false)))
        }
    }

    fn bundle(plan: &RootfsPlan) -> tempfile::TempDir {
        let b = tempfile::tempdir().unwrap();
        velarx_fuse::plan::write(b.path(), "", plan).unwrap();
        b
    }

    /// An image mount that is not labelled while a label was asked is refused,
    /// at create and at a start, naming the driver; with the label done (the
    /// mount's `context=`, the files), or none asked, it is accepted.
    #[test]
    fn an_image_mount_that_is_not_labelled_is_refused() {
        let planned = |label| velarx_graph::Planned {
            plan: RootfsPlan::MountFd(mfd(0, false)),
            idmap: IdmapDone::None,
            label,
        };
        let none = planned(LabelDone::None);
        let e = require_volume_label(
            "composefs",
            &none,
            Some("system_u:object_r:container_file_t:s0"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("driver composefs") && e.contains("SELinux label"),
            "{e}"
        );
        require_volume_label("composefs", &none, None).unwrap();
        for done in [LabelDone::Files, LabelDone::MountContext] {
            require_volume_label("composefs", &planned(done), Some("l")).unwrap();
        }
        // and at a start
        let d = tempfile::tempdir().unwrap();
        let b = bundle(&RootfsPlan::MountFd(mfd(0, false)));
        let asked = Ask {
            label: true,
            ..PLAIN
        };
        let e = accept_volumes(
            b.path(),
            "0123456789abcdef",
            "composefs",
            0,
            vec![(0, asked, driver_root(d.path()))],
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("does not put the container's SELinux label"),
            "{e}"
        );
        let mut labelled = driver_root(d.path());
        labelled.label = LabelDone::Files;
        accept_volumes(
            b.path(),
            "0123456789abcdef",
            "composefs",
            0,
            vec![(0, asked, labelled)],
        )
        .unwrap();
    }

    #[test]
    fn only_a_mount_fd_plan_asks_the_driver() {
        let none = tempfile::tempdir().unwrap();
        assert!(!wants_fd(none.path()).unwrap(), "a --rootfs has no plan");
        let m = bundle(&RootfsPlan::MountFd(mfd(0, false)));
        assert!(wants_fd(m.path()).unwrap());
        // an index no monitor gets is an error that names it
        let beyond = bundle(&RootfsPlan::MountFd(mfd(99, false)));
        let e = wants_fd(beyond.path()).unwrap_err().to_string();
        assert!(e.contains("fd_index 99"), "{e}");
    }

    #[test]
    fn every_start_has_a_descriptor_of_its_own() {
        let root = tempfile::tempdir().unwrap();
        let b = bundle(&RootfsPlan::MountFd(mfd(0, false)));
        let mut seen = Vec::new();
        // start, stop, start again, an engine that knows nothing of the
        // earlier ones (only the bundle), a restore: each asks the driver
        for _ in 0..4 {
            assert!(wants_fd(b.path()).unwrap());
            let fds = accept_root(
                b.path(),
                "0123456789abcdef",
                "test",
                true,
                &PLAIN,
                driver_root(root.path()),
            )
            .unwrap();
            assert_eq!(fds.len(), 1);
            seen.push(fds);
        }
        // (descriptors that are all open at once are different ones)
        let mut raw: Vec<_> = seen
            .iter()
            .map(|f| std::os::fd::AsRawFd::as_raw_fd(&*f[0]))
            .collect();
        raw.sort_unstable();
        raw.dedup();
        assert_eq!(raw.len(), 4);
        for f in &seen {
            let st = rustix::fs::fstat(f[0].as_fd()).unwrap();
            assert_eq!(
                rustix::fs::FileType::from_raw_mode(st.st_mode),
                rustix::fs::FileType::Directory
            );
        }
        // the plan the monitor reads is the one the driver made now
        assert_eq!(
            velarx_fuse::plan::read(b.path(), "").unwrap(),
            Some(RootfsPlan::MountFd(mfd(0, false)))
        );
    }

    /// A bundle with the plan of a kind this version does not have (a
    /// `composefs` plan, made by an engine before the storage driver handed
    /// the root over as a mount) is invalid: the start fails, naming the file
    /// and the kind, and nothing is written.
    #[test]
    fn a_composefs_plan_in_a_bundle_is_invalid() {
        let b = tempfile::tempdir().unwrap();
        let file = velarx_fuse::plan::file(b.path(), "");
        std::fs::write(&file, br#"{"kind":"composefs","layers":[],"image_id":"i"}"#).unwrap();
        for e in [
            wants_fd(b.path()).unwrap_err().to_string(),
            needs(b.path(), true, 0).unwrap_err().to_string(),
        ] {
            assert!(e.contains("rootfs.json") && e.contains("composefs"), "{e}");
        }
        let root = tempfile::tempdir().unwrap();
        // (a driver answer does not repair it: the bundle is read first)
        assert!(needs(b.path(), true, 2).is_err());
        assert!(std::fs::read(&file)
            .unwrap()
            .starts_with(b"{\"kind\":\"composefs\""));
        drop(root);
    }

    #[test]
    fn a_driver_that_gives_no_descriptor_is_said() {
        let b = bundle(&RootfsPlan::MountFd(mfd(0, false)));
        let e = accept_root(
            b.path(),
            "0123456789abcdef",
            "test",
            true,
            &PLAIN,
            Rootfs::from(RootfsPlan::MountFd(mfd(0, false))),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("container 0123456789ab"), "{e}");
        assert!(e.contains("storage driver test"), "{e}");
        assert!(e.contains("gave none"), "{e}");
        assert!(
            e.contains("remove the container and create it again"),
            "{e}"
        );
    }

    #[test]
    fn a_descriptor_the_plan_does_not_name_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let b = bundle(&RootfsPlan::MountFd(mfd(0, false)));
        let mut r = driver_root(root.path());
        r.plan = RootfsPlan::MountFd(mfd(1, false));
        let e = accept_root(b.path(), "c", "test", true, &PLAIN, r)
            .unwrap_err()
            .to_string();
        assert!(e.contains("must be 0"), "{e}");
        // (nothing was written over the plan)
        assert_eq!(
            velarx_fuse::plan::read(b.path(), "").unwrap(),
            Some(RootfsPlan::MountFd(mfd(0, false)))
        );
    }

    fn volume(plan: MountFd, root: &Path) -> Rootfs {
        let mut r = driver_root(root);
        r.idmap = if plan.idmap {
            IdmapDone::Mount
        } else {
            IdmapDone::None
        };
        r.plan = RootfsPlan::MountFd(plan);
        r
    }

    /// `accept_volumes` for a container whose mapping the monitor may put on a
    /// mount when the answer says so.
    fn accept_volumes_t(
        bundle: &Path,
        container: &str,
        driver: &str,
        first: usize,
        v: Vec<(usize, Rootfs)>,
    ) -> ContainerResult<Vec<Arc<OwnedFd>>> {
        let ask = Ask {
            label: false,
            mapped: false,
            idmap_mount: true,
            verity: VerityAsk::Off,
        };
        accept_volumes(
            bundle,
            container,
            driver,
            first,
            v.into_iter().map(|(n, r)| (n, ask, r)).collect(),
        )
    }

    #[test]
    fn image_mounts_get_the_places_after_the_root_in_the_order_of_their_index() {
        let root = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        // (the driver answers in any order, and names any place: the engine
        // numbers them by the list it passes)
        let vols = vec![
            (2, volume(mfd(9, true), root.path())),
            (0, volume(mfd(9, false), root.path())),
        ];
        let fds = accept_volumes_t(b.path(), "0123456789abcdef", "test", 1, vols).unwrap();
        assert_eq!(fds.len(), 2);
        let read = |n: usize| {
            velarx_fuse::plan::read(&b.path().join("imagevol"), &format!("{n}."))
                .unwrap()
                .unwrap()
        };
        assert_eq!(read(0), RootfsPlan::MountFd(mfd(1, false)));
        assert_eq!(read(2), RootfsPlan::MountFd(mfd(2, true)));
        // a root that is not a mount has no descriptor: the first place is 0
        let b2 = tempfile::tempdir().unwrap();
        let one = vec![(0, volume(mfd(5, false), root.path()))];
        accept_volumes_t(b2.path(), "c", "test", 0, one).unwrap();
        assert_eq!(
            velarx_fuse::plan::read(&b2.path().join("imagevol"), "0.").unwrap(),
            Some(RootfsPlan::MountFd(mfd(0, false)))
        );
    }

    #[test]
    fn an_image_mount_that_is_not_a_usable_descriptor_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let plain = mfd(1, false);
        let e = |v: Vec<(usize, Rootfs)>, first: usize| {
            accept_volumes_t(b.path(), "0123456789abcdef", "test", first, v)
                .unwrap_err()
                .to_string()
        };
        let none = Rootfs::from(RootfsPlan::MountFd(plain));
        let msg = e(vec![(0, none)], 1);
        assert!(
            msg.contains("gave none") && msg.contains("create it again"),
            "{msg}"
        );
        let twice = vec![
            (1, volume(plain, root.path())),
            (1, volume(plain, root.path())),
        ];
        assert!(e(twice, 1).contains("image mount 1 twice"));
        let sixteen: Vec<_> = (0..16).map(|n| (n, volume(plain, root.path()))).collect();
        let msg = e(sixteen, 1);
        assert!(msg.contains("at most 15"), "{msg}");
        let fifteen: Vec<_> = (0..15).map(|n| (n, volume(plain, root.path()))).collect();
        assert_eq!(
            accept_volumes_t(b.path(), "c", "test", 1, fifteen)
                .unwrap()
                .len(),
            15
        );
        // (no place left in the monitor's 48)
        let two = vec![
            (0, volume(plain, root.path())),
            (1, volume(plain, root.path())),
        ];
        assert!(e(two, 47).contains("no place"));
        // a mount with a server takes the place after its own for the pidfd
        let served = |n: usize| {
            let mut r = volume(plain, root.path());
            r.server = Some(Server::Process(
                rustix::fs::open(
                    root.path(),
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .unwrap(),
            ));
            (n, r)
        };
        let fds = accept_volumes_t(b.path(), "c", "test", 1, vec![served(0), served(1)]).unwrap();
        assert_eq!(fds.len(), 4, "a mount and a pidfd, twice");
        let plans: Vec<_> = (0..2)
            .map(|n| velarx_fuse::plan::read(&b.path().join("imagevol"), &format!("{n}.")).unwrap())
            .collect();
        assert_eq!(
            plans,
            [
                Some(RootfsPlan::MountFd(MountFd {
                    fd_index: 1,
                    idmap: false,
                    server: true,
                    served: false,
                    lease: false
                })),
                Some(RootfsPlan::MountFd(MountFd {
                    fd_index: 3,
                    idmap: false,
                    server: true,
                    served: false,
                    lease: false
                })),
            ],
            "the second mount is after the first one's pidfd"
        );
        let e = e(vec![served(0)], 47);
        assert!(e.contains("no place"), "the pidfd needs a place too: {e}");
    }

    // the engine's start with a driver that has image volumes

    use crate::storage_driver::conformance::VolumeFake;
    use crate::storage_driver::{
        IdmapWay, Prefs, Purpose, StorageDriver, VerityAsk, Writable, WritableOptions,
    };
    use velarx_db::ImageRecord;
    use velarx_graph::MountsRequest;
    use velarx_types::digest::{Algorithm, Digest};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn image() -> ImageRecord {
        ImageRecord {
            id: "img".into(),
            manifest_digest: Digest::of(Algorithm::Sha256, b"manifest"),
            config_digest: Digest::of(Algorithm::Sha256, b"config"),
            created_at: String::new(),
            ..Default::default()
        }
    }

    fn mapping() -> velarx_fuse::IdTranslate {
        let one = || {
            vec![velarx_proto::pod::IdMapping {
                container_id: 0,
                host_id: 100_000,
                size: 65_536,
            }]
        };
        velarx_fuse::IdTranslate {
            uid: one(),
            gid: one(),
            squash: false,
        }
    }

    /// A container, its bundle and the test driver (the composefs driver
    /// with the volumes of a test-only wrapper: the root is a descriptor of
    /// the layer).
    struct Start {
        _dir: tempfile::TempDir,
        driver: Arc<dyn StorageDriver>,
        bundle: std::path::PathBuf,
        w: Writable,
        image: ImageRecord,
    }

    impl Start {
        async fn new(ways: Prefs<IdmapWay>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let inner = crate::storage_driver::composefs::driver_for_tests(dir.path()).await;
            let driver: Arc<dyn StorageDriver> = Arc::new(VolumeFake::new(Arc::new(inner), ways));
            let bundle = dir.path().join("bundle");
            std::fs::create_dir_all(&bundle).unwrap();
            let w = Writable::new(ID, &bundle);
            driver
                .writable_create(&w, None, &WritableOptions::default(), None)
                .unwrap();
            Self {
                _dir: dir,
                driver,
                bundle,
                w,
                image: image(),
            }
        }

        fn ask<'a>(
            &'a self,
            purpose: Purpose,
            mapping: Option<&'a velarx_fuse::IdTranslate>,
            idmap_mount: bool,
        ) -> MountRequest<'a> {
            MountRequest {
                translate: None,
                container: &self.w,
                purpose,
                image: &self.image,
                layers: &[],
                mapping,
                idmap_mount,
                label: None,
                verity: VerityAsk::Off,
                volatile: false,
            }
        }

        /// What `create` does: the driver makes the volumes, and the plans of
        /// the root and of each volume are written from the answer (the
        /// descriptors are dropped: the start asks again).
        fn create(&self, volumes: u32, root_plan: bool) {
            for n in 0..volumes {
                self.driver
                    .image_volume_create(&self.ask(Purpose::Volume { index: n }, None, false))
                    .unwrap();
            }
            let answer = crate::storage_driver::overlay::mounts(
                &*self.driver,
                &MountsRequest {
                    root: root_plan.then(|| self.ask(Purpose::Root, None, false)),
                    volumes: (0..volumes)
                        .map(|n| self.ask(Purpose::Volume { index: n }, None, false))
                        .collect(),
                },
            )
            .unwrap();
            if let Some(r) = &answer.root {
                velarx_fuse::plan::write(&self.bundle, "", &plan_of(&r.plan, r.idmap, None, false))
                    .unwrap();
            }
            std::fs::create_dir_all(self.bundle.join("imagevol")).unwrap();
            for (n, v) in answer.volumes.iter().enumerate() {
                velarx_fuse::plan::write(
                    &self.bundle.join("imagevol"),
                    &format!("{n}."),
                    &plan_of(&v.plan, v.idmap, None, false),
                )
                .unwrap();
            }
        }

        /// What `fresh_mounts` does for a container of `volumes` image mounts
        /// (root: made of layers, or a `--rootfs` when not), with the mapping
        /// the container has and what the monitor may do with it.
        fn start(
            &self,
            volumes: u32,
            from_layers: bool,
            mapping: Option<&velarx_fuse::IdTranslate>,
            idmap_mount: bool,
        ) -> ContainerResult<Vec<Arc<OwnedFd>>> {
            let Some(needs) = needs(&self.bundle, from_layers, volumes as usize)? else {
                return Ok(Vec::new());
            };
            let root = needs.expects_fd.then(|| {
                (
                    self.ask(Purpose::Root, mapping, idmap_mount),
                    needs.expects_fd,
                )
            });
            let vols = (0..volumes)
                .map(|n| self.ask(Purpose::Volume { index: n }, mapping, idmap_mount))
                .collect();
            start_mounts(&*self.driver, &self.bundle, &self.w, root, vols, &[]).map(|a| a.fds)
        }

        fn plan(&self, volume: Option<u32>) -> Option<RootfsPlan> {
            match volume {
                None => velarx_fuse::plan::read(&self.bundle, ""),
                Some(n) => velarx_fuse::plan::read(&self.bundle.join("imagevol"), &format!("{n}.")),
            }
            .unwrap()
        }
    }

    fn mount_plan(index: u32, idmap: bool) -> Option<RootfsPlan> {
        Some(RootfsPlan::MountFd(mfd(index, idmap)))
    }

    /// Create, start, stop, start again, an engine that was restarted (it knows
    /// only the bundle), a restore: each start has a root and two volumes, each
    /// with a descriptor of its own, the root's first and then the volumes' in
    /// the order of their index, and the plans the monitor reads say where.
    #[tokio::test]
    async fn every_start_has_a_new_descriptor_for_the_root_and_each_volume() {
        let x = Start::new(Prefs::new(&[IdmapWay::DriverMount])).await;
        x.create(2, true);
        let mut held = Vec::new();
        for _ in 0..5 {
            let fds = x.start(2, true, None, false).expect("a start");
            assert_eq!(fds.len(), 3, "the root and the two volumes");
            assert_eq!(x.plan(None), mount_plan(0, false));
            assert_eq!(x.plan(Some(0)), mount_plan(1, false));
            assert_eq!(x.plan(Some(1)), mount_plan(2, false));
            for f in &fds {
                let st = rustix::fs::fstat(f.as_fd()).unwrap();
                assert_eq!(
                    rustix::fs::FileType::from_raw_mode(st.st_mode),
                    rustix::fs::FileType::Directory
                );
            }
            held.extend(fds);
        }
        // (all open at once: all different)
        let mut raw: Vec<_> = held.iter().map(|f| f.as_raw_fd()).collect();
        raw.sort_unstable();
        raw.dedup();
        assert_eq!(raw.len(), 15, "a descriptor of its own at each start");
    }

    /// The image mounts are asked for whatever the root is: a `--rootfs` too
    /// (the early return of the first version asked for them only when the
    /// root was a descriptor too).  They are numbered from 0 when the root
    /// has no descriptor.
    #[tokio::test]
    async fn the_volumes_are_asked_for_whatever_the_root_is() {
        let x = Start::new(Prefs::new(&[IdmapWay::DriverMount])).await;
        x.create(2, false);
        assert_eq!(x.plan(None), None, "a --rootfs has no plan");
        let root_plan = x.plan(None);
        let needs_of = |layers| needs(&x.bundle, layers, 2).unwrap();
        assert_eq!(needs_of(true), Some(Needs { expects_fd: false }));
        assert_eq!(
            needs_of(false),
            Some(Needs { expects_fd: false }),
            "a --rootfs has image mounts too"
        );
        // nothing to ask: a root that is no descriptor and no image mount
        assert_eq!(needs(&x.bundle, true, 0).unwrap(), None);
        for from_layers in [true, false] {
            let fds = x.start(2, from_layers, None, false).unwrap();
            assert_eq!(fds.len(), 2, "one descriptor for each volume");
            assert_eq!(x.plan(Some(0)), mount_plan(0, false));
            assert_eq!(x.plan(Some(1)), mount_plan(1, false));
            assert_eq!(x.plan(None), root_plan, "the root's plan is not touched");
        }
        // no image mounts and no root to ask for: no call at all
        assert!(x.start(0, true, None, false).unwrap().is_empty());
    }

    /// A root that is a mount of the driver is asked at every start; never a
    /// `--rootfs`.  Its image mounts are asked
    /// at every start all the same, numbered from 0, and a plan of the root that
    /// is not asked is not touched.
    #[tokio::test]
    async fn a_mount_root_has_its_volumes_asked() {
        let x = Start::new(Prefs::new(&[IdmapWay::DriverMount])).await;
        x.create(2, true);
        let asked = |layers, n| needs(&x.bundle, layers, n).unwrap();
        assert_eq!(asked(true, 2), Some(Needs { expects_fd: true }));
        assert_eq!(asked(true, 0), Some(Needs { expects_fd: true }));
        assert_eq!(asked(false, 0), None, "never a --rootfs");
        let fds = x.start(2, true, None, false).unwrap();
        assert_eq!(fds.len(), 3);
        assert_eq!(x.plan(None), mount_plan(0, false));
        assert_eq!(x.plan(Some(0)), mount_plan(1, false));
        assert_eq!(x.plan(Some(1)), mount_plan(2, false));
    }

    /// A container with no user namespace of its own asks for no mapping (the
    /// engine's translation of it is the identity of the ids it was granted,
    /// which is no mapping to put on a mount): nothing is mapped, and the plans
    /// say the monitor puts nothing on the mounts, whatever the driver can.
    #[tokio::test]
    async fn a_container_without_a_user_namespace_gets_no_idmap() {
        let x = Start::new(Prefs::new(&[IdmapWay::MonitorMount, IdmapWay::DriverMount])).await;
        x.create(2, true);
        let fds = x.start(2, true, None, false).unwrap();
        assert_eq!(fds.len(), 3);
        for plan in [x.plan(None), x.plan(Some(0)), x.plan(Some(1))] {
            assert!(
                matches!(plan, Some(RootfsPlan::MountFd(m)) if !m.idmap),
                "{plan:?}"
            );
        }
    }

    /// With a user namespace of its own the driver maps: by the monitor
    /// (`idmap: true` in the plan of each volume, and only of the volumes: the
    /// root of the test driver is mapped by the driver) when the engine allows
    /// it and the driver prefers it, by itself when the engine does not (rootless).
    #[tokio::test]
    async fn the_idmap_result_is_what_the_plan_says() {
        let map = mapping();
        let x = Start::new(Prefs::new(&[IdmapWay::MonitorMount, IdmapWay::DriverMount])).await;
        x.create(2, true);
        x.start(2, true, Some(&map), true).unwrap();
        assert_eq!(x.plan(None), mount_plan(0, false));
        assert_eq!(x.plan(Some(0)), mount_plan(1, true));
        assert_eq!(x.plan(Some(1)), mount_plan(2, true));
        // an engine that is not root of the initial user namespace: the driver
        // applies the mapping itself, and the monitor puts none
        x.start(2, true, Some(&map), false).unwrap();
        assert_eq!(x.plan(Some(0)), mount_plan(1, false));
        assert_eq!(x.plan(Some(1)), mount_plan(2, false));
        // a driver with no way to map the ids of a volume: refused at create
        let none = Start::new(Prefs::new(&[])).await;
        let e = none
            .driver
            .image_volume_create(&none.ask(Purpose::Volume { index: 0 }, Some(&map), false))
            .unwrap_err();
        assert!(matches!(e.kind, velarx_graph::DriverErrorKind::Unsupported));
    }

    /// The plan files of an earlier start are never read: each start writes
    /// every volume's again.  A volume of an earlier start (a mount with an
    /// idmap) becomes the mount of this start.
    #[tokio::test]
    async fn the_plans_of_an_earlier_start_are_written_again() {
        let x = Start::new(Prefs::new(&[IdmapWay::DriverMount])).await;
        x.create(2, false);
        let dir = x.bundle.join("imagevol");
        for (n, index, idmap) in [("0.", 5, false), ("1.", 7, true)] {
            velarx_fuse::plan::write(&dir, n, &RootfsPlan::MountFd(mfd(index, idmap))).unwrap();
        }
        x.start(2, false, None, false).unwrap();
        assert_eq!(x.plan(Some(0)), mount_plan(0, false));
        assert_eq!(x.plan(Some(1)), mount_plan(1, false));
    }

    /// The image mounts a driver hands over as descriptors are counted at
    /// create: one more than a monitor takes is refused there.
    #[test]
    fn too_many_descriptor_volumes_are_refused_at_create() {
        let fd = velarx_graph::Planned {
            plan: RootfsPlan::MountFd(mfd(0, false)),
            idmap: IdmapDone::None,
            label: LabelDone::None,
        };
        let mut n = 0;
        for _ in 0..velarx_fuse::plan::MAX_VOLUME_FDS {
            count_volume_fd("d", &fd, &mut n).unwrap();
        }
        assert_eq!(n, velarx_fuse::plan::MAX_VOLUME_FDS as usize);
        let e = count_volume_fd("d", &fd, &mut n).unwrap_err().to_string();
        assert!(
            e.contains(&format!("at most {}", velarx_fuse::plan::MAX_VOLUME_FDS))
                && e.contains("storage driver d"),
            "{e}"
        );
    }

    /// A label that the driver says is on a mount while none was asked is
    /// refused; one that was asked is taken, however it was put.
    #[test]
    fn a_label_that_was_not_asked_is_refused() {
        let b = tempfile::tempdir().unwrap();
        let plan = mfd(0, false);
        let with = |label: LabelDone| {
            let mut r = volume(plan, std::path::Path::new("/"));
            r.label = label;
            r
        };
        let asked = Ask {
            label: true,
            ..PLAIN
        };
        for done in [LabelDone::MountContext, LabelDone::Files] {
            let msg = accept_volumes(b.path(), ID, "test", 1, vec![(0, PLAIN, with(done))])
                .unwrap_err()
                .to_string();
            assert!(msg.contains("none was asked"), "{msg}");
            accept_volumes(b.path(), ID, "test", 1, vec![(0, asked, with(done))]).unwrap();
        }
        // (an asked label that the driver did not put anywhere is the
        // engine's to put on the files of a root, but not of an image mount,
        // which it cannot label: refused)
        let msg = accept_volumes(
            b.path(),
            ID,
            "test",
            1,
            vec![(0, asked, with(LabelDone::None))],
        )
        .unwrap_err()
        .to_string();
        assert!(
            msg.contains("does not put the container's SELinux label"),
            "{msg}"
        );
    }

    /// With the digests enforced a mount the driver hands over must say that
    /// it enforces them, with the digest it measured on every layer, each
    /// one the manifest accepts.
    /// A driver that enforces what was not asked, or hands over a process
    /// that serves what is no mount descriptor, is refused.
    #[test]
    fn a_mount_handed_over_for_enforced_digests_carries_what_it_measured() {
        let b = tempfile::tempdir().unwrap();
        let plan = mfd(0, false);
        let lists = vec![
            vec!["sha256:a1".to_string(), "sha256:a2".to_string()],
            vec!["sha256:b1".to_string()],
        ];
        let enforced = Ask {
            verity: VerityAsk::Enforce { accepted: &lists },
            ..PLAIN
        };
        let kernel = |measured: &[&str]| {
            let mut r = volume(plan, std::path::Path::new("/"));
            r.verity = VerityDone::Kernel;
            r.measured = measured.iter().map(|m| m.to_string()).collect();
            r
        };
        let accept = |ask: Ask, r: Rootfs| {
            accept_volumes(b.path(), ID, "test", 1, vec![(0, ask, r)]).map_err(|e| e.to_string())
        };
        accept(enforced, kernel(&["sha256:a2", "sha256:b1"])).unwrap();
        // not enforced: nothing is said
        let e = accept(PLAIN, kernel(&["sha256:a1", "sha256:b1"])).unwrap_err();
        assert!(e.contains("they are not enforced"), "{e}");
        // a mount that enforces none while they are
        let e = accept(enforced, volume(plan, std::path::Path::new("/"))).unwrap_err();
        assert!(e.contains("enforces none"), "{e}");
        // a digest the manifest does not accept, a layer missing
        let e = accept(enforced, kernel(&["sha256:a1", "sha256:zz"])).unwrap_err();
        assert!(
            e.contains("layer 2") && e.contains("sha256:zz") && e.contains("do not accept"),
            "{e}"
        );
        let e = accept(enforced, kernel(&["sha256:a1"])).unwrap_err();
        assert!(e.contains("measured 1 images"), "{e}");
        // checked on open, with no process that checks
        let mut on_open = kernel(&["sha256:a1", "sha256:b1"]);
        on_open.verity = VerityDone::OnOpen;
        let e = accept(enforced, on_open).unwrap_err();
        assert!(e.contains("gave none"), "{e}");
        // checked on open by the process that serves the mount: it is taken
        // with the digests it measured, as the kernel's check is
        let server = || {
            rustix::fs::open(
                "/",
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        };
        let mut on_open = kernel(&["sha256:a1", "sha256:b1"]);
        on_open.verity = VerityDone::OnOpen;
        on_open.server = Some(Server::Process(server()));
        accept(enforced, on_open).unwrap();
        let mut on_open = kernel(&["sha256:a1", "sha256:zz"]);
        on_open.verity = VerityDone::OnOpen;
        on_open.server = Some(Server::Process(server()));
        let e = accept(enforced, on_open).unwrap_err();
        assert!(e.contains("do not accept"), "{e}");
        // and not when the digests are not enforced
        let mut on_open = kernel(&[]);
        on_open.verity = VerityDone::OnOpen;
        on_open.server = Some(Server::Process(server()));
        let e = accept(PLAIN, on_open).unwrap_err();
        assert!(e.contains("they are not enforced"), "{e}");
        // a process that serves a mount with no descriptor: there is none
        // for the pidfd to follow
        let mut served = Rootfs::from(RootfsPlan::MountFd(plan));
        served.server = Some(Server::Process(server()));
        let e = check_verity(ID, "test", "root file system", &PLAIN, &served)
            .unwrap_err()
            .to_string();
        assert!(e.contains("no mount descriptor"), "{e}");
    }

    /// The root file system that a server serves is passed with the pidfd of
    /// the server next, and the plan the monitor reads says so; a root
    /// without a server is passed as before.
    #[test]
    fn the_pidfd_of_a_server_follows_the_mount_it_serves() {
        let root = tempfile::tempdir().unwrap();
        let pidfd = || {
            rustix::fs::open(
                root.path(),
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        };
        for server in [false, true] {
            let b = bundle(&RootfsPlan::MountFd(MountFd {
                fd_index: 0,
                idmap: false,
                server: false,
                served: false,
                lease: false,
            }));
            let mut r = driver_root(root.path());
            r.server = server.then(|| Server::Process(pidfd()));
            let fds = accept_root(b.path(), ID, "test", true, &PLAIN, r).unwrap();
            assert_eq!(fds.len(), 1 + usize::from(server));
            let plan = velarx_fuse::plan::read(b.path(), "").unwrap();
            assert_eq!(
                plan,
                Some(RootfsPlan::MountFd(MountFd {
                    fd_index: 0,
                    idmap: false,
                    server,
                    served: false,
                    lease: false
                })),
                "server {server}"
            );
        }
    }

    /// What the engine refuses in an answer, with the reason.
    #[test]
    fn an_answer_that_contradicts_the_request_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let e = |ask: Ask, r: Rootfs| {
            accept_volumes(b.path(), ID, "test", 1, vec![(0, ask, r)])
                .unwrap_err()
                .to_string()
        };
        let mapped = Ask {
            verity: VerityAsk::Off,
            mapped: true,
            idmap_mount: true,
            label: false,
        };
        // the monitor is left to map when it was not allowed to
        let mut r = volume(mfd(0, true), root.path());
        let msg = e(PLAIN, r);
        assert!(msg.contains("which it was not asked to do"), "{msg}");
        // a mapping asked and none done
        r = volume(mfd(0, false), root.path());
        let msg = e(mapped, r);
        assert!(msg.contains("maps no ids"), "{msg}");
        // `mount` with a plan that puts no idmap on the mount
        let mut r = volume(mfd(0, false), root.path());
        r.idmap = IdmapDone::Mount;
        let msg = e(mapped, r);
        assert!(msg.contains("does not ask the monitor"), "{msg}");
        // a plan that maps and an answer that says the driver did
        let mut r = volume(mfd(0, true), root.path());
        r.idmap = IdmapDone::Applied;
        let msg = e(mapped, r);
        assert!(msg.contains("asks the monitor to map"), "{msg}");
        // a mapping said done when none was asked
        let mut r = volume(mfd(0, false), root.path());
        r.idmap = IdmapDone::Applied;
        let msg = e(PLAIN, r);
        assert!(msg.contains("no mapping was asked"), "{msg}");
        // nothing was written
        assert!(!b.path().join("imagevol").exists());
        // the root has the same rules
        let r = volume(mfd(0, true), root.path());
        let msg = accept_root(b.path(), ID, "test", true, &PLAIN, r)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("root file system"), "{msg}");
    }

    /// A descriptor of the driver, and whether it is closed (the read end of a
    /// pipe sees its end only when every write end is closed).
    fn tracked() -> (OwnedFd, impl Fn(bool) -> bool) {
        use rustix::pipe::PipeFlags;
        let (r, w) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        // (a test that runs at the same time and forks holds a copy of the
        // write end until its child execs: a close is waited for a while, an
        // open end is told at once)
        (w, move |wait: bool| {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if matches!(rustix::io::read(&r, &mut [0u8; 1]), Ok(0)) {
                    return true;
                }
                if !wait || std::time::Instant::now() > until {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        })
    }

    fn with_fd(plan: RootfsPlan, fd: OwnedFd) -> Rootfs {
        Rootfs {
            fd: Some(fd),
            ..Rootfs::from(plan)
        }
    }

    /// An answer that is refused closes every descriptor that came with it:
    /// the ones of mounts already accepted (the root, an earlier volume) and
    /// the ones not looked at yet.
    #[test]
    fn a_refused_answer_closes_every_descriptor() {
        let b = tempfile::tempdir().unwrap();
        let mount = |i| RootfsPlan::MountFd(mfd(i, false));
        // fewer answers than asked
        let (root, root_closed) = tracked();
        let (v0, v0_closed) = tracked();
        let answer = Mounts {
            root: Some(with_fd(mount(0), root)),
            volumes: vec![with_fd(mount(0), v0)],
        };
        let asked = [(0, PLAIN), (1, PLAIN)];
        accept_mounts(b.path(), ID, "test", Some((&PLAIN, true)), &asked, answer).unwrap_err();
        assert!(root_closed(true) && v0_closed(true));
        // the root and the first volume accepted, the second refused (a
        // mapping that was not asked), the third not looked at
        let (root, root_closed) = tracked();
        let (v0, v0_closed) = tracked();
        let (v1, v1_closed) = tracked();
        let (v2, v2_closed) = tracked();
        let mut mapped = with_fd(mount(0), v1);
        mapped.idmap = IdmapDone::Mount;
        let answer = Mounts {
            root: Some(with_fd(mount(0), root)),
            volumes: vec![with_fd(mount(0), v0), mapped, with_fd(mount(0), v2)],
        };
        let asked = [(0, PLAIN), (1, PLAIN), (2, PLAIN)];
        let e = accept_mounts(b.path(), ID, "test", Some((&PLAIN, true)), &asked, answer)
            .unwrap_err()
            .to_string();
        assert!(e.contains("image mount 1"), "{e}");
        assert!(root_closed(true) && v0_closed(true) && v1_closed(true) && v2_closed(true));
        // a root refused: the volumes go too
        let (root, root_closed) = tracked();
        let (v0, v0_closed) = tracked();
        let mut r = with_fd(RootfsPlan::MountFd(mfd(0, true)), root);
        r.idmap = IdmapDone::Mount;
        let answer = Mounts {
            root: Some(r),
            volumes: vec![with_fd(mount(0), v0)],
        };
        accept_mounts(
            b.path(),
            ID,
            "test",
            Some((&PLAIN, true)),
            &[(0, PLAIN)],
            answer,
        )
        .unwrap_err();
        assert!(root_closed(true) && v0_closed(true));
        // (and an accepted answer keeps them open, for the monitor)
        let (root, root_closed) = tracked();
        let answer = Mounts {
            root: Some(with_fd(mount(0), root)),
            volumes: Vec::new(),
        };
        let fds = accept_mounts(b.path(), ID, "test", Some((&PLAIN, true)), &[], answer).unwrap();
        assert!(!root_closed(false));
        drop(fds);
        assert!(root_closed(true));
    }

    /// The answer must have as many mounts as were asked, and a root only when
    /// it was asked.
    #[test]
    fn the_answer_has_what_was_asked() {
        let root = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let ask = &[(0, PLAIN)];
        let none = || Mounts::default();
        let e = |root_ask: Option<(&Ask, bool)>, volumes: &[(usize, Ask)], a: Mounts| {
            accept_mounts(b.path(), ID, "test", root_ask, volumes, a)
                .unwrap_err()
                .to_string()
        };
        assert!(e(None, ask, none()).contains("0 image mounts for the 1 asked"));
        assert!(e(Some((&PLAIN, true)), &[], none()).contains("no root file system"));
        let with_root = Mounts {
            root: Some(driver_root(root.path())),
            volumes: Vec::new(),
        };
        assert!(e(None, &[], with_root).contains("which was not asked"));
    }

    /// A container without a user namespace of its own never gets an idmapped
    /// mount, whoever the engine is.
    #[test]
    fn only_a_container_with_its_own_user_namespace_may_have_a_mount_idmapped() {
        assert!(!may_idmap_mounts(false));
        assert_eq!(
            may_idmap_mounts(true),
            velarx_base::ids::rootful().unwrap_or(false)
        );
    }

    /// The links of the layers of an enforced mount are said from the
    /// driver's answer, the top layer first, each layer by its key when the
    /// manifest names no blob; the layer the driver did not accept breaks the
    /// chain with what it found.
    #[test]
    fn the_chain_says_the_layers_from_the_answer() {
        let logged = velarx_wire::logcapture::capture(tracing::Level::DEBUG);
        let w = Writable::new(ID, "/bundle");
        let image = image();
        let layer = |b: u8| velarx_db::LayerRecord {
            key: velarx_db::LayerKey::Whole(Digest::of(Algorithm::Sha256, &[b])),
            blob: None,
            diff_id: None,
            other_diff_id: None,
            size: 1,
            status: velarx_db::LayerStatus::Ready,
            created_at: String::new(),
            registry_ref: None,
            erofs: None,
            owners: None,
            stream_size: Some(1),
            inline: 0,
        };
        let layers = [layer(1), layer(2)];
        let lists = vec![vec!["sha256:e1".to_string()], vec!["sha256:e2".to_string()]];
        let req = MountsRequest {
            root: Some(MountRequest {
                container: &w,
                purpose: Purpose::Root,
                image: &image,
                layers: &layers,
                mapping: None,
                translate: None,
                idmap_mount: false,
                label: None,
                verity: VerityAsk::Enforce { accepted: &lists },
                volatile: false,
            }),
            volumes: Vec::new(),
        };
        let chain = Chain::new("", 4);
        let accepted = Accepted {
            fds: Vec::new(),
            root: Some(Enforcement {
                verity: VerityDone::OnOpen,
                measured: vec!["sha256:e1".into(), "sha256:e2".into()],
            }),
            volumes: Vec::new(),
        };
        let chains = [Some(chain)];
        say_measured(&req, &chains, &accepted);
        let chain = chains[0].as_ref().unwrap();
        let key = |l: &velarx_db::LayerRecord| l.key.to_string();
        assert_eq!(
            chain.layers(),
            vec![
                (2, key(&layers[1]), "sha256:e2".to_string()),
                (1, key(&layers[0]), "sha256:e1".to_string()),
            ]
        );
        assert_eq!(chain.fuse_layers(), 2, "the server checks the upper layer");
        let chains = [Some(Chain::new("", 4))];
        let u = Unaccepted {
            purpose: Purpose::Root,
            layer: 2,
            found: Some("sha256:x".into()),
        };
        say_unaccepted(&req, &chains, &u);
        // (a layer the request has not says nothing)
        say_unaccepted(&req, &chains, &Unaccepted { layer: 3, ..u });
        let log = logged.text();
        assert!(
            log.contains("verity chain: BROKEN layer 2 erofs fd expected sha256:e2 found sha256:x"),
            "{log}"
        );
    }
}
