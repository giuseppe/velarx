// SPDX-License-Identifier: Apache-2.0
//! The plugins of NRI in the creation of a container.  The CRI frontend
//! talks to the plugins; the engine makes the container.  The frontend asks
//! for a [`ContainerService::preview`] of the container (the `config.json`
//! the engine would make), shows it to the plugins, and creates the
//! container with their answers: the engine makes it again, and when it
//! comes to the same draft ([`draft_of`]) it merges the answers, refuses
//! what the policy of `velarx_nri_core` does not allow, applies the rest to
//! the configuration and goes on with its own OCI hooks.  Nothing of a
//! preview stays: no container, bundle, volume or record.

use super::*;
use sha2::{Digest, Sha256};
use velarx_nri_core::{apply, policy, Adjustment, Edit, Facts, Merged, Policy, Spec};
use velarx_proto::nri::{spec_of_oci, write_oci, NriAdjust};

/// What a preview made: the configuration, the image and the draft.
pub struct Previewed {
    pub spec: serde_json::Value,
    pub image_id: String,
    pub draft: String,
}

/// The digest of the configuration of a container and of its image, without
/// what the engine picks at random for each creation (the SELinux level, in
/// the labels and in the options of the mounts that carry it): two
/// creations of the same request have the same draft, unless something
/// they depend on changed between them (the image, a CDI specification, a
/// network device).
pub fn draft_of(spec: &serde_json::Value, image_id: &str) -> String {
    let mut text = spec.to_string();
    let labels = [
        spec.pointer("/process/selinuxLabel"),
        spec.pointer("/linux/mountLabel"),
    ];
    for label in labels.into_iter().flatten().filter_map(|l| l.as_str()) {
        // (`system_u:system_r:container_t:s0:c12,c34`: the categories)
        if let Some(level) = label
            .rsplit_once(':')
            .map(|(_, l)| l)
            .filter(|l| l.contains(','))
        {
            text = text.replace(level, "<level>");
        }
    }
    let mut hash = Sha256::new();
    hash.update(image_id.as_bytes());
    hash.update([0]);
    hash.update(text.as_bytes());
    hex::encode(hash.finalize())
}

/// How many creations look up the links of their paths at once.
static NRI_WALKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

impl ContainerService {
    /// Apply the answers of the plugins to `spec`, the configuration of the
    /// container as the engine made it (see [`adjust`]).
    pub(super) async fn apply_nri(
        &self,
        nri: &NriAdjust,
        req: &CreateContainerRequest,
        config: &ContainerConfig,
        image_id: &str,
        links: Option<OwnedLinks>,
        spec: &mut serde_json::Value,
    ) -> ContainerResult<()> {
        let runtime = self.runtime_for(config);
        let path = runtime.runtime_path().to_path_buf();
        let features = crate::off_thread(move || {
            Ok::<_, std::io::Error>(velarx_runtime::container::runtime_features(&path))
        })
        .await?;
        let hugetlb = self
            .cgroup_manager
            .as_ref()
            .is_some_and(|m| m.controllers().iter().any(|c| c == "hugetlb"));
        let facts = facts_of(req, config, hugetlb, &features);
        let dirs = crate::cdi::spec_dirs(&self.containers_config.cdi_spec_dirs);
        // (the policy reads directories, mountinfo and resctrl, and looks
        // up the links of an image: not on an async thread)
        let (nri, policy) = (nri.clone(), self.nri_policy);
        let (bind_devices, image_id, id) = (
            config.options.bind_devices,
            image_id.to_string(),
            config.id.clone(),
        );
        let mut made = spec.clone();
        // (a few at a time: each walk reads the image or the directory; the
        // permit goes to the blocking thread, which keeps it until the walk
        // is done whether or not this future is still there, and a creation
        // that asks for no mount or device walks nothing and takes none)
        let walks = nri.answers.iter().any(|a| {
            let a = &a.adjustment;
            !a.mounts.is_empty() || !a.devices.is_empty() || !a.cdi_devices.is_empty()
        });
        let walking = if walks {
            Some(NRI_WALKS.acquire().await.map_err(|_| {
                ContainerError::InvalidArgument("NRI: the engine is stopping".into())
            })?)
        } else {
            None
        };
        // (`panic = "abort"` of the release profile ends the engine at a
        // panic of this closure, and no `catch_unwind` could stop it: what
        // runs here, the merge, the policy, the walks of the links, CDI and
        // the conversion of the configuration, has been read for an index
        // that can be out of range, a slice that can fall in the middle of a
        // character, an `unwrap` or an `expect` that an answer of a plugin or
        // an image could reach, and has none; a change here keeps it so)
        let made = crate::off_thread(move || {
            let _walking = walking;
            let mut facts = facts;
            (facts.resctrl_groups, facts.resctrl_unknown) = resctrl_state();
            let links = links.as_ref().map(OwnedLinks::borrow);
            let done = adjust(
                &nri,
                &policy,
                &facts,
                &dirs,
                bind_devices,
                &image_id,
                &id,
                links,
                &mut made,
            );
            Ok(done.map(|()| made))
        })
        .await
        .map_err(|e| ContainerError::InvalidArgument(format!("NRI: {e}")))??;
        *spec = made;
        Ok(())
    }
}

/// What the rules of NRI need to know of the container: `hugetlb` says the
/// cgroups of the engine have that controller, `features` is what the OCI
/// runtime prints of itself.
fn facts_of(
    req: &CreateContainerRequest,
    config: &ContainerConfig,
    hugetlb: bool,
    features: &str,
) -> Facts {
    // (a container of a pod joins the namespaces of the infra container of
    // the pod, which are the pod's own: only the host's are not)
    let own = |joined: bool, host: bool| !host && (!joined || req.pod.is_some());
    let joined_net = req.network_mode.is_joined()
        || req
            .networks
            .iter()
            .any(|n| NetworkMode::parse(n).is_joined());
    let features: serde_json::Value =
        serde_json::from_str(features).unwrap_or(serde_json::Value::Null);
    Facts {
        privileged: req.privileged,
        own_net: own(joined_net, req.has_network_mode(&NetworkMode::Host)),
        own_ipc: own(req.ipc_mode.is_joined(), req.ipc_mode == NsMode::Host),
        hugetlb,
        memory_policy: features["linux"].get("memoryPolicy").is_some(),
        image_mounts: config
            .mounts
            .iter()
            .filter(|m| m.image.is_some())
            .map(|m| m.target.clone())
            .collect(),
        // (the paths with a link of the image in them: `scan_links`)
        linked: Default::default(),
        own_places: Default::default(),
        own_linked: None,
        own_nested: None,
        // (the volumes of the container: `adjust` reads them from its
        // configuration)
        link_holders: Vec::new(),
        placed: Vec::new(),
        // (read where the policy runs: `resctrl_state`)
        resctrl_groups: Vec::new(),
        resctrl_unknown: false,
    }
}

/// The names in resctrl and whether it is mounted but could not be read.
fn resctrl_state() -> (Vec<String>, bool) {
    match velarx_runtime::resctrl::root() {
        None => (Vec::new(), false),
        Some(root) => match velarx_runtime::resctrl::names(&root) {
            Some(names) => (names, false),
            None => (Vec::new(), true),
        },
    }
}

/// Where the symbolic links are that the paths of the plugins are looked for
/// in.
#[derive(Clone, Copy)]
pub(crate) enum Links<'a> {
    /// The image of the container.
    Image(&'a dyn velarx_fuse::view::ImageTree),
    /// The directory of a container made of one (`--rootfs`).
    Dir(&'a std::path::Path),
}

/// What `links` is, owned, to carry the lookup to a blocking thread.
pub(crate) enum OwnedLinks {
    Image(std::sync::Arc<dyn velarx_fuse::view::ImageTree>),
    Dir(std::path::PathBuf),
}

impl OwnedLinks {
    fn borrow(&self) -> Links<'_> {
        match self {
            OwnedLinks::Image(tree) => Links::Image(tree.as_ref()),
            OwnedLinks::Dir(dir) => Links::Dir(dir),
        }
    }
}

/// Where the names of a path are looked up: the image of the container or
/// the directory of one made of a directory (`--rootfs`).
struct Judge<'a> {
    links: Links<'a>,
    /// The directory, opened, for [`Links::Dir`].
    root: Option<std::os::fd::OwnedFd>,
}

/// What a name below a directory is.
enum Step<C> {
    /// Not there.
    Absent,
    /// There, and not a directory nor a link: nothing is below it.
    Leaf,
    /// A directory.
    Dir(C),
    /// A symbolic link, to this text.
    Link(String),
}

impl<'a> Judge<'a> {
    fn new(links: Links<'a>) -> Result<Judge<'a>, String> {
        let root = match links {
            Links::Image(_) => None,
            Links::Dir(dir) => Some(open_root(dir).map_err(|e| {
                format!(
                    "NRI: the root directory {} cannot be read: {e}",
                    dir.display()
                )
            })?),
        };
        Ok(Judge { links, root })
    }

    fn what(&self) -> &'static str {
        match self.links {
            Links::Image(_) => "the image",
            Links::Dir(_) => "the root directory",
        }
    }

    /// The path of the first link among the names of the clean `path`.
    fn first_link(&self, path: &str) -> Result<Option<String>, String> {
        match (&self.links, &self.root) {
            (Links::Image(tree), _) => tree.first_link(path),
            (Links::Dir(_), Some(root)) => first_link_in_dir(root, path),
            (Links::Dir(_), None) => Ok(None),
        }
    }

    /// Where the runtime reaches `path`, the links of the image or of the
    /// directory followed: a clean path of no link, which is looked up again
    /// to be sure of it.  A link that loops, a name that cannot be read, a
    /// target that is not text, a path too deep: an error.
    fn real_place(&self, path: &str) -> Result<String, String> {
        let real = match (&self.links, &self.root) {
            (Links::Image(tree), _) => real_place(
                &velarx_fuse::view::VIEW_ROOT,
                path,
                &|dir: &usize, name: &str| image_step(*tree, *dir, name),
            ),
            (Links::Dir(_), Some(root)) => {
                let start = std::sync::Arc::new(
                    rustix::io::fcntl_dupfd_cloexec(root, 0).map_err(|e| e.to_string())?,
                );
                real_place(&start, path, &|dir, name| {
                    dir_step(dir, std::os::fd::AsFd::as_fd(root), name)
                })
            }
            (Links::Dir(_), None) => Ok(path.to_string()),
        }?;
        match self.first_link(&real)? {
            None => Ok(real),
            Some(link) => Err(format!("{real} still has the link {link}")),
        }
    }
}

/// What looks a name up below a directory.
type StepFn<'a, C> = dyn Fn(&C, &str) -> Result<Step<C>, String> + 'a;

/// The most symbolic links followed to place a mount of the container: the
/// kernel's limit.
const MAX_LINKS_FOLLOWED: usize = 40;

/// The path that `path` leads to when the links met on the way are followed
/// (the clean path of no link: one name at a time, a link replaced by its
/// target, `..` taking the directory it was reached from), asking `step` for
/// what a name is below a directory.  What the file system does not have, and
/// what is under a file that is not a directory, is not looked at: the names
/// stay as written.
fn real_place<C: Clone>(root: &C, path: &str, step: &StepFn<'_, C>) -> Result<String, String> {
    use velarx_fuse::view::{MAX_LINK_DEPTH, MAX_NAME};
    // (what a link can add to the names to look at is bounded)
    const MAX_STEPS: usize = 4096;
    let names = |p: &str| -> Vec<String> {
        p.split('/')
            .filter(|n| !n.is_empty())
            .rev()
            .map(str::to_string)
            .collect()
    };
    let mut todo = names(path);
    if todo.len() > MAX_LINK_DEPTH {
        return Err(format!("it is more than {MAX_LINK_DEPTH} names deep"));
    }
    // (the names of the way, each with the directory it is, when the file
    // system has it)
    let mut done: Vec<(String, Option<C>)> = Vec::new();
    let (mut links, mut steps) = (0, 0);
    while let Some(name) = todo.pop() {
        steps += 1;
        if steps > MAX_STEPS {
            return Err("it takes too many steps".to_string());
        }
        match name.as_str() {
            "." => continue,
            ".." => {
                done.pop();
                continue;
            }
            n if n.len() > MAX_NAME => {
                return Err(format!("a name of {} bytes is not one", n.len()))
            }
            _ => {}
        }
        let here = match done.last() {
            None => Some(root.clone()),
            Some((_, dir)) => dir.clone(),
        };
        let seen = |done: &[(String, Option<C>)]| {
            done.iter().fold(String::new(), |s, (n, _)| s + "/" + n) + "/" + &name
        };
        let found = match &here {
            Some(dir) => {
                step(dir, &name).map_err(|e| format!("{} cannot be read: {e}", seen(&done)))?
            }
            None => Step::Absent,
        };
        match found {
            Step::Absent | Step::Leaf => done.push((name, None)),
            Step::Dir(dir) => done.push((name, Some(dir))),
            Step::Link(target) => {
                links += 1;
                if links > MAX_LINKS_FOLLOWED {
                    return Err(format!("more than {MAX_LINKS_FOLLOWED} links on the way"));
                }
                if target.is_empty() || target.contains(['\0', '\u{fffd}']) {
                    return Err(format!(
                        "{} is a link to something that is not a path",
                        seen(&done)
                    ));
                }
                if target.starts_with('/') {
                    done.clear();
                }
                todo.extend(names(&target));
            }
        }
        if done.len() > MAX_LINK_DEPTH {
            return Err(format!("it is more than {MAX_LINK_DEPTH} names deep"));
        }
    }
    let place = done.iter().fold(String::new(), |s, (n, _)| s + "/" + n);
    Ok(if place.is_empty() {
        "/".to_string()
    } else {
        place
    })
}

/// What `name` is in the directory `dir` of an image.
fn image_step(
    tree: &dyn velarx_fuse::view::ImageTree,
    dir: usize,
    name: &str,
) -> Result<Step<usize>, String> {
    use velarx_storage::TocEntryType;
    let Some(id) = tree.lookup_checked(dir, name)? else {
        return Ok(Step::Absent);
    };
    let node = tree.node(id).ok_or("it is there but cannot be read")?;
    Ok(match node.entry.entry_type {
        TocEntryType::Dir => Step::Dir(id),
        TocEntryType::Symlink => {
            Step::Link(node.entry.link_name.ok_or("it is a link of no target")?)
        }
        _ => Step::Leaf,
    })
}

/// What `name` is in the directory `dir` of a directory of the host, opened
/// as [`first_link_in_dir`] does; `root` is where the walk started, whose
/// mount every directory is of.
fn dir_step(
    dir: &std::sync::Arc<std::os::fd::OwnedFd>,
    root: std::os::fd::BorrowedFd<'_>,
    name: &str,
) -> Result<Step<std::sync::Arc<std::os::fd::OwnedFd>>, String> {
    use rustix::fs::{openat, statx, AtFlags, FileType, Mode, OFlags, StatxFlags};
    use std::os::fd::AsFd;
    let c_name = std::ffi::CString::new(name).map_err(|_| "it has a NUL byte".to_string())?;
    let fd = match openat(
        dir.as_fd(),
        c_name.as_c_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => return Ok(Step::Absent),
        Err(e) => return Err(e.to_string()),
    };
    let flags = StatxFlags::TYPE | StatxFlags::MNT_ID;
    let stat = statx(&fd, "", AtFlags::EMPTY_PATH, flags).map_err(|e| e.to_string())?;
    let of_root = statx(root, "", AtFlags::EMPTY_PATH, flags).map_err(|e| e.to_string())?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err("the kernel does not tell the mount of a directory".to_string());
    }
    match FileType::from_raw_mode(stat.stx_mode.into()) {
        FileType::Symlink => {
            let target = rustix::fs::readlinkat(&fd, "", Vec::new()).map_err(|e| e.to_string())?;
            let target = target
                .into_string()
                .map_err(|_| "its target is not text".to_string())?;
            Ok(Step::Link(target))
        }
        FileType::Directory if stat.stx_mnt_id != of_root.stx_mnt_id => {
            Err("it is a directory of another mount".to_string())
        }
        FileType::Directory => Ok(Step::Dir(std::sync::Arc::new(fd))),
        _ => Ok(Step::Leaf),
    }
}

/// `facts` with what the engine looked up in the image (or in the directory
/// of a container made of one, with `links`; with none, nothing is looked at)
/// about the paths the rules judge as text.  The runtime follows a link as
/// it makes a mount or a node, and in the order it makes them, so where the
/// text of a path leads is not what the rules judge, and nothing here models
/// the order:
///
/// - a path of a plugin's mount, device or removal (and of the CDI devices)
///   that has a link among its names ([`Facts::linked`]) is refused
///   ([`velarx_nri_core::policy::Rule::LinkInPath`]), unless the file system
///   there is not the image's: what a fresh `tmpfs`, `/dev`, `/dev/pts` of
///   the container itself hides (and that is not told to copy it up) has no
///   link of the image, so only the names down to that mount are looked at;
/// - a mount, a device or a bind of a file of the container itself (a volume,
///   a mount of an image, `/proc`, `/sys`) whose path has a link is made where
///   the link leads: the engine follows the links of the image, a name at a
///   time, to the path with no link, and the rules use that place for it
///   ([`Facts::own_places`]: what is not to be mounted under it or over it
///   is judged there).  A link that cannot be followed safely (it loops,
///   goes through more than 40 links, a name cannot be read, a target is not
///   text, the path is too deep), and a path that the rules cannot read
///   (a `..` name), is a mount whose place is not known: no mount or device
///   is added or removed ([`Facts::own_linked`]);
/// - a mount of the container itself under a volume or a bind that can hold
///   links is where the content of that mount leads, which nothing here can
///   look at ([`Facts::own_nested`]).
///
/// A path of a plugin that cannot be judged (too deep, a name that cannot be
/// read, a directory of another mount than the root of a `--rootfs`
/// directory) is an error.  An adjustment that adds, removes or sets no
/// mount or device and names no CDI device is not looked at.
fn scan_links(
    facts: &Facts,
    links: Option<Links<'_>>,
    adjustment: &Adjustment,
    specs: [&Spec; 3],
) -> Result<Facts, String> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut facts = facts.clone();
    if adjustment.mounts.is_empty()
        && adjustment.devices.is_empty()
        && adjustment.cdi_devices.is_empty()
    {
        return Ok(facts);
    }
    // (what the container has, with whether the file system there hides
    // the image's, and where the runtime makes it first)
    let mut own: BTreeMap<String, bool> = BTreeMap::new();
    let mut add = |facts: &mut Facts, text: &str, hides: bool| {
        if !policy::dest_ok(text) {
            facts
                .own_linked
                .get_or_insert(format!("{text:?} is a path the rules cannot read"));
            return;
        }
        let clean = velarx_nri_core::path::clean(text);
        if clean != "/" {
            *own.entry(clean).or_default() |= hides;
        }
    };
    for t in facts.image_mounts.clone() {
        add(&mut facts, &t, false);
    }
    for m in &specs[0].mounts {
        add(&mut facts, &m.destination, policy::hides_image(m));
    }
    for d in &specs[0].devices {
        add(&mut facts, &d.path, false);
    }
    for t in ["/proc", "/sys"] {
        add(&mut facts, t, false);
    }
    let Some(links) = links else {
        return Ok(facts);
    };
    let judge = Judge::new(links)?;
    let what = judge.what();
    // (the mounts that hide the image's names, outermost first: what is
    // below the shallowest one is not the image's)
    let hiders: Vec<&String> = {
        let mut h: Vec<&String> = own.iter().filter(|(_, h)| **h).map(|(p, _)| p).collect();
        h.sort_by_key(|p| p.len());
        h
    };
    let above = |path: &str, hiders: &[&String]| -> Option<String> {
        hiders
            .iter()
            .find(|h| path != h.as_str() && velarx_nri_core::path::at_or_under(path, h))
            .map(|h| h.to_string())
    };
    // (where each of them leads: a hider alone, then what is below it)
    let mut resolved: BTreeMap<String, Result<String, String>> = BTreeMap::new();
    for path in own.keys() {
        let top = above(path, &hiders);
        let base = top.as_deref().unwrap_or(path);
        let real = resolved
            .entry(base.to_string())
            .or_insert_with(|| judge.real_place(base))
            .clone();
        match real {
            Ok(real) => {
                let rest = &path[base.len()..];
                let real = if real == "/" {
                    rest.to_string()
                } else {
                    format!("{real}{rest}")
                };
                if &real != path {
                    facts.own_places.insert(path.clone(), real);
                }
            }
            Err(e) => {
                facts
                    .own_linked
                    .get_or_insert(format!("{path} cannot be placed in {what}: {e}"));
            }
        }
    }
    facts.own_nested = policy::nested_own(&facts, specs[0]);
    // (the places the plugins and the CDI devices ask for, and the
    // container's own, which a plugin may not name with a link in it)
    let mut asked: BTreeSet<String> = adjustment
        .mounts
        .iter()
        .map(|e| match e {
            Edit::Set(m) => m.destination.clone(),
            Edit::Remove(d) => d.clone(),
        })
        .chain(adjustment.devices.iter().filter_map(|e| match e {
            Edit::Set(d) => Some(d.path.clone()),
            Edit::Remove(_) => None,
        }))
        .collect();
    for spec in &specs[1..] {
        asked.extend(spec.mounts.iter().map(|m| m.destination.clone()));
        asked.extend(spec.devices.iter().map(|d| d.path.clone()));
    }
    // (a hider is judged where it is and where it leads to)
    let mut seen_hiders: Vec<String> = hiders.iter().map(|h| h.to_string()).collect();
    seen_hiders.extend(hiders.iter().map(|h| facts.place(h)));
    seen_hiders.sort_by_key(String::len);
    let seen_hiders: Vec<&String> = seen_hiders.iter().collect();
    let asked = asked
        .iter()
        .filter(|p| policy::dest_ok(p))
        .map(|p| velarx_nri_core::path::clean(p));
    for path in own.keys().cloned().chain(asked) {
        let under = above(&path, &seen_hiders);
        let found = judge
            .first_link(under.as_deref().unwrap_or(&path))
            .map_err(|e| format!("NRI: the path {path:?} cannot be judged in {what}: {e}"))?;
        if let Some(link) = found {
            facts.linked.insert(path, link);
        }
    }
    Ok(facts)
}

/// The directory `dir`, opened to look at its names.
fn open_root(dir: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    Ok(rustix::fs::open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// The path of the first symbolic link among the names of `path` in the
/// directory `root`, as [`velarx_fuse::view::ImageTree::first_link`] gives it
/// for an image: one name at a time below a descriptor of the directory
/// (never a path, so nothing is followed out of the root, and a magic link
/// is never opened), the walk holding the one directory it is in.  A link is
/// reported, never followed.  What the directory does not hold, and what is
/// under a file that is not a directory, has no links: the rest of the path
/// is not looked at.
///
/// An error (a text for a refusal) if the path has `.` or `..` names or more
/// than [`velarx_fuse::view::MAX_LINK_DEPTH`] names, if a name cannot be
/// read, if the kernel does not tell the mount of a directory, or if the
/// walk goes into a directory of another mount than the root's (the overlay
/// of `--rootfs PATH:O` does not show the mounts under its lower directory,
/// so what is there is not what the container sees).
///
/// This is what the directory holds now.  A change between this and the
/// start of the container (a link made or replaced by another container
/// that shares the directory, or by the operator) is not seen; see
/// docs/CRI.md.
fn first_link_in_dir(root: &std::os::fd::OwnedFd, path: &str) -> Result<Option<String>, String> {
    use rustix::fs::{openat, statx, AtFlags, FileType, Mode, OFlags, StatxFlags};
    use std::os::fd::{AsFd, OwnedFd};
    let open = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let what = |fd: &OwnedFd, seen: &str| -> Result<rustix::fs::Statx, String> {
        let x = statx(
            fd,
            "",
            AtFlags::EMPTY_PATH,
            StatxFlags::TYPE | StatxFlags::MNT_ID,
        )
        .map_err(|e| format!("{seen} cannot be read: {e}"))?;
        if x.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
            return Err("the kernel does not tell the mount of a directory".to_string());
        }
        Ok(x)
    };
    let of_root = what(root, "the root")?;
    let mut here: Option<OwnedFd> = None;
    let mut seen = String::new();
    let max = velarx_fuse::view::MAX_LINK_DEPTH;
    let names = || path.split('/').filter(|c| !c.is_empty());
    if names().count() > max {
        return Err(format!("it is more than {max} names deep"));
    }
    if names().any(|n| n == "." || n == "..") {
        return Err("a . or .. name cannot be judged".to_string());
    }
    for name in names() {
        seen.push('/');
        seen.push_str(name);
        let c_name = std::ffi::CString::new(name).map_err(|_| format!("{seen} has a NUL byte"))?;
        let cur = here.as_ref().map_or(root.as_fd(), |d| d.as_fd());
        let fd = match openat(cur, c_name.as_c_str(), open, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(format!("{seen} cannot be opened: {e}")),
        };
        let stat = what(&fd, &seen)?;
        match FileType::from_raw_mode(stat.stx_mode.into()) {
            FileType::Symlink => return Ok(Some(seen)),
            FileType::Directory => {
                if stat.stx_mnt_id != of_root.stx_mnt_id {
                    return Err(format!("{seen} is a directory of another mount"));
                }
                here = Some(fd);
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

/// The RDT group of the container, when it is new (resctrl has none of that
/// name, [`Facts::resctrl_groups`]) or gets schemata, is named for the
/// container (`gold` is `gold-<id>`): two containers created at the same time
/// that name the same new group would both pass the check (it asks resctrl
/// for the groups that exist), and the runtime of the second would write its
/// schemata to the group of the first.  So the groups the engine removes when
/// a container goes (those named `-<id>`, see
/// `velarx_runtime::resctrl::remove_groups_in`) are exactly those it made for
/// that container: a plugin that asks for `foo-<id of another container>`
/// gets `foo-<id of another container>-<its own id>`, and the other
/// container's removal does not take it.  A group that exists and gets no
/// schemata is joined as it is, and a group that the container had before the
/// adjustment is as it was.
fn unique_group(
    after: &mut Spec,
    original: &Spec,
    facts: &Facts,
    container: &str,
) -> ContainerResult<()> {
    if after.rdt == original.rdt {
        return Ok(());
    }
    let was = original.rdt.as_ref().and_then(|r| r.clos_id.as_deref());
    let Some(rdt) = after.rdt.as_mut() else {
        return Ok(());
    };
    let writes =
        rdt.schemata.is_some() || rdt.l3_cache_schema.is_some() || rdt.mem_bw_schema.is_some();
    if let Some(id) = rdt.clos_id.as_mut() {
        let new = Some(id.as_str()) != was && !facts.resctrl_groups.contains(id);
        if writes || new {
            id.push('-');
            id.push_str(container);
            if !policy::group_written(id) {
                return Err(ContainerError::InvalidArgument(format!(
                    "NRI: the RDT group {id:?} is not a name resctrl has"
                )));
            }
        }
    }
    Ok(())
}

/// Apply the answers of the plugins to `spec`: the draft must be the one the
/// plugins were shown, the answers must not conflict, and the policy must
/// allow them; `cdi_dirs` are where the names of CDI devices are looked
/// up, `links` is where the symbolic links are that the paths are
/// looked up (see [`scan_links`]).  `spec` is left as it was when this fails.
///
/// The devices of CDI the plugins name are made first, so that the policy
/// is run on the whole: what a plugin's CDI specification adds (mounts,
/// devices, hooks, an RDT group) is held to the rules of what a plugin adds
/// itself, which is what [`policy::kept`] checks of the container before
/// the CDI devices and the one after the adjustment.
#[allow(clippy::too_many_arguments)]
pub(crate) fn adjust(
    nri: &NriAdjust,
    policy: &Policy,
    facts: &Facts,
    cdi_dirs: &[std::path::PathBuf],
    bind_devices: bool,
    image_id: &str,
    container: &str,
    links: Option<Links<'_>>,
    spec: &mut serde_json::Value,
) -> ContainerResult<()> {
    if draft_of(spec, image_id) != nri.draft {
        return Err(ContainerError::NriDraftChanged(
            "the container is not the one the NRI plugins were shown: it changed while they answered"
                .into(),
        ));
    }
    let mut merged = Merged::new();
    for answer in &nri.answers {
        merged
            .merge(&answer.plugin, &answer.adjustment)
            .map_err(|c| ContainerError::InvalidArgument(c.to_string()))?;
    }
    // (before anything is done with it)
    policy::check_size(&merged).map_err(|r| ContainerError::InvalidArgument(r.to_string()))?;
    let adjustment = merged.adjustment();
    let mut made = spec.clone();
    if !adjustment.cdi_devices.is_empty() {
        let edits = crate::cdi::resolve(&adjustment.cdi_devices, cdi_dirs)
            .map_err(ContainerError::InvalidArgument)?;
        crate::cdi::apply(&mut made, &edits, bind_devices);
    }
    let original = spec_of_oci(spec);
    let with_cdi = spec_of_oci(&made);
    let mut after = with_cdi.clone();
    apply(&mut after, &adjustment);
    let mut facts = scan_links(facts, links, &adjustment, [&original, &with_cdi, &after])
        .map_err(ContainerError::InvalidArgument)?;
    // (the mounts of the container that hold links: nothing of a plugin or
    // of a CDI device is mounted under them)
    facts.link_holders = original
        .mounts
        .iter()
        .filter(|m| policy::holds_links(m))
        .map(|m| facts.place(&m.destination))
        .collect();
    // (and the places of all of them, which no mount of a plugin may be over)
    facts.placed = original
        .mounts
        .iter()
        .map(|m| facts.place(&m.destination))
        .chain(original.devices.iter().map(|d| facts.place(&d.path)))
        .collect();
    policy::check(policy, &facts, &merged)
        .map_err(|r| ContainerError::InvalidArgument(r.to_string()))?;
    // (`check` judged what the plugins ask; this judges the result, with
    // what the CDI devices added)
    policy::kept(policy, &facts, &original, &after).map_err(|v| {
        ContainerError::InvalidArgument(format!("NRI: the adjustment breaks a rule: {}", v.0))
    })?;
    let before = with_cdi;
    // (and the name of an RDT group is judged as the engine writes it)
    unique_group(&mut after, &original, &facts, container)?;
    write_oci(&mut made, &before, &after);
    *spec = made;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use velarx_nri_core::{Device, Hook, KeyValue, Mount, Namespace, Rlimit, SeccompPolicy};
    use velarx_proto::nri::NriAnswer;

    /// The configuration the engine makes of a plain container.
    fn generated() -> Value {
        let state = tempfile::tempdir().unwrap();
        let rt = crate::container::OciRuntime::new(state.path().to_path_buf()).unwrap();
        let config = ContainerConfig {
            id: "c1".into(),
            ..Default::default()
        };
        let root = tempfile::tempdir().unwrap();
        serde_json::to_value(rt.generate_spec(&config, root.path()).unwrap()).unwrap()
    }

    fn facts() -> Facts {
        Facts {
            own_net: true,
            own_ipc: true,
            ..Facts::default()
        }
    }

    fn answer(plugin: &str, adjustment: Adjustment) -> NriAnswer {
        NriAnswer {
            plugin: plugin.into(),
            adjustment,
        }
    }

    fn adjusted(
        spec: &mut Value,
        policy: &Policy,
        facts: &Facts,
        answers: Vec<NriAnswer>,
    ) -> ContainerResult<()> {
        let nri = NriAdjust {
            draft: draft_of(spec, "img"),
            answers,
        };
        adjust(&nri, policy, facts, &[], false, "img", "c1", None, spec)
    }

    fn refused(adj: Adjustment, policy: &Policy, facts: &Facts) -> String {
        let mut spec = generated();
        let before = spec.clone();
        let e = adjusted(&mut spec, policy, facts, vec![answer("10-p", adj)]).unwrap_err();
        assert!(matches!(e, ContainerError::InvalidArgument(_)), "{e}");
        assert_eq!(spec, before, "a refused adjustment changes nothing");
        e.to_string()
    }

    #[test]
    fn the_draft_does_not_depend_on_what_is_picked_at_random() {
        let spec = generated();
        // (the level is in the labels and in the options of the mounts)
        let labeled = |level: &str| {
            let mut s = spec.clone();
            s["process"]["selinuxLabel"] =
                json!(format!("system_u:system_r:container_t:s0:{level}"));
            s["linux"]["mountLabel"] =
                json!(format!("system_u:object_r:container_file_t:s0:{level}"));
            s["mounts"][0]["options"] = json!([format!(
                "context=\"system_u:object_r:container_file_t:s0:{level}\""
            )]);
            s
        };
        assert_eq!(
            draft_of(&labeled("c1,c2"), "img"),
            draft_of(&labeled("c7,c800"), "img")
        );
        assert_ne!(draft_of(&spec, "img"), draft_of(&labeled("c1,c2"), "img"));
        assert_ne!(draft_of(&spec, "img"), draft_of(&spec, "other"));
        let mut changed = spec.clone();
        changed["process"]["env"] = json!(["A=1"]);
        assert_ne!(draft_of(&spec, "img"), draft_of(&changed, "img"));
        assert_eq!(draft_of(&spec, "img").len(), 64);
    }

    #[test]
    fn an_adjustment_is_applied_to_the_configuration() {
        let mut spec = generated();
        let adj = Adjustment {
            annotations: vec![Edit::Set(KeyValue::new("plugin.io/a", "1"))],
            env: vec![Edit::Set(KeyValue::new("FROM_NRI", "yes"))],
            mounts: vec![Edit::Set(Mount {
                destination: "/nri".into(),
                kind: "bind".into(),
                source: "/var/tmp".into(),
                options: vec!["ro".into(), "rbind".into()],
            })],
            devices: vec![Edit::Set(Device {
                path: "/dev/nri0".into(),
                kind: "c".into(),
                major: 240,
                minor: 1,
                ..Device::default()
            })],
            rlimits: vec![Rlimit {
                kind: "RLIMIT_NOFILE".into(),
                hard: 2048,
                soft: 1024,
            }],
            ..Adjustment::default()
        };
        adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-p", adj)],
        )
        .unwrap();
        assert_eq!(spec["annotations"]["plugin.io/a"], "1");
        assert!(spec["process"]["env"]
            .as_array()
            .unwrap()
            .contains(&json!("FROM_NRI=yes")));
        assert!(spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["destination"] == "/nri" && m["options"] == json!(["ro", "rbind"])));
        let node = spec["linux"]["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["path"] == "/dev/nri0")
            .unwrap();
        assert_eq!(
            (node["major"].as_i64(), node["minor"].as_i64()),
            (Some(240), Some(1))
        );
        // (and only that major and minor is added to the device cgroup)
        let rules = |s: &Value| {
            s["linux"]["resources"]["devices"]
                .as_array()
                .unwrap()
                .clone()
        };
        let base = rules(&generated());
        let added: Vec<Value> = rules(&spec)
            .into_iter()
            .filter(|r| !base.contains(r))
            .collect();
        assert_eq!(added.len(), 1, "{added:?}");
        assert_eq!(
            (
                added[0]["allow"].as_bool(),
                added[0]["major"].as_i64(),
                added[0]["minor"].as_i64()
            ),
            (Some(true), Some(240), Some(1))
        );
        let nofile = spec["process"]["rlimits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["type"] == "RLIMIT_NOFILE")
            .unwrap();
        assert_eq!(
            (nofile["hard"].as_u64(), nofile["soft"].as_u64()),
            (Some(2048), Some(1024))
        );
    }

    #[test]
    fn no_answers_change_nothing() {
        let mut spec = generated();
        let before = spec.clone();
        adjusted(&mut spec, &Policy::default(), &facts(), vec![]).unwrap();
        adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-p", Adjustment::default())],
        )
        .unwrap();
        assert_eq!(spec, before);
    }

    #[test]
    fn a_draft_that_is_not_the_one_shown_is_refused() {
        let mut spec = generated();
        let nri = NriAdjust {
            draft: draft_of(&spec, "img"),
            answers: vec![],
        };
        let e = adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[],
            false,
            "another",
            "c1",
            None,
            &mut spec,
        )
        .unwrap_err();
        assert!(matches!(e, ContainerError::NriDraftChanged(_)), "{e}");
        assert_eq!(e.cause(), Some("nri-draft-changed"));
        // (a 409 of the state, not an invalid argument)
        assert!(e.condition().is_none());
        spec["process"]["args"] = json!(["changed"]);
        let e = adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[],
            false,
            "img",
            "c1",
            None,
            &mut spec,
        )
        .unwrap_err();
        assert!(matches!(e, ContainerError::NriDraftChanged(_)), "{e}");
    }

    #[test]
    fn two_plugins_that_set_one_thing_are_refused_naming_both() {
        let set = |v: &str| Adjustment {
            env: vec![Edit::Set(KeyValue::new("X", v))],
            ..Adjustment::default()
        };
        let mut spec = generated();
        let e = adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-a", set("1")), answer("20-b", set("2"))],
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("10-a") && e.contains("20-b"), "{e}");
    }

    #[test]
    fn what_the_policy_refuses_is_refused_with_the_plugin_and_the_rule() {
        let policy = Policy::default();
        let namespaces = Adjustment {
            namespaces: vec![Edit::Set(Namespace {
                kind: "network".into(),
                path: "/proc/1/ns/net".into(),
            })],
            ..Adjustment::default()
        };
        let e = refused(namespaces, &policy, &facts());
        assert!(
            e.contains("10-p") && e.contains("namespaces cannot be adjusted"),
            "{e}"
        );

        for key in ["run.oci.keep_original_groups", "io.velarx.x", "org.criu.y"] {
            let adj = Adjustment {
                annotations: vec![Edit::Set(KeyValue::new(key, "1"))],
                ..Adjustment::default()
            };
            assert!(
                refused(adj, &policy, &facts()).contains("annotations"),
                "{key}"
            );
        }

        let seccomp = Adjustment {
            seccomp_policy: Some(SeccompPolicy {
                default_action: "SCMP_ACT_ERRNO".into(),
                ..SeccompPolicy::default()
            }),
            ..Adjustment::default()
        };
        assert!(refused(seccomp.clone(), &policy, &facts()).contains("allow_seccomp"));

        let over_image = Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: "/data/sub".into(),
                kind: "bind".into(),
                source: "/var/tmp".into(),
                options: vec![],
            })],
            ..Adjustment::default()
        };
        let with_image = Facts {
            image_mounts: vec!["/data".into()],
            ..facts()
        };
        assert!(refused(over_image.clone(), &policy, &with_image).contains("mounts of the image"));
        // (the same mount is fine where the image has none there)
        let mut spec = generated();
        adjusted(
            &mut spec,
            &policy,
            &facts(),
            vec![answer("10-p", over_image)],
        )
        .unwrap();

        let system = Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: "/sys/fs/cgroup".into(),
                kind: "bind".into(),
                source: "/sys/fs/cgroup".into(),
                options: vec![],
            })],
            ..Adjustment::default()
        };
        assert!(refused(system, &policy, &facts()).contains("/proc and /sys"));
    }

    #[test]
    fn the_policy_of_the_operator_is_what_allows_hooks_and_seccomp() {
        let hooks = Adjustment {
            hooks: velarx_nri_core::Hooks {
                poststop: vec![Hook {
                    path: "/usr/bin/true".into(),
                    ..Hook::default()
                }],
                ..Default::default()
            },
            ..Adjustment::default()
        };
        let no_hooks = Policy {
            allow_hooks: false,
            ..Policy::default()
        };
        assert!(refused(hooks.clone(), &no_hooks, &facts()).contains("allow_hooks"));
        let mut spec = generated();
        adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-p", hooks)],
        )
        .unwrap();
        assert_eq!(spec["hooks"]["poststop"][0]["path"], "/usr/bin/true");

        let seccomp = Adjustment {
            seccomp_policy: Some(SeccompPolicy {
                default_action: "SCMP_ACT_ERRNO".into(),
                ..SeccompPolicy::default()
            }),
            ..Adjustment::default()
        };
        let allowed = Policy {
            allow_seccomp: true,
            ..Policy::default()
        };
        let mut spec = generated();
        adjusted(&mut spec, &allowed, &facts(), vec![answer("10-p", seccomp)]).unwrap();
        assert_eq!(spec["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO");
    }

    #[test]
    fn a_cdi_device_of_an_answer_is_resolved_by_the_engine() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fake.yaml");
        std::fs::write(
            &file,
            "cdiVersion: \"0.6.0\"\nkind: fake.vendor.com/dev\ndevices:\n  - name: d0\n    containerEdits:\n      env: [\"FAKE_DEV=d0\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let adj = Adjustment {
            cdi_devices: vec!["fake.vendor.com/dev=d0".into()],
            ..Adjustment::default()
        };
        let mut spec = generated();
        let nri = NriAdjust {
            draft: draft_of(&spec, "img"),
            answers: vec![answer("10-p", adj)],
        };
        adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[dir.path().into()],
            false,
            "img",
            "c1",
            None,
            &mut spec,
        )
        .unwrap();
        assert!(spec["process"]["env"]
            .as_array()
            .unwrap()
            .contains(&json!("FAKE_DEV=d0")));
        // (a name no specification has is an error and changes nothing)
        let mut other = generated();
        let before = other.clone();
        let nri = NriAdjust {
            draft: draft_of(&other, "img"),
            answers: vec![answer(
                "10-p",
                Adjustment {
                    cdi_devices: vec!["fake.vendor.com/dev=nope".into()],
                    ..Adjustment::default()
                },
            )],
        };
        let e = adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[dir.path().into()],
            false,
            "img",
            "c1",
            None,
            &mut other,
        )
        .unwrap_err();
        assert!(matches!(e, ContainerError::InvalidArgument(_)), "{e}");
        assert_eq!(other, before);
    }

    /// A directory of one CDI specification, `device` of the kind
    /// `fake.vendor.com/dev` having the edits `edits` (YAML).
    fn cdi_dir(edits: &str) -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fake.yaml");
        std::fs::write(
            &file,
            format!(
                "cdiVersion: \"0.8.0\"\nkind: fake.vendor.com/dev\ndevices:\n  - name: d0\n    containerEdits:\n{edits}"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        dir
    }

    /// What a plugin that names the CDI device `d0` of [`cdi_dir`] gets of
    /// `policy` and `facts`: the configuration it makes, or the refusal.
    fn named_cdi(
        dir: &tempfile::TempDir,
        spec: &mut Value,
        policy: &Policy,
        facts: &Facts,
        tree: Option<&dyn velarx_fuse::view::ImageTree>,
    ) -> ContainerResult<()> {
        let nri = NriAdjust {
            draft: draft_of(spec, "img"),
            answers: vec![answer(
                "10-p",
                Adjustment {
                    cdi_devices: vec!["fake.vendor.com/dev=d0".into()],
                    ..Adjustment::default()
                },
            )],
        };
        adjust(
            &nri,
            policy,
            facts,
            &[dir.path().into()],
            false,
            "img",
            "c1",
            tree.map(Links::Image),
            spec,
        )
    }

    #[test]
    fn what_a_cdi_device_of_an_answer_adds_is_held_to_the_policy() {
        // (hooks, with the policy that forbids them)
        let hook =
            cdi_dir("      hooks:\n        - hookName: poststop\n          path: /usr/bin/true\n");
        let no_hooks = Policy {
            allow_hooks: false,
            ..Policy::default()
        };
        let mut spec = generated();
        let before = spec.clone();
        let e = named_cdi(&hook, &mut spec, &no_hooks, &facts(), None).unwrap_err();
        assert!(e.to_string().contains("breaks a rule"), "{e}");
        assert_eq!(spec, before, "a refused adjustment changes nothing");
        // (and the policy that allows them gets the hook)
        named_cdi(&hook, &mut spec, &Policy::default(), &facts(), None).unwrap();
        assert_eq!(spec["hooks"]["poststop"][0]["path"], "/usr/bin/true");

        // (a mount over a mount of the image, one in /proc)
        for target in ["/data/x", "/proc/x"] {
            let dir = cdi_dir(&format!(
                "      mounts:\n        - hostPath: /etc\n          containerPath: {target}\n          options: [ro, bind]\n"
            ));
            let facts = Facts {
                image_mounts: vec!["/data".into()],
                ..facts()
            };
            let mut spec = generated();
            let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts, None).unwrap_err();
            assert!(
                e.to_string().contains("a mount is where none may be"),
                "{target}: {e}"
            );
        }
        // (a device node in /sys)
        let dir = cdi_dir(
            "      deviceNodes:\n        - path: /sys/null\n          hostPath: /dev/null\n",
        );
        let mut spec = generated();
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts(), None).unwrap_err();
        // (a mount at it, or the node: either way it is where none may be)
        assert!(e.to_string().contains("where none may be"), "{e}");
        // (an RDT group that is not a name, which the CDI library lets by)
        let dir = cdi_dir("      intelRdt:\n        closID: \"a\\0b\"\n");
        let mut spec = generated();
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts(), None).unwrap_err();
        assert!(e.to_string().contains("RDT group"), "{e}");
        // (a mount at a place of its own is fine)
        let dir = cdi_dir(
            "      mounts:\n        - hostPath: /etc\n          containerPath: /mnt/etc\n          options: [ro, bind]\n",
        );
        let mut spec = generated();
        named_cdi(&dir, &mut spec, &Policy::default(), &facts(), None).unwrap();
        assert!(spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["destination"] == "/mnt/etc"));
    }

    /// A container that has a volume at `/data/cache`, which a plugin (or
    /// a CDI device) puts a mount over at `/data`: the runtime makes `/data`
    /// first, so `/data/cache` would be what the new mount has there, a link
    /// that it follows.
    #[test]
    fn a_mount_a_plugin_or_a_cdi_device_adds_is_not_over_the_mounts_of_the_container() {
        let with_volume = || {
            let mut spec = generated();
            spec["mounts"].as_array_mut().unwrap().push(json!({
                "destination": "/data/cache", "type": "bind", "source": "/srv",
                "options": ["rbind"]
            }));
            spec
        };
        // (a CDI device that binds a host directory at /data)
        let dir = cdi_dir(
            "      mounts:\n        - hostPath: /etc\n          containerPath: /data\n          options: [ro, bind]\n",
        );
        let mut spec = with_volume();
        let before = spec.clone();
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts(), None).unwrap_err();
        assert!(e.to_string().contains("holds links"), "{e}");
        assert_eq!(spec, before);
        // (a plugin that binds it at /data, and one that binds /dev, which
        // has the devices the container has)
        for dest in ["/data", "/dev"] {
            let adj = Adjustment {
                mounts: vec![Edit::Set(Mount {
                    destination: dest.into(),
                    kind: "bind".into(),
                    source: "/srv/h".into(),
                    options: vec!["rbind".into()],
                })],
                ..Adjustment::default()
            };
            let mut spec = with_volume();
            let e = adjusted(
                &mut spec,
                &Policy::default(),
                &facts(),
                vec![answer("10-p", adj)],
            )
            .unwrap_err();
            assert!(
                e.to_string().contains(policy::Rule::MountUnderMount.text()),
                "{dest}: {e}"
            );
        }
        // (a CDI device that is the holder and a plugin that mounts under it)
        let dir = cdi_dir(
            "      mounts:\n        - hostPath: /etc\n          containerPath: /cdi\n          options: [ro, bind]\n",
        );
        let nri = |spec: &Value| NriAdjust {
            draft: draft_of(spec, "img"),
            answers: vec![answer(
                "10-p",
                Adjustment {
                    cdi_devices: vec!["fake.vendor.com/dev=d0".into()],
                    mounts: vec![Edit::Set(Mount {
                        destination: "/cdi/l/m2".into(),
                        kind: "tmpfs".into(),
                        source: "tmpfs".into(),
                        options: vec![],
                    })],
                    ..Adjustment::default()
                },
            )],
        };
        let mut spec = generated();
        let before = spec.clone();
        let e = adjust(
            &nri(&spec),
            &Policy::default(),
            &facts(),
            &[dir.path().into()],
            false,
            "img",
            "c1",
            None,
            &mut spec,
        )
        .unwrap_err();
        assert!(e.to_string().contains("holds links"), "{e}");
        assert_eq!(spec, before);
        // (the same without the holder is fine: a plugin's mount of its own)
        let mut spec = with_volume();
        let plain = Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: "/data2".into(),
                kind: "bind".into(),
                source: "/srv/h".into(),
                options: vec!["rbind".into()],
            })],
            ..Adjustment::default()
        };
        adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-p", plain)],
        )
        .unwrap();
    }

    #[test]
    fn an_adjustment_of_too_many_mounts_is_refused_before_it_is_applied() {
        let adj = Adjustment {
            mounts: (0..4097)
                .map(|i| {
                    Edit::Set(Mount {
                        destination: format!("/m{i}"),
                        kind: "tmpfs".into(),
                        source: "tmpfs".into(),
                        options: vec![],
                    })
                })
                .collect(),
            ..Adjustment::default()
        };
        assert!(refused(adj, &Policy::default(), &facts()).contains("at most 4096"));
    }

    /// The names of a root file system: a directory, or a link to the text
    /// given, parents first.
    type Names<'a> = &'a [(&'a str, Option<&'a str>)];

    /// The tree of an image that has `names`.
    fn image_of(names: Names) -> velarx_fuse::view::ImageView {
        use velarx_storage::{TocEntry, TocEntryType};
        let entries = names
            .iter()
            .map(|(name, to)| match to {
                None => TocEntry {
                    mode: 0o755,
                    ..TocEntry::new(name.to_string(), TocEntryType::Dir)
                },
                Some(to) => {
                    let mut e = TocEntry::new(name.to_string(), TocEntryType::Symlink);
                    e.link_name = Some(to.to_string());
                    e
                }
            })
            .collect();
        let entries: Vec<TocEntry> = entries;
        velarx_fuse::view::ImageView::from_entries(&[&entries]).unwrap()
    }

    /// The same, as a directory.
    fn dir_of(names: Names) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, to) in names {
            let at = dir.path().join(name);
            match to {
                None => std::fs::create_dir(at).unwrap(),
                Some(to) => std::os::unix::fs::symlink(to, at).unwrap(),
            }
        }
        dir
    }

    /// `adj` on a plain container, with the links of the image that has
    /// `names`, and then of a directory that has them.
    fn on_both(names: Names, facts: &Facts, adj: &Adjustment) -> [ContainerResult<()>; 2] {
        let tree = image_of(names);
        let dir = dir_of(names);
        [
            adjust_with_links(
                &mut generated(),
                facts,
                Some(Links::Image(&tree)),
                adj.clone(),
            ),
            adjust_with_links(
                &mut generated(),
                facts,
                Some(Links::Dir(dir.path())),
                adj.clone(),
            ),
        ]
    }

    /// What `on_both` refuses for its link in the path: the rule, and the
    /// link named.
    fn link_refused(names: Names, facts: &Facts, adj: &Adjustment, link: &str) {
        for (what, done) in ["image", "directory"]
            .into_iter()
            .zip(on_both(names, facts, adj))
        {
            let e = done.expect_err(what).to_string();
            assert!(
                e.contains(policy::Rule::LinkInPath.text()) || e.contains("symbolic link"),
                "{what}: {e}"
            );
            assert!(
                e.contains(&format!("{link} is a symbolic link")),
                "{what}: {e}"
            );
        }
    }

    fn tmpfs_at(dest: &str) -> Edit<Mount> {
        Edit::Set(Mount {
            destination: dest.into(),
            kind: "tmpfs".into(),
            source: "tmpfs".into(),
            options: vec![],
        })
    }

    fn node_at(path: &str) -> Adjustment {
        Adjustment {
            devices: vec![Edit::Set(Device {
                path: path.into(),
                kind: "c".into(),
                major: 1,
                minor: 3,
                ..Device::default()
            })],
            ..Adjustment::default()
        }
    }

    /// The tree of an image whose links lead to the places a plugin must
    /// not mount at.
    fn adversarial_image() -> velarx_fuse::view::ImageView {
        image_of(&[
            ("mnt", None),
            ("mnt/data", Some("/img")),
            ("mnt/sys", Some("../sys")),
            ("mnt/dev", Some("/dev/pts")),
            ("mnt/shm", Some("/dev/shm")),
            ("mnt/top", Some("..")),
            ("outside", Some("/proc")),
        ])
    }

    #[test]
    fn a_link_of_the_image_in_the_path_of_a_mount_is_refused() {
        let tree = adversarial_image();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let facts = Facts {
            image_mounts: vec!["/img".into()],
            ..facts()
        };
        for (dest, link) in [
            ("/mnt/data/x", "/mnt/data"),
            ("/mnt/data", "/mnt/data"),
            ("/outside/sys", "/outside"),
            ("/outside", "/outside"),
            ("/mnt/sys/kernel", "/mnt/sys"),
            ("/mnt/top", "/mnt/top"),
            ("/mnt/shm/x", "/mnt/shm"),
            ("/mnt/dev/x", "/mnt/dev"),
            // (the text is cleaned: the link is the same)
            ("//mnt//data/", "/mnt/data"),
        ] {
            // (the text of the path is fine without the image)
            adjust_plain(&mut generated(), &facts, None, mount_at(dest))
                .unwrap_or_else(|e| panic!("{dest}: {e}"));
            // (and refused with it, naming the link)
            let mut spec = generated();
            let before = spec.clone();
            let e = adjust_plain(&mut spec, &facts, Some(tree), mount_at(dest)).unwrap_err();
            assert!(
                matches!(e, ContainerError::InvalidArgument(_)),
                "{dest}: {e}"
            );
            assert!(
                e.to_string().contains(policy::Rule::LinkInPath.text()),
                "{e}"
            );
            assert!(
                e.to_string()
                    .contains(&format!("{link} is a symbolic link")),
                "{dest}: {e}"
            );
            assert_eq!(spec, before, "{dest}");
        }
        // a place with no link on the way is fine, also under a directory
        // the image has and under one it does not
        for dest in ["/mnt/other", "/mnt/new/deep", "/nothing"] {
            adjust_plain(&mut generated(), &facts, Some(tree), mount_at(dest))
                .unwrap_or_else(|e| panic!("{dest}: {e}"));
        }
        // a device node, the removal of a mount and of one that is not
        // there, the same way
        for adj in [
            node_at("/outside/null"),
            Adjustment {
                mounts: vec![Edit::Remove("/mnt/data".into())],
                ..Adjustment::default()
            },
            Adjustment {
                mounts: vec![Edit::Remove("/outside/proc".into())],
                ..Adjustment::default()
            },
        ] {
            let e = adjust_plain(&mut generated(), &facts, Some(tree), adj).unwrap_err();
            assert!(e.to_string().contains("is a symbolic link"), "{e}");
        }
    }

    #[test]
    fn a_link_of_the_image_does_not_hide_what_a_cdi_device_adds() {
        let tree = adversarial_image();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let facts = Facts {
            image_mounts: vec!["/img".into()],
            ..facts()
        };
        let dir = cdi_dir(
            "      mounts:\n        - hostPath: /etc\n          containerPath: /mnt/data/x\n          options: [ro, bind]\n",
        );
        let mut spec = generated();
        named_cdi(&dir, &mut spec, &Policy::default(), &facts, None).unwrap();
        let mut spec = generated();
        let before = spec.clone();
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts, Some(tree)).unwrap_err();
        assert!(e.to_string().contains("a symbolic link"), "{e}");
        assert_eq!(spec, before);
        // (a device node of a CDI device as well)
        let dir = cdi_dir(
            "      deviceNodes:\n        - path: /outside/null\n          hostPath: /dev/null\n",
        );
        let mut spec = generated();
        named_cdi(&dir, &mut spec, &Policy::default(), &facts, None).unwrap();
        let e = named_cdi(
            &dir,
            &mut generated(),
            &Policy::default(),
            &facts,
            Some(tree),
        )
        .unwrap_err();
        assert!(e.to_string().contains("a symbolic link"), "{e}");
    }

    /// A plugin's answer that adds `adj`, on the configuration `spec`.
    fn adjust_plain(
        spec: &mut Value,
        facts: &Facts,
        tree: Option<&dyn velarx_fuse::view::ImageTree>,
        adj: Adjustment,
    ) -> ContainerResult<()> {
        adjust_with_links(spec, facts, tree.map(Links::Image), adj)
    }

    /// A plugin's answer that adds `adj`, with the links `links`.
    fn adjust_with_links(
        spec: &mut Value,
        facts: &Facts,
        links: Option<Links<'_>>,
        adj: Adjustment,
    ) -> ContainerResult<()> {
        let nri = NriAdjust {
            draft: draft_of(spec, "img"),
            answers: vec![answer("10-p", adj)],
        };
        adjust(
            &nri,
            &Policy::default(),
            facts,
            &[],
            false,
            "img",
            "c1",
            links,
            spec,
        )
    }

    fn tmpfs_adj(dest: &str) -> Adjustment {
        Adjustment {
            mounts: vec![tmpfs_at(dest)],
            ..Adjustment::default()
        }
    }

    /// `adj` on the container `spec`, with the links of the image that has
    /// `names`, and then of a directory that has them.
    fn on_both_spec(
        names: Names,
        facts: &Facts,
        adj: &Adjustment,
        spec: Value,
    ) -> [ContainerResult<()>; 2] {
        let tree = image_of(names);
        let dir = dir_of(names);
        [Links::Image(&tree), Links::Dir(dir.path())].map(|l| {
            let mut spec = spec.clone();
            adjust_with_links(&mut spec, facts, Some(l), adj.clone())
        })
    }

    fn mount_at(dest: &str) -> Adjustment {
        Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: dest.into(),
                kind: "bind".into(),
                source: "/etc".into(),
                options: vec!["rbind".into()],
            })],
            ..Adjustment::default()
        }
    }

    /// A directory root whose links lead to the places a plugin must not
    /// mount at (and a few that lead nowhere wrong).
    fn adversarial_dir() -> tempfile::TempDir {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        for d in ["mnt", "real/deep", "a/b"] {
            std::fs::create_dir_all(r.join(d)).unwrap();
        }
        std::fs::write(r.join("file"), "").unwrap();
        for (name, to) in [
            ("outside", "/proc"),
            ("mnt/data", "/img"),
            ("mnt/sys", "../sys"),
            ("mnt/top", ".."),
            ("escape", "../../../../proc"),
            ("a/b/up", "../.."),
            ("loop1", "loop2"),
            ("loop2", "loop1"),
            ("self", "self"),
            ("mid", "real"),
            ("real/planted", "/sys"),
            ("viafile", "file/x"),
            ("dots", "/real/deep/../../mnt/./data"),
        ] {
            symlink(to, r.join(name)).unwrap();
        }
        symlink(std::ffi::OsStr::from_bytes(b"/pr\xffoc"), r.join("latin")).unwrap();
        dir
    }

    #[test]
    fn the_links_of_a_directory_are_found_where_they_are_and_followed_nowhere() {
        let dir = adversarial_dir();
        let root = open_root(dir.path()).unwrap();
        for (path, link) in [
            ("/", None),
            ("/real/deep", None),
            ("//real//deep/", None),
            // (a link: absolute, relative, to itself, in a loop, to a name
            // that is not UTF-8: none is read, none followed)
            ("/outside", Some("/outside")),
            ("/outside/sys/x", Some("/outside")),
            ("/mnt/data/x", Some("/mnt/data")),
            ("/mnt/top/outside", Some("/mnt/top")),
            ("/escape/sys", Some("/escape")),
            ("/loop1/x", Some("/loop1")),
            ("/self", Some("/self")),
            ("/latin/x", Some("/latin")),
            ("/viafile", Some("/viafile")),
            // (a link in a middle name: the first one is told)
            ("/mid/planted/kernel", Some("/mid")),
            ("/real/planted/kernel", Some("/real/planted")),
            ("/a/b/up/x", Some("/a/b/up")),
            // (names that are not there, and what is under a file)
            ("/nothing/here", None),
            ("/file/x", None),
            ("/real/new/dir", None),
        ] {
            assert_eq!(
                first_link_in_dir(&root, path).unwrap().as_deref(),
                link,
                "{path}"
            );
        }
        // (`.` and `..` are not judged; the text of such a path is refused
        // by the rules)
        for path in ["/a/../x", "/a/./b", "/..", "/nothing/./x", "/nothing/../x"] {
            assert!(first_link_in_dir(&root, path).is_err(), "{path}");
        }
        // (the links of the directory, not those of the host: the root has
        // a link `/etc` where the host has a directory)
        let host = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host.path().join("root")).unwrap();
        std::os::unix::fs::symlink("/proc", host.path().join("root/etc")).unwrap();
        let root = open_root(&host.path().join("root")).unwrap();
        assert_eq!(
            first_link_in_dir(&root, "/etc/x").unwrap().as_deref(),
            Some("/etc")
        );
    }

    #[test]
    fn the_walks_of_an_image_and_of_a_directory_find_the_same_links() {
        use velarx_fuse::view::ImageTree;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        const NAMES: [&str; 4] = ["a", "b", "c", "d"];
        let mut found = 0;
        for _ in 0..200 {
            // (a few directories and links, parents first)
            let mut made: Vec<(String, Option<String>)> = Vec::new();
            let mut dirs = vec![String::new()];
            for _ in 0..next(9) {
                let parent = dirs[next(dirs.len())].clone();
                let path = if parent.is_empty() {
                    NAMES[next(4)].to_string()
                } else {
                    format!("{parent}/{}", NAMES[next(4)])
                };
                if made.iter().any(|(p, _)| *p == path) || path.split('/').count() > 3 {
                    continue;
                }
                if next(3) == 0 {
                    let to = ["/a", "b", "..", "/proc/sys", "a/b"][next(5)];
                    made.push((path, Some(to.to_string())));
                } else {
                    dirs.push(path.clone());
                    made.push((path, None));
                }
            }
            let names: Vec<(&str, Option<&str>)> = made
                .iter()
                .map(|(p, to)| (p.as_str(), to.as_deref()))
                .collect();
            let tree = image_of(&names);
            let dir = dir_of(&names);
            let root = open_root(dir.path()).unwrap();
            for _ in 0..20 {
                let path: String = (0..1 + next(5))
                    .map(|_| format!("/{}", NAMES[next(4)]))
                    .collect();
                let (in_image, in_dir) = (tree.first_link(&path), first_link_in_dir(&root, &path));
                assert_eq!(in_image, in_dir, "{path} in {names:?}");
                found += usize::from(in_image.is_ok_and(|l| l.is_some()));
            }
        }
        assert!(found > 100, "{found}");
    }

    #[test]
    fn a_link_of_a_directory_in_the_path_of_a_mount_is_refused() {
        let dir = adversarial_dir();
        let facts = Facts {
            image_mounts: vec!["/img".into()],
            ..facts()
        };
        let adjust_dir = |spec: &mut Value, links: Option<Links<'_>>, adj: Adjustment| {
            adjust_with_links(spec, &facts, links, adj)
        };
        for dest in [
            "/mnt/data/x",
            "/mnt/data",
            "/outside/sys",
            "/outside",
            "/mid/planted/kernel",
            "/mnt/sys/kernel",
            "/mnt/top",
            "/escape/sys",
            "/dots/x",
            "/loop1/x",
            "/self",
            "/latin/x",
            "/viafile",
        ] {
            // (the text of the path is fine on its own)
            adjust_dir(&mut generated(), None, mount_at(dest))
                .unwrap_or_else(|e| panic!("{dest}: {e}"));
            let mut spec = generated();
            let before = spec.clone();
            let e =
                adjust_dir(&mut spec, Some(Links::Dir(dir.path())), mount_at(dest)).unwrap_err();
            assert!(
                matches!(e, ContainerError::InvalidArgument(_)),
                "{dest}: {e}"
            );
            assert!(e.to_string().contains("is a symbolic link"), "{dest}: {e}");
            assert_eq!(spec, before, "{dest}: the configuration is left as it was");
        }
        // (a device node is judged the same)
        let mut spec = generated();
        assert!(adjust_dir(
            &mut spec,
            Some(Links::Dir(dir.path())),
            node_at("/outside/mem")
        )
        .is_err());
        // (what is missing is not a link)
        for dest in ["/nothing/here", "/mnt/new", "/real/deep/x", "/a/b/c"] {
            adjust_dir(
                &mut generated(),
                Some(Links::Dir(dir.path())),
                mount_at(dest),
            )
            .unwrap_or_else(|e| panic!("{dest}: {e}"));
        }
        // (a directory that cannot be opened is refused, when there is a
        // path to look at, and not when there is none)
        let gone = dir.path().join("gone");
        let e = adjust_dir(&mut generated(), Some(Links::Dir(&gone)), mount_at("/x")).unwrap_err();
        assert!(e.to_string().contains("cannot be read"), "{e}");
        let env = Adjustment {
            env: vec![Edit::Set(KeyValue::new("A", "1"))],
            ..Adjustment::default()
        };
        adjust_dir(&mut generated(), Some(Links::Dir(&gone)), env).unwrap();
    }

    #[test]
    fn a_dot_dot_after_a_link_does_not_take_a_mount_where_none_may_be() {
        // (`/mnt/data` is a link to `/img`, a mount of the image: the
        // runtime goes through it before the `..`, to `/img/marker`)
        let tree = adversarial_image();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let facts = Facts {
            image_mounts: vec!["/img".into()],
            ..facts()
        };
        for dest in ["/mnt/data/../marker", "/mnt/./other", "/mnt/data/.."] {
            for tree in [Some(tree), None] {
                let mut spec = generated();
                let before = spec.clone();
                let e = adjust_plain(&mut spec, &facts, tree, mount_at(dest)).unwrap_err();
                assert!(
                    matches!(e, ContainerError::InvalidArgument(_)),
                    "{dest}: {e}"
                );
                assert!(e.to_string().contains(dest), "{e}");
                assert_eq!(spec, before);
            }
        }
        // a device node and a mount of a CDI device, the same
        assert!(adjust_plain(
            &mut generated(),
            &facts,
            Some(tree),
            node_at("/mnt/data/../null")
        )
        .is_err());
        let dir = cdi_dir(
            "      deviceNodes:\n        - path: /mnt/data/../null\n          hostPath: /dev/null\n",
        );
        let e = named_cdi(
            &dir,
            &mut generated(),
            &Policy::default(),
            &facts,
            Some(tree),
        )
        .unwrap_err();
        assert!(e.to_string().contains("no . or .. component"), "{e}");
        let dir = cdi_dir(
            "      mounts:\n        - hostPath: /etc\n          containerPath: /mnt/data/../m\n",
        );
        let e = named_cdi(
            &dir,
            &mut generated(),
            &Policy::default(),
            &facts,
            Some(tree),
        )
        .unwrap_err();
        assert!(e.to_string().contains("no . or .. component"), "{e}");
        // (a link whose own text has a `..` through a mount of the
        // container: refused where it starts, the walk never reads it)
        let names: Names = &[("z", Some("/proc/net/../../sysrq-trigger"))];
        link_refused(names, &facts, &mount_at("/z"), "/z");
        link_refused(names, &facts, &node_at("/z"), "/z");
    }

    #[test]
    fn mounts_that_the_runtime_would_make_through_links_in_turn_are_refused_each_alone() {
        // (/x/y is a link to /m, a directory with a link q to /proc/sys/
        // kernel: the runtime makes /m/q first, where the text of
        // /x/y says nothing, and then the one at /x/y goes through the link
        // onto /proc/sys/kernel)
        let names: Names = &[
            ("x", None),
            ("x/y", Some("/m")),
            ("m", None),
            ("m/q", Some("/proc/sys/kernel")),
        ];
        let facts = facts();
        let both = Adjustment {
            mounts: vec![tmpfs_at("/x/y"), tmpfs_at("/m/q")],
            ..Adjustment::default()
        };
        link_refused(names, &facts, &both, "/x/y");
        for (dest, link) in [("/x/y", "/x/y"), ("/m/q", "/m/q"), ("/x/y/q", "/x/y")] {
            let alone = Adjustment {
                mounts: vec![tmpfs_at(dest)],
                ..Adjustment::default()
            };
            link_refused(names, &facts, &alone, link);
        }
        // (the other order, and a device and a removal at them)
        let reverse = Adjustment {
            mounts: vec![tmpfs_at("/m/q"), tmpfs_at("/x/y")],
            ..Adjustment::default()
        };
        link_refused(names, &facts, &reverse, "/m/q");
        link_refused(names, &facts, &node_at("/m/q"), "/m/q");
        // (the directories themselves are fine)
        for done in on_both(names, &facts, &mount_at("/m/ok")) {
            done.unwrap();
        }
    }

    /// `with` is pushed to the mounts of a plain container.
    fn with_mounts(extra: Vec<Value>) -> Value {
        let mut spec = generated();
        spec["mounts"].as_array_mut().unwrap().extend(extra);
        spec
    }

    fn bind_json(dest: &str, source: &str) -> Value {
        json!({"destination": dest, "type": "bind", "source": source, "options": ["rbind"]})
    }

    fn device_adj(path: &str) -> Adjustment {
        node_at(path)
    }

    #[test]
    fn a_link_of_the_image_at_proc_or_sys_is_followed_to_its_place() {
        // (/proc is a link to /fp: procfs is made at /fp, so a mount at
        // /fp/sys/kernel is under /proc, and one elsewhere is fine)
        let proc_link: Names = &[("proc", Some("/fp")), ("fp", None)];
        let sys_link: Names = &[("sys", Some("/fs")), ("fs", None)];
        for names in [proc_link, sys_link] {
            let under = format!("/{}/sys/kernel", names[1].0);
            for (what, done) in
                ["image", "directory"]
                    .into_iter()
                    .zip(on_both(names, &facts(), &mount_at(&under)))
            {
                let e = done.expect_err(what).to_string();
                assert!(e.contains(policy::Rule::MountSystem.text()), "{what}: {e}");
            }
            for adj in [
                mount_at("/elsewhere"),
                node_at("/dev/elsewhere"),
                Adjustment {
                    mounts: vec![Edit::Remove("/elsewhere".into())],
                    ..Adjustment::default()
                },
            ] {
                for done in on_both(names, &facts(), &adj) {
                    done.unwrap();
                }
            }
        }
    }

    #[test]
    fn a_kubernetes_pod_with_var_run_a_link_to_run_gets_its_devices_and_mounts() {
        // (the service account is mounted at /var/run/secrets/..., and the
        // images of most distributions have /var/run -> /run)
        let names: Names = &[("var", None), ("var/run", Some("/run")), ("run", None)];
        let sa = "/var/run/secrets/kubernetes.io/serviceaccount";
        let spec = || with_mounts(vec![bind_json(sa, "/srv/sa")]);
        let tree = image_of(names);
        let dir = dir_of(names);
        let both = |adj: Adjustment, spec: Value| {
            [Links::Image(&tree), Links::Dir(dir.path())].map(|l| {
                let mut spec = spec.clone();
                adjust_with_links(&mut spec, &facts(), Some(l), adj.clone())
            })
        };
        // (a device, a mount, and both: accepted)
        for adj in [node_at("/dev/nvidia0"), mount_at("/opt/x")] {
            for done in both(adj, spec()) {
                done.unwrap();
            }
        }
        // (a mount over or under the real place of the volume: refused)
        for dest in [
            "/run/secrets",
            "/run/secrets/kubernetes.io",
            &format!("{}/x", sa.replace("/var/run", "/run")),
        ] {
            for done in both(mount_at(dest), spec()) {
                let e = done.expect_err(dest).to_string();
                assert!(
                    e.contains(policy::Rule::MountUnderMount.text()),
                    "{dest}: {e}"
                );
            }
        }
        // (and one through the link, which the plugin must name by its real path)
        for done in both(mount_at("/var/run/x"), spec()) {
            assert!(done
                .unwrap_err()
                .to_string()
                .contains("/var/run is a symbolic link"));
        }
    }

    #[test]
    fn an_own_mount_that_cannot_be_placed_closes_the_mounts_only_then() {
        let names: Names = &[("var", None), ("var/run", Some("/run")), ("run", None)];
        // (a loop of links, and a path the rules cannot read)
        let loops: Names = &[("a", Some("/b")), ("b", Some("/a"))];
        for (names, dest) in [(loops, "/a/vol"), (names, "/x/../y")] {
            let tree = image_of(names);
            let e = adjust_plain(
                &mut with_mounts(vec![bind_json(dest, "/srv")]),
                &facts(),
                Some(&tree),
                mount_at("/opt/x"),
            )
            .unwrap_err()
            .to_string();
            assert!(
                e.contains("cannot be placed") || e.contains("cannot read"),
                "{e}"
            );
        }
        // (a plain container with the same image has none of that)
        let tree = image_of(names);
        adjust_plain(&mut generated(), &facts(), Some(&tree), mount_at("/opt/x")).unwrap();
    }

    #[test]
    fn a_volume_at_a_path_with_a_link_in_it_is_judged_where_it_is() {
        // (/var/run is a link to /run: a volume at /var/run/vol is at
        // /run/vol, and a plugin's mount under /run/vol/l goes under it)
        let names: Names = &[("var", None), ("var/run", Some("/run")), ("run", None)];
        let tree = image_of(names);
        let vol = || with_mounts(vec![bind_json("/var/run/vol", "/srv")]);
        let e =
            adjust_plain(&mut vol(), &facts(), Some(&tree), mount_at("/run/vol/l/m2")).unwrap_err();
        assert!(
            e.to_string().contains(policy::Rule::MountUnderMount.text()),
            "{e}"
        );
        adjust_plain(&mut vol(), &facts(), Some(&tree), mount_at("/run/other")).unwrap();
        adjust_plain(
            &mut generated(),
            &facts(),
            Some(&tree),
            mount_at("/run/vol/l/m2"),
        )
        .unwrap();
    }

    #[test]
    fn a_volume_under_a_volume_is_where_the_content_of_the_first_leads() {
        // (a link /data/a -> /target in the emptyDir at /data: the configMap
        // at /data/a/b is made in /target, where a plugin's bind may be)
        let spec = || {
            with_mounts(vec![
                bind_json("/data", "/srv/data"),
                bind_json("/data/a/b", "/srv/cm"),
            ])
        };
        let names: Names = &[("data", None)];
        for done in on_both_spec(names, &facts(), &mount_at("/target"), spec()) {
            let e = done.unwrap_err().to_string();
            assert!(e.contains("under a volume that can hold links"), "{e}");
        }
        // (a mount that holds no links, and a device, are not concerned)
        for done in on_both_spec(names, &facts(), &tmpfs_adj("/target"), spec()) {
            done.unwrap();
        }
        for done in on_both_spec(names, &facts(), &device_adj("/dev/nvidia0"), spec()) {
            done.unwrap();
        }
        // (nor is a container whose volumes are apart, or /sys of a rootless
        // container, a bind with /sys/fs/cgroup under it)
        let apart = with_mounts(vec![bind_json("/data", "/s"), bind_json("/data2", "/s")]);
        for done in on_both_spec(names, &facts(), &mount_at("/target"), apart) {
            done.unwrap();
        }
        let sys = with_mounts(vec![
            bind_json("/sys", "/sys"),
            json!({"destination": "/sys/fs/cgroup", "type": "cgroup2", "source": "cgroup"}),
        ]);
        for done in on_both_spec(names, &facts(), &mount_at("/target"), sys) {
            done.unwrap();
        }
    }

    #[test]
    fn a_bind_of_a_file_at_a_link_is_placed_where_the_link_leads() {
        // (the image has /etc/resolv.conf -> /a/x/resolv.conf: the engine's
        // bind goes to /a/x, where a plugin's bind of a host directory,
        // made first, would hold it)
        let names: Names = &[
            ("etc", None),
            ("etc/resolv.conf", Some("/a/x/resolv.conf")),
            ("a", None),
            ("a/x", None),
        ];
        let host = tempfile::tempdir().unwrap();
        let file = host.path().join("resolv.conf");
        std::fs::write(&file, "").unwrap();
        let spec = || {
            with_mounts(vec![json!({
                "destination": "/etc/resolv.conf", "type": "bind",
                "source": file, "options": ["rbind", "ro"]
            })])
        };
        for done in on_both_spec(names, &facts(), &mount_at("/a/x"), spec()) {
            let e = done.unwrap_err().to_string();
            assert!(e.contains(policy::Rule::MountUnderMount.text()), "{e}");
        }
        for done in on_both_spec(names, &facts(), &mount_at("/elsewhere"), spec()) {
            done.unwrap();
        }
    }

    #[test]
    fn what_the_container_hides_of_the_image_is_not_judged() {
        // (the image has /dev/net and /dev/shm as links: /dev is a tmpfs of
        // the container, which has none of them; a --tmpfs at /scratch hides
        // the same, one that copies up does not)
        let names: Names = &[
            ("dev", None),
            ("dev/net", Some("/x")),
            ("dev/shm", Some("/y")),
            ("scratch", None),
            ("scratch/l", Some("/z")),
            ("copy", None),
            ("copy/l", Some("/z")),
        ];
        let tmp = |dest: &str, opts: &[&str]| json!({"destination": dest, "type": "tmpfs", "source": "tmpfs", "options": opts});
        let spec = || with_mounts(vec![tmp("/scratch", &[]), tmp("/copy", &["tmpcopyup"])]);
        for adj in [
            node_at("/dev/net/tun"),
            mount_at("/dev/net/tun"),
            mount_at("/scratch/l/m"),
        ] {
            for done in on_both_spec(names, &facts(), &adj, spec()) {
                done.unwrap();
            }
        }
        for done in on_both_spec(names, &facts(), &mount_at("/copy/l/m"), spec()) {
            assert!(done
                .unwrap_err()
                .to_string()
                .contains("/copy/l is a symbolic link"));
        }
        // (and the link of a path that is not hidden still counts)
        for done in on_both_spec(names, &facts(), &mount_at("/x/dev/net/y"), spec()) {
            done.unwrap();
        }
    }

    #[test]
    fn a_mount_that_went_leaves_nothing_under_it_in_the_image() {
        // (a plugin that removes /dev, the tmpfs of the runtime: /dev/pts
        // and the nodes would be made in the /dev of the image)
        let remove = |dest: &str| Adjustment {
            mounts: vec![Edit::Remove(dest.into())],
            ..Adjustment::default()
        };
        let mut spec = generated();
        let before = spec.clone();
        let e = adjust_with_links(&mut spec, &facts(), None, remove("/dev")).unwrap_err();
        assert!(e.to_string().contains("went that mounts or devices"), "{e}");
        assert_eq!(spec, before);
        // (one with nothing under it goes: the container's /dev/mqueue)
        let mut spec = generated();
        adjust_with_links(&mut spec, &facts(), None, remove("/dev/mqueue")).unwrap();
        // (the same with an image that has a link `/d` to /dev: /dev is
        // judged as it says, and a path through /d is not looked at)
        let names: Names = &[("d", Some("/dev"))];
        let tree = image_of(names);
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let e = adjust_with_links(
            &mut generated(),
            &facts(),
            Some(Links::Image(tree)),
            remove("/dev"),
        )
        .unwrap_err();
        assert!(e.to_string().contains("went that mounts or devices"), "{e}");
        link_refused(names, &facts(), &remove("/d"), "/d");
        link_refused(names, &facts(), &mount_at("/d/pts"), "/d");
    }

    #[test]
    fn a_path_too_deep_to_look_at_is_refused() {
        let names: Names = &[("a", None)];
        let deep = |n: usize| format!("/a{}", "/b".repeat(n - 1));
        let max = velarx_fuse::view::MAX_LINK_DEPTH;
        for done in on_both(names, &facts(), &mount_at(&deep(max))) {
            done.unwrap();
        }
        for (what, done) in ["image", "directory"].into_iter().zip(on_both(
            names,
            &facts(),
            &mount_at(&deep(max + 1)),
        )) {
            let e = done.expect_err(what).to_string();
            assert!(e.contains("names deep"), "{what}: {e}");
        }
        // (many short paths are fine: the walk of each is bounded)
        let many = Adjustment {
            mounts: (0..4000).map(|i| tmpfs_at(&format!("/a/m{i}"))).collect(),
            ..Adjustment::default()
        };
        for done in on_both(names, &facts(), &many) {
            done.unwrap();
        }
    }

    #[test]
    fn a_walk_that_goes_into_another_mount_of_a_directory_is_refused() {
        // (`/` holds `/proc`, a mount of its own: the overlay of `--rootfs
        // PATH:O` does not show what is mounted under its lower
        // directory, so what the walk reads there is not what the container
        // sees)
        let root = open_root(std::path::Path::new("/")).unwrap();
        for path in ["/proc/self/x", "/proc"] {
            let e = first_link_in_dir(&root, path).unwrap_err();
            assert!(e.contains("another mount"), "{path}: {e}");
        }
        // (names that are not there are fine)
        assert_eq!(first_link_in_dir(&root, "/nothing/x"), Ok(None));
    }

    #[test]
    fn a_loop_of_links_of_the_image_is_a_link_in_the_path() {
        let names: Names = &[("a", Some("/b")), ("b", Some("/a"))];
        // (the text is fine without the image, and the first link is told
        // with it: no link is followed, so a loop is no trouble)
        adjust_plain(&mut generated(), &facts(), None, mount_at("/a/x")).unwrap();
        link_refused(names, &facts(), &mount_at("/a/x"), "/a");
        link_refused(names, &facts(), &mount_at("/b"), "/b");
    }

    #[test]
    fn nothing_is_mounted_under_a_volume_of_the_container() {
        let volume = |spec: &mut Value| {
            spec["mounts"].as_array_mut().unwrap().push(json!({
                "destination": "/vol", "type": "bind", "source": "/h", "options": ["rbind"]
            }));
        };
        // (a link of the volume, which the runtime follows, to the mount
        // of an image: the text of the path says nothing of it)
        let mut spec = generated();
        volume(&mut spec);
        let before = spec.clone();
        let e = adjust_plain(&mut spec, &facts(), None, mount_at("/vol/l/m2")).unwrap_err();
        assert!(e.to_string().contains("under another mount"), "{e}");
        assert_eq!(spec, before);
        adjust_plain(&mut spec, &facts(), None, mount_at("/other/m2")).unwrap();
        // and what a CDI device mounts there
        let dir = cdi_dir(
            "      mounts:\n        - hostPath: /etc\n          containerPath: /vol/l/m2\n          options: [ro, bind]\n",
        );
        let mut spec = generated();
        volume(&mut spec);
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts(), None).unwrap_err();
        assert!(
            e.to_string().contains("under a mount that holds links"),
            "{e}"
        );
        // two mounts of a plugin, one under the other, in either order
        for order in [["/a", "/a/l/m2"], ["/a/l/m2", "/a"]] {
            let mut adj = mount_at(order[0]);
            adj.mounts.extend(mount_at(order[1]).mounts);
            let e = adjust_plain(&mut generated(), &facts(), None, adj).unwrap_err();
            assert!(e.to_string().contains("under another mount"), "{e}");
        }
        // a link the runtime makes in /dev
        let e = adjust_plain(&mut generated(), &facts(), None, mount_at("/dev/fd/3")).unwrap_err();
        assert!(e.to_string().contains("under a link of /dev"), "{e}");
    }

    #[test]
    fn an_rdt_group_is_judged_by_the_name_the_engine_writes() {
        let edit = Adjustment {
            rdt: Some(velarx_nri_core::RdtEdit {
                clos_id: Some("g".repeat(128)),
                schemata: Some(vec!["L3:0=f".into()]),
                ..Default::default()
            }),
            ..Adjustment::default()
        };
        let run = |container: &str| {
            let mut spec = generated();
            let nri = NriAdjust {
                draft: draft_of(&spec, "img"),
                answers: vec![answer("10-p", edit.clone())],
            };
            let done = adjust(
                &nri,
                &Policy::default(),
                &facts(),
                &[],
                false,
                "img",
                container,
                None,
                &mut spec,
            );
            (done, spec)
        };
        // (the name and the id of the container: a name of the file system)
        let (done, spec) = run("c1");
        done.unwrap();
        assert_eq!(
            spec["linux"]["intelRdt"]["closID"],
            format!("{}-c1", "g".repeat(128))
        );
        // (and not one that is too long for it)
        let before = generated();
        let (done, spec) = run(&"c".repeat(200));
        let e = done.unwrap_err();
        assert!(e.to_string().contains("not a name resctrl has"), "{e}");
        assert_eq!(
            spec["linux"].get("intelRdt"),
            before["linux"].get("intelRdt")
        );
    }

    #[test]
    fn a_group_without_schemata_is_named_for_its_container_unless_it_exists() {
        // (a plugin that names a group `foo-<id of another container>`: the
        // removal of that container takes the groups named `-<its id>`, and
        // this one is not made under that name)
        let other = "0123456789abcdef0123456789abcdef";
        let group = |name: &str, facts: &Facts| {
            let mut spec = generated();
            let adj = Adjustment {
                rdt: Some(velarx_nri_core::RdtEdit {
                    clos_id: Some(name.into()),
                    ..Default::default()
                }),
                ..Adjustment::default()
            };
            adjusted(
                &mut spec,
                &Policy::default(),
                facts,
                vec![answer("10-p", adj)],
            )
            .unwrap();
            spec["linux"]["intelRdt"]["closID"].clone()
        };
        let name = format!("foo-{other}");
        assert_eq!(group(&name, &facts()), json!(format!("{name}-c1")));
        // (one that exists is joined as it is: the plugin makes nothing)
        let facts = Facts {
            resctrl_groups: vec!["shared".into()],
            ..facts()
        };
        assert_eq!(group("shared", &facts), json!("shared"));
        assert_eq!(group("new", &facts), json!("new-c1"));
    }

    #[test]
    fn a_cdi_device_does_not_add_groups_or_write_schemata_of_a_group_that_exists() {
        let gids = cdi_dir("      additionalGids: [44]\n");
        let mut spec = generated();
        let before = spec.clone();
        let e = named_cdi(&gids, &mut spec, &Policy::default(), &facts(), None).unwrap_err();
        assert!(e.to_string().contains("supplementary groups"), "{e}");
        assert_eq!(spec, before);
        // (a group the container had stays: nothing is added)
        let mut with = generated();
        with["process"]["user"]["additionalGids"] = json!([44]);
        named_cdi(&gids, &mut with, &Policy::default(), &facts(), None).unwrap();
        // the group `/` and a group of another container, with schemata
        for id in ["\"/\"", "shared", "info"] {
            let dir = cdi_dir(&format!(
                "      intelRdt:\n        closID: {id}\n        l3CacheSchema: \"L3:0=f\"\n"
            ));
            let facts = Facts {
                resctrl_groups: vec!["shared".into()],
                ..facts()
            };
            let e =
                named_cdi(&dir, &mut generated(), &Policy::default(), &facts, None).unwrap_err();
            assert!(
                e.to_string().contains("RDT group") || e.to_string().contains("schemata"),
                "{id}: {e}"
            );
        }
        // a new group is fine, and a plugin that changes the group of the
        // device keeps the schemata the device wrote (the model has them)
        let dir = cdi_dir(
            "      intelRdt:\n        closID: gold\n        l3CacheSchema: \"L3:0=f\"\n        memBwSchema: \"MB:0=50\"\n",
        );
        let mut spec = generated();
        let nri = NriAdjust {
            draft: draft_of(&spec, "img"),
            answers: vec![answer(
                "10-p",
                Adjustment {
                    cdi_devices: vec!["fake.vendor.com/dev=d0".into()],
                    rdt: Some(velarx_nri_core::RdtEdit {
                        enable_monitoring: Some(true),
                        ..Default::default()
                    }),
                    ..Adjustment::default()
                },
            )],
        };
        adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[dir.path().into()],
            false,
            "img",
            "c1",
            None,
            &mut spec,
        )
        .unwrap();
        let rdt = &spec["linux"]["intelRdt"];
        // (a new group that gets schemata is the container's: two that
        // name `gold` at once do not share it)
        assert_eq!(rdt["closID"], "gold-c1");
        assert_eq!(rdt["l3CacheSchema"], "L3:0=f");
        assert_eq!(rdt["memBwSchema"], "MB:0=50");
        assert_eq!(rdt["enableMonitoring"], true);
    }

    #[test]
    fn the_facts_follow_the_namespaces_of_the_container() {
        let config = ContainerConfig::default();
        let facts = |f: &dyn Fn(&mut CreateContainerRequest)| {
            let mut req = CreateContainerRequest::default();
            f(&mut req);
            facts_of(&req, &config, true, r#"{"linux":{"memoryPolicy":{}}}"#)
        };
        let own = facts(&|_| {});
        assert!(own.own_net && own.own_ipc && own.hugetlb && own.memory_policy);
        let host = facts(&|r| {
            r.network_mode = NetworkMode::Host;
            r.ipc_mode = NsMode::Host;
            r.privileged = true;
        });
        assert!(!host.own_net && !host.own_ipc && host.privileged);
        // a member of a pod is in the namespaces of its infra container
        let member = facts(&|r| {
            r.pod = Some("p".into());
            r.network_mode = NetworkMode::Container("infra".into());
            r.ipc_mode = NsMode::Container("infra".into());
        });
        assert!(member.own_net && member.own_ipc);
        // (not another container's)
        let joined = facts(&|r| r.network_mode = NetworkMode::Container("other".into()));
        assert!(!joined.own_net);
        // (a runtime that prints no features has no memory policy)
        let none = facts_of(&CreateContainerRequest::default(), &config, false, "");
        assert!(!none.memory_policy && !none.hugetlb);
    }

    #[test]
    fn the_image_mounts_are_the_targets_of_the_mounts_of_an_image() {
        let mount = |target: &str, image: bool| velarx_wire::request::MountConfig {
            target: target.into(),
            image: image.then(Default::default),
            ..Default::default()
        };
        let config = ContainerConfig {
            mounts: vec![mount("/plain", false), mount("/img", true)],
            ..Default::default()
        };
        let facts = facts_of(&CreateContainerRequest::default(), &config, false, "");
        assert_eq!(facts.image_mounts, ["/img"]);
    }
}
