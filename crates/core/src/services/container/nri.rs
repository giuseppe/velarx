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
use velarx_nri_core::{apply, policy, Adjustment, Edit, Facts, Merged, Mount, Policy, Spec};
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
        let made = crate::off_thread(move || {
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
        // (where the links of the image lead them: `led` looks it up)
        resolved: Default::default(),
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

/// Where the symbolic links are that the paths of the plugins are followed
/// through.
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

/// The most links the walks of one pass of [`led`] follow together.
const MAX_LINK_STEPS: usize = 4096;

/// `facts` with where the symbolic links of the root file system lead the
/// places of the mounts of the image and of the mounts and devices in
/// `specs` and in the adjustment: the runtime follows them when it makes a
/// mount or a node, so the policy must look at where they lead (`links`
/// are those of the image, or of the directory of a container of one; with
/// none, nothing is followed).  A path that the links loop in, that
/// cannot be judged or that takes more than [`MAX_LINK_STEPS`] links is an
/// error: the runtime would not make it where the text says either.
///
/// The runtime makes the mounts of the container over the root, so what
/// the root holds under one is not what a path through it reaches: the
/// walks follow no link at or under the place of a mount (those of `specs`,
/// of the image and of the adjustment, `/proc` and `/sys`, and where the
/// links of the root lead the first of them), and the rest of the path is
/// text there, which the rules judge as it says.
fn led(
    facts: &Facts,
    links: Option<Links<'_>>,
    adjustment: &Adjustment,
    specs: [&Spec; 3],
) -> Result<Facts, String> {
    let mut facts = facts.clone();
    let Some(links) = links else {
        return Ok(facts);
    };
    let (root, what) = match links {
        Links::Image(_) => (None, "the image"),
        Links::Dir(dir) => {
            let root = lead_in_dir_root(dir).map_err(|e| {
                format!(
                    "NRI: the root directory {} cannot be read: {e}",
                    dir.display()
                )
            })?;
            (Some(root), "the root directory")
        }
    };
    fn edited(e: &Edit<Mount>) -> &str {
        match e {
            Edit::Set(m) => &m.destination,
            Edit::Remove(d) => d,
        }
    }
    let mut mount_paths: std::collections::BTreeSet<&str> =
        facts.image_mounts.iter().map(String::as_str).collect();
    mount_paths.extend(adjustment.mounts.iter().map(edited));
    for spec in specs {
        mount_paths.extend(spec.mounts.iter().map(|m| m.destination.as_str()));
    }
    let mut paths = mount_paths.clone();
    paths.extend(adjustment.devices.iter().filter_map(|e| match e {
        Edit::Set(d) => Some(d.path.as_str()),
        Edit::Remove(_) => None,
    }));
    for spec in specs {
        paths.extend(spec.devices.iter().map(|d| d.path.as_str()));
    }
    let judged = |p: &str| p.starts_with('/') && !p.contains('\0');
    let clean_of = |p: &str| velarx_nri_core::path::clean(p);
    let walk = |path: &str,
                mounts: &std::collections::BTreeSet<String>,
                budget: &mut usize|
     -> Result<String, String> {
        let clean = clean_of(path);
        match (&links, &root) {
            (Links::Image(tree), _) => tree.lead(&clean, mounts, budget),
            (Links::Dir(_), Some(root)) => lead_in_dir(root, &clean, mounts, budget),
            (Links::Dir(_), None) => None,
        }
        .ok_or_else(|| {
            if *budget == 0 {
                format!(
                    "NRI: the path {path:?} cannot be followed in {what}: the paths of the \
                     adjustment take more than {MAX_LINK_STEPS} links in all"
                )
            } else {
                format!(
                    "NRI: the path {path:?} cannot be followed in {what} (a loop of links, \
                     a link that is not UTF-8, a mount point of the directory, or a file \
                     that cannot be read)"
                )
            }
        })
    };
    // (a first pass for where the links lead the mounts themselves: a mount
    // at a link is at the place the link leads to, which hides what the
    // image holds under it too)
    let mut mounts: std::collections::BTreeSet<String> = mount_paths
        .iter()
        .filter(|p| judged(p))
        .map(|p| clean_of(p))
        .chain(["/proc".to_string(), "/sys".to_string()])
        .filter(|p| p != "/")
        .collect();
    let written = mounts.clone();
    let mut budget = MAX_LINK_STEPS;
    for path in mount_paths.iter().filter(|p| judged(p)) {
        mounts.insert(walk(path, &written, &mut budget)?);
    }
    mounts.remove("/");
    let mut budget = MAX_LINK_STEPS;
    for path in paths.into_iter().filter(|p| judged(p)) {
        let to = walk(path, &mounts, &mut budget)?;
        let clean = clean_of(path);
        if to != clean {
            facts.resolved.insert(clean, to);
        }
    }
    Ok(facts)
}

/// The directory `dir`, opened to follow links from it.
fn lead_in_dir_root(dir: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    Ok(rustix::fs::open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Whether the names walked (from the root) are the place of one of
/// `mounts`.
/// (`next` is one more name after them, when there is.)
fn at_mount(
    mounts: &std::collections::BTreeSet<String>,
    names: &[Vec<u8>],
    next: Option<&[u8]>,
) -> bool {
    if (names.is_empty() && next.is_none()) || mounts.is_empty() {
        return false;
    }
    let mut path = Vec::new();
    for n in names.iter().map(Vec::as_slice).chain(next) {
        path.push(b'/');
        path.extend_from_slice(n);
    }
    std::str::from_utf8(&path).is_ok_and(|p| mounts.contains(p))
}

/// The most directories deep a walk of [`lead_in_dir`] holds open.
const MAX_HELD: usize = 512;

/// The clean absolute path that `path` leads to in the directory `root`,
/// as [`velarx_fuse::view::ImageTree::lead`] does it in an image (with the
/// same `mounts` and `budget`): the
/// symbolic links on the way are followed as the kernel follows them in a
/// root (`..` stays in it, an absolute target restarts at it, a link's own
/// `..` goes up from where the link is), by looking at one name at a time
/// below a descriptor of the directory, never at a path (so nothing is
/// followed out of it, and a magic link is never opened).  A `..` goes
/// back to the descriptor of the parent that the walk holds, never to the
/// `..` of the file system, which another process could move out of the
/// root.  What the directory does not hold, and what is under a file that
/// is not a directory, is kept as written.  None if the links loop (more
/// than 40 are followed), if a target is not UTF-8, if the walk goes into a
/// directory of another mount than the root's (the overlay of `--rootfs
/// PATH:O` does not show the mounts under its lower directory, so what is
/// there is not what the container sees) or if the directory cannot be
/// read: the caller refuses what it cannot judge.
///
/// This is what the directory holds now.  A change between this and the
/// start of the container (a link made or replaced by another container
/// that shares the directory, or by the operator) is not seen; see
/// docs/CRI.md.
fn lead_in_dir(
    root: &std::os::fd::OwnedFd,
    path: &str,
    mounts: &std::collections::BTreeSet<String>,
    budget: &mut usize,
) -> Option<String> {
    use rustix::fs::{openat, readlinkat, statx, AtFlags, FileType, Mode, OFlags, StatxFlags};
    use std::os::fd::{AsFd, OwnedFd};
    let mut todo: Vec<Vec<u8>> = path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .rev()
        .map(|c| c.as_bytes().to_vec())
        .collect();
    // (the names walked, the first `dirs.len()` of which are directories of
    // the root, held: past the first name it lacks, the rest is only text)
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut dirs: Vec<OwnedFd> = Vec::new();
    let mut links = 0;
    let open = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let what = |fd: &OwnedFd| {
        statx(
            fd,
            "",
            AtFlags::EMPTY_PATH,
            StatxFlags::TYPE | StatxFlags::MNT_ID,
        )
        .ok()
    };
    // (the mount of the root: a directory of another is not one the
    // container's root holds as the walk reads it)
    let of_root = what(root)?;
    let same_mount = |x: &rustix::fs::Statx| {
        (x.stx_dev_major, x.stx_dev_minor) == (of_root.stx_dev_major, of_root.stx_dev_minor)
            && x.stx_mnt_id == of_root.stx_mnt_id
    };
    while let Some(c) = todo.pop() {
        if c == b"." {
            continue;
        }
        if c == b".." {
            if names.pop().is_some() && names.len() < dirs.len() {
                dirs.pop();
            }
            continue;
        }
        // (at the place of a mount, what the root holds is hidden)
        if names.len() > dirs.len() || at_mount(mounts, &names, None) {
            names.push(c);
            continue;
        }
        let name = std::ffi::CString::new(c.clone()).ok()?;
        let cur = dirs.last().map_or(root.as_fd(), |d| d.as_fd());
        let fd = match openat(cur, name.as_c_str(), open, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                names.push(c);
                continue;
            }
            Err(_) => return None,
        };
        let stat = what(&fd)?;
        match FileType::from_raw_mode(stat.stx_mode.into()) {
            FileType::Symlink => {
                links += 1;
                *budget = budget.checked_sub(1)?;
                if links > 40 {
                    return None;
                }
                let target = readlinkat(&fd, "", Vec::new()).ok()?.into_bytes();
                // (a target that is not UTF-8 is read with other names than
                // the kernel's: refuse it)
                std::str::from_utf8(&target).ok()?;
                if target.first() == Some(&b'/') {
                    names.clear();
                    dirs.clear();
                }
                todo.extend(
                    target
                        .split(|b| *b == b'/')
                        .filter(|p| !p.is_empty())
                        .rev()
                        .map(<[u8]>::to_vec),
                );
            }
            FileType::Directory => {
                // (the place of a mount of the container is where the walk
                // stops: what is in it is not the root's)
                let ours = at_mount(mounts, &names, Some(&c));
                if !(same_mount(&stat) || ours) || dirs.len() >= MAX_HELD {
                    return None;
                }
                names.push(c);
                dirs.push(fd);
            }
            _ => names.push(c),
        }
    }
    let names: Vec<&str> = names
        .iter()
        .map(|n| std::str::from_utf8(n))
        .collect::<Result<_, _>>()
        .ok()?;
    Some(format!("/{}", names.join("/")))
}

/// The RDT group of the container, when it is new and gets schemata, is named
/// for the container (`gold` is `gold-<id>`): two containers created at the
/// same time that name the same new group would both pass the check (it asks
/// resctrl for the groups that exist), and the runtime of the second would
/// write its schemata to the group of the first.  A group that the
/// container had before the adjustment is as it was.
fn unique_group(after: &mut Spec, original: &Spec, container: &str) -> ContainerResult<()> {
    if after.rdt == original.rdt {
        return Ok(());
    }
    let Some(rdt) = after.rdt.as_mut() else {
        return Ok(());
    };
    let writes =
        rdt.schemata.is_some() || rdt.l3_cache_schema.is_some() || rdt.mem_bw_schema.is_some();
    if let (true, Some(id)) = (writes, rdt.clos_id.as_mut()) {
        id.push('-');
        id.push_str(container);
        if !policy::group_written(id) {
            return Err(ContainerError::InvalidArgument(format!(
                "NRI: the RDT group {id:?} is not a name resctrl has"
            )));
        }
    }
    Ok(())
}

/// Apply the answers of the plugins to `spec`: the draft must be the one the
/// plugins were shown, the answers must not conflict, and the policy must
/// allow them; `cdi_dirs` are where the names of CDI devices are looked
/// up, `links` is where the symbolic links are that the paths are
/// followed through (see [`led`]).  `spec` is left as it was when this fails.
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
    let mut facts = led(facts, links, &adjustment, [&original, &with_cdi, &after])
        .map_err(ContainerError::InvalidArgument)?;
    // (the mounts of the container that hold links: nothing of a plugin or
    // of a CDI device is mounted under them)
    facts.link_holders = original
        .mounts
        .iter()
        .filter(|m| policy::holds_links(m))
        .map(|m| m.destination.clone())
        .collect();
    // (and the places of all of them, which no mount of a plugin may be over)
    facts.placed = original
        .mounts
        .iter()
        .map(|m| m.destination.clone())
        .chain(original.devices.iter().map(|d| d.path.clone()))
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
    unique_group(&mut after, &original, container)?;
    write_oci(&mut made, &before, &after);
    *spec = made;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use velarx_nri_core::{Device, Hook, KeyValue, Namespace, Rlimit, SeccompPolicy};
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

    /// The walk of [`lead_in_dir`] with no mount to stop at.
    fn lead_dir(root: &std::os::fd::OwnedFd, path: &str) -> Option<String> {
        lead_in_dir(root, path, &Default::default(), &mut 4096)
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

    /// The tree of an image whose links lead to the places a plugin must
    /// not mount at.
    fn adversarial_image() -> velarx_fuse::MergedView {
        use velarx_storage::{Toc, TocEntry, TocEntryType};
        let dir = |name: &str| TocEntry {
            mode: 0o755,
            ..TocEntry::new(name.to_string(), TocEntryType::Dir)
        };
        let link = |name: &str, to: &str| {
            let mut e = TocEntry::new(name.to_string(), TocEntryType::Symlink);
            e.link_name = Some(to.into());
            e
        };
        let toc = Toc {
            version: 1,
            entries: vec![
                dir("mnt"),
                link("mnt/data", "/img"),
                link("mnt/sys", "../sys"),
                link("mnt/dev", "/dev/pts"),
                link("mnt/shm", "/dev/shm"),
                link("mnt/top", ".."),
                link("outside", "/proc"),
            ],
            tar_split_digest: None,
        };
        velarx_fuse::MergedView::new(&[&toc]).unwrap()
    }

    #[test]
    fn a_link_of_the_image_does_not_take_a_mount_where_none_may_be() {
        let tree = adversarial_image();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let facts = Facts {
            image_mounts: vec!["/img".into()],
            ..facts()
        };
        let mount = |dest: &str| Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: dest.into(),
                kind: "bind".into(),
                source: "/etc".into(),
                options: vec!["rbind".into()],
            })],
            ..Adjustment::default()
        };
        let adjust_with =
            |spec: &mut Value, adj: Adjustment, tree: Option<&dyn velarx_fuse::view::ImageTree>| {
                let nri = NriAdjust {
                    draft: draft_of(spec, "img"),
                    answers: vec![answer("10-p", adj)],
                };
                adjust(
                    &nri,
                    &Policy::default(),
                    &facts,
                    &[],
                    false,
                    "img",
                    "c1",
                    tree.map(Links::Image),
                    spec,
                )
            };
        for (dest, why) in [
            ("/mnt/data/x", "over a mount of the image"),
            ("/mnt/data", "over a mount of the image"),
            ("/outside/sys", "in /proc"),
            ("/outside", "in /proc"),
            ("/mnt/sys/kernel", "in /sys"),
            ("/mnt/top", "the root"),
            ("/mnt/shm/x", "under what is at /dev/shm"),
        ] {
            // (the text of the path is fine without the image)
            let mut spec = generated();
            adjust_with(&mut spec, mount(dest), None).unwrap_or_else(|e| panic!("{dest}: {e}"));
            // (and wrong with it)
            let mut spec = generated();
            let before = spec.clone();
            let e = adjust_with(&mut spec, mount(dest), Some(tree)).unwrap_err();
            assert!(
                matches!(e, ContainerError::InvalidArgument(_)),
                "{dest} ({why}): {e}"
            );
            assert_eq!(spec, before, "{dest}");
        }
        // a place no link leads astray is fine, and so is a mount where a
        // link leads that none guards
        for dest in ["/mnt/other", "/mnt/dev/x"] {
            let mut spec = generated();
            adjust_with(&mut spec, mount(dest), Some(tree))
                .unwrap_or_else(|e| panic!("{dest}: {e}"));
        }
        // a device node, and the removal of a mount, the same way
        let device = Adjustment {
            devices: vec![Edit::Set(Device {
                path: "/outside/null".into(),
                kind: "c".into(),
                major: 1,
                minor: 3,
                ..Device::default()
            })],
            ..Adjustment::default()
        };
        let mut spec = generated();
        adjust_with(&mut spec, device.clone(), None).unwrap();
        let mut spec = generated();
        assert!(adjust_with(&mut spec, device, Some(tree)).is_err());
        let remove = Adjustment {
            mounts: vec![Edit::Remove("/mnt/data".into())],
            ..Adjustment::default()
        };
        let mut spec = generated();
        assert!(adjust_with(&mut spec, remove, Some(tree)).is_err());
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
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts, Some(tree)).unwrap_err();
        assert!(
            e.to_string().contains("a mount is where none may be"),
            "{e}"
        );
    }

    /// A plugin's answer that adds `adj`, on the configuration `spec`.
    fn adjust_plain(
        spec: &mut Value,
        facts: &Facts,
        tree: Option<&dyn velarx_fuse::view::ImageTree>,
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
            tree.map(Links::Image),
            spec,
        )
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
    fn the_links_of_a_directory_lead_where_the_kernel_leads_them() {
        let dir = adversarial_dir();
        let root = lead_in_dir_root(dir.path()).unwrap();
        for (path, leads) in [
            ("/", "/"),
            ("/real/deep", "/real/deep"),
            // (links, absolute and relative)
            ("/outside", "/proc"),
            ("/outside/sys/x", "/proc/sys/x"),
            ("/mnt/data/x", "/img/x"),
            ("/mnt/sys/kernel", "/sys/kernel"),
            ("/mnt/top", "/"),
            ("/mnt/top/outside", "/proc"),
            // (a `..` that goes up out of the root stays in it)
            ("/escape/sys", "/proc/sys"),
            ("/a/b/up/outside", "/proc"),
            ("/dots/x", "/img/x"),
            // (a link in a middle component)
            ("/mid/planted/kernel", "/sys/kernel"),
            ("/mid/deep/x", "/real/deep/x"),
            // (a `..` after a link goes up from the link's target)
            ("/outside/..", "/"),
            ("/mnt/data/../x", "/x"),
            // (names that are not there: the existing prefix, led, and text)
            ("/nothing/here", "/nothing/here"),
            ("/mid/new/dir", "/real/new/dir"),
            ("/mid/new/../deep/x", "/real/deep/x"),
            ("/nothing/../outside/x", "/proc/x"),
            ("/real/nothing/../planted", "/sys"),
            // (under a file: text; a `..` there only goes up, where the
            // kernel would say ENOTDIR and the runtime fail)
            ("/file/x", "/file/x"),
            ("/file/outside", "/file/outside"),
            ("/./a//b/./", "/a/b"),
        ] {
            assert_eq!(lead_dir(&root, path).as_deref(), Some(leads), "{path}");
        }
        // (loops, links that go through a file and links that are not
        // UTF-8 cannot be judged)
        for path in ["/loop1", "/loop1/x", "/self", "/latin", "/latin/x"] {
            assert_eq!(lead_dir(&root, path), None, "{path}");
        }
        // (a link to a name under a file is text under it)
        assert_eq!(lead_dir(&root, "/viafile").as_deref(), Some("/file/x"));
    }

    #[test]
    fn a_link_of_a_directory_is_not_followed_out_of_it() {
        // (an absolute link restarts at the root of the directory, not at
        // the root of the host)
        let host = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host.path().join("root")).unwrap();
        std::fs::create_dir_all(host.path().join("etc")).unwrap();
        std::os::unix::fs::symlink("/proc", host.path().join("root/etc")).unwrap();
        std::os::unix::fs::symlink("/etc", host.path().join("root/abs")).unwrap();
        std::os::unix::fs::symlink("../../etc", host.path().join("root/up")).unwrap();
        let root = lead_in_dir_root(&host.path().join("root")).unwrap();
        // (`/etc` of the host is a directory, `/etc` of the root a link)
        for path in ["/etc/x", "/abs/x", "/up/x"] {
            assert_eq!(lead_dir(&root, path).as_deref(), Some("/proc/x"), "{path}");
        }
    }

    #[test]
    fn a_link_of_a_directory_does_not_take_a_mount_where_none_may_be() {
        let dir = adversarial_dir();
        let facts = Facts {
            image_mounts: vec!["/img".into()],
            ..facts()
        };
        let adjust_dir = |spec: &mut Value, links: Option<Links<'_>>, adj: Adjustment| {
            let nri = NriAdjust {
                draft: draft_of(spec, "img"),
                answers: vec![answer("10-p", adj)],
            };
            adjust(
                &nri,
                &Policy::default(),
                &facts,
                &[],
                false,
                "img",
                "c1",
                links,
                spec,
            )
        };
        let device = |path: &str| Adjustment {
            devices: vec![Edit::Set(Device {
                path: path.into(),
                kind: "c".into(),
                major: 1,
                minor: 3,
                ..Device::default()
            })],
            ..Adjustment::default()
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
            assert_eq!(spec, before, "{dest}: the configuration is left as it was");
        }
        // (a device node is judged the same)
        let mut spec = generated();
        assert!(adjust_dir(
            &mut spec,
            Some(Links::Dir(dir.path())),
            device("/outside/mem")
        )
        .is_err());
        // (what cannot be judged is refused, what is missing is not)
        for dest in ["/loop1/x", "/self", "/latin/x"] {
            let e = adjust_dir(
                &mut generated(),
                Some(Links::Dir(dir.path())),
                mount_at(dest),
            )
            .unwrap_err();
            assert!(e.to_string().contains("cannot be followed"), "{dest}: {e}");
        }
        for dest in ["/nothing/here", "/mid/new", "/real/deep/x", "/a/b/c"] {
            adjust_dir(
                &mut generated(),
                Some(Links::Dir(dir.path())),
                mount_at(dest),
            )
            .unwrap_or_else(|e| panic!("{dest}: {e}"));
        }
        // (a directory that cannot be opened is refused)
        let gone = dir.path().join("gone");
        let e = adjust_dir(&mut generated(), Some(Links::Dir(&gone)), mount_at("/x")).unwrap_err();
        assert!(e.to_string().contains("cannot be read"), "{e}");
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
        let device = Adjustment {
            devices: vec![Edit::Set(Device {
                path: "/mnt/data/../null".into(),
                kind: "c".into(),
                major: 1,
                minor: 3,
                ..Device::default()
            })],
            ..Adjustment::default()
        };
        assert!(adjust_plain(&mut generated(), &facts, Some(tree), device).is_err());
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
    }

    /// The tree of an image whose links lead through places that are
    /// mounts when the container runs: `x` leads into `/proc/sys`, which
    /// is a link of the image below the `/proc` that procfs hides, and `y`
    /// into `/vol/sub`, the same below a volume.
    fn hidden_image() -> velarx_fuse::MergedView {
        use velarx_storage::{Toc, TocEntry, TocEntryType};
        let dir = |name: &str| TocEntry {
            mode: 0o755,
            ..TocEntry::new(name.to_string(), TocEntryType::Dir)
        };
        let link = |name: &str, to: &str| {
            let mut e = TocEntry::new(name.to_string(), TocEntryType::Symlink);
            e.link_name = Some(to.into());
            e
        };
        let toc = Toc {
            version: 1,
            entries: vec![
                dir("proc"),
                link("proc/sys", "/ok"),
                link("x", "/proc/sys"),
                dir("vol"),
                link("vol/sub", "/ok"),
                link("y", "/vol/sub"),
            ],
            tar_split_digest: None,
        };
        velarx_fuse::MergedView::new(&[&toc]).unwrap()
    }

    /// The same, as a directory.
    fn hidden_dir() -> tempfile::TempDir {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        std::fs::create_dir(r.join("proc")).unwrap();
        std::fs::create_dir(r.join("vol")).unwrap();
        for (name, to) in [
            ("proc/sys", "/ok"),
            ("x", "/proc/sys"),
            ("vol/sub", "/ok"),
            ("y", "/vol/sub"),
        ] {
            symlink(to, r.join(name)).unwrap();
        }
        dir
    }

    /// `generated()` with the volume `/vol`, which holds links.
    fn with_vol() -> Value {
        let mut spec = generated();
        spec["mounts"].as_array_mut().unwrap().push(json!({
            "destination": "/vol", "type": "bind", "source": "/srv", "options": ["rbind"]
        }));
        spec
    }

    #[test]
    fn a_link_through_a_mount_is_judged_where_the_runtime_goes() {
        let tree = hidden_image();
        let dir = hidden_dir();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let device = |path: &str| Adjustment {
            devices: vec![Edit::Set(Device {
                path: path.into(),
                kind: "c".into(),
                major: 1,
                minor: 3,
                ..Device::default()
            })],
            ..Adjustment::default()
        };
        let cases: [(&str, Adjustment, &str); 4] = [
            // (/x is /proc/sys, a real procfs when the container runs: not
            // the /ok that the image holds below the /proc that is hidden)
            (
                "/x/kernel",
                mount_at("/x/kernel"),
                policy::Rule::MountSystem.text(),
            ),
            (
                "/x/null",
                device("/x/null"),
                policy::Rule::DevicePlacement.text(),
            ),
            // (and /y is /vol/sub, in a volume that a sibling writes)
            (
                "/y/k",
                mount_at("/y/k"),
                policy::Rule::MountUnderMount.text(),
            ),
            ("/y/d", device("/y/d"), policy::Rule::MountUnderMount.text()),
        ];
        for (name, adj, rule) in cases {
            for links in [Links::Image(tree), Links::Dir(dir.path())] {
                let kind = if matches!(links, Links::Image(_)) {
                    "image"
                } else {
                    "directory"
                };
                // (without the links, the text is fine)
                let mut spec = with_vol();
                adjust_with_links(&mut spec, &facts(), None, adj.clone())
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                let mut spec = with_vol();
                let before = spec.clone();
                let e =
                    adjust_with_links(&mut spec, &facts(), Some(links), adj.clone()).unwrap_err();
                assert!(e.to_string().contains(rule), "{name} ({kind}): {e}");
                assert_eq!(spec, before, "{name} ({kind})");
            }
        }
        // (the walk, where the /proc of the container hides what the image
        // holds below it, and without that)
        let mounts = ["/proc".to_string()].into_iter().collect();
        assert_eq!(
            tree.lead("/x/kernel", &mounts, &mut 4096).as_deref(),
            Some("/proc/sys/kernel")
        );
        assert_eq!(
            tree.lead("/x/kernel", &Default::default(), &mut 4096)
                .as_deref(),
            Some("/ok/kernel")
        );
        let root = lead_in_dir_root(dir.path()).unwrap();
        assert_eq!(
            lead_in_dir(&root, "/x/kernel", &mounts, &mut 4096).as_deref(),
            Some("/proc/sys/kernel")
        );
        assert_eq!(lead_dir(&root, "/x/kernel").as_deref(), Some("/ok/kernel"));
        // (a place no mount hides is followed as before)
        let mut spec = with_vol();
        adjust_with_links(
            &mut spec,
            &facts(),
            Some(Links::Image(tree)),
            mount_at("/z/k"),
        )
        .unwrap();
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

    #[test]
    fn a_mount_that_went_leaves_nothing_under_it_in_the_image() {
        // (a plugin that removes /dev, the tmpfs of the runtime: /dev/pts
        // and the nodes would be made in the /dev of the image, whose links
        // the checks do not follow)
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
        // (and the same through a link that leads to /dev)
        let mut spec = generated();
        let tree = hidden_image();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let e = adjust_with_links(
            &mut spec,
            &facts(),
            Some(Links::Image(tree)),
            remove("/dev"),
        )
        .unwrap_err();
        assert!(e.to_string().contains("went that mounts or devices"), "{e}");
    }

    #[test]
    fn the_links_of_an_adjustment_are_bounded() {
        use velarx_storage::{Toc, TocEntry, TocEntryType};
        let link = |name: &str, to: &str| {
            let mut e = TocEntry::new(name.to_string(), TocEntryType::Symlink);
            e.link_name = Some(to.into());
            e
        };
        // (every path below /a takes two links)
        let toc = Toc {
            version: 1,
            entries: vec![link("a", "/b"), link("b", "/c")],
            tar_split_digest: None,
        };
        let tree = velarx_fuse::MergedView::new(&[&toc]).unwrap();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        let many = |n: usize| Adjustment {
            mounts: (0..n)
                .map(|i| {
                    Edit::Set(Mount {
                        destination: format!("/a/{i}"),
                        kind: "tmpfs".into(),
                        source: "tmpfs".into(),
                        options: vec![],
                    })
                })
                .collect(),
            ..Adjustment::default()
        };
        // (2000 paths of two links are under the 4096 in all, and 2100 are
        // over it)
        adjust_with_links(
            &mut generated(),
            &facts(),
            Some(Links::Image(tree)),
            many(2000),
        )
        .unwrap();
        let mut spec = generated();
        let before = spec.clone();
        let e = adjust_with_links(&mut spec, &facts(), Some(Links::Image(tree)), many(2100))
            .unwrap_err();
        assert!(e.to_string().contains("more than 4096 links"), "{e}");
        assert_eq!(spec, before);
    }

    #[test]
    fn the_walk_of_a_directory_does_not_go_above_what_it_holds_when_a_directory_moves() {
        // (`..` goes back to the directory the walk holds, not to the `..`
        // of the file system: a directory that another process moves
        // away while the walk is in it takes it nowhere)
        let host = tempfile::tempdir().unwrap();
        let (root_dir, elsewhere) = (host.path().join("root"), host.path().join("elsewhere"));
        std::fs::create_dir_all(root_dir.join("a/b")).unwrap();
        std::fs::create_dir_all(elsewhere.join("keep")).unwrap();
        // (what the out of the root has, which the walk must never read)
        std::os::unix::fs::symlink("/proc", elsewhere.join("z")).unwrap();
        let root = lead_in_dir_root(&root_dir).unwrap();
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // (the directory `a` of the root goes out and comes back)
                while !stop.load(Ordering::Relaxed) {
                    if std::fs::rename(root_dir.join("a"), elsewhere.join("a")).is_ok() {
                        let _ = std::fs::rename(elsewhere.join("a"), root_dir.join("a"));
                    }
                }
            });
            for _ in 0..3000 {
                // (`a` may be there or not: the answer is the text, or a
                // refusal, but never what is out of the root)
                if let Some(to) = lead_dir(&root, "/a/b/../../z") {
                    assert_eq!(to, "/z");
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn a_walk_that_goes_into_another_mount_of_a_directory_is_refused() {
        // (`/` holds `/proc`, a mount of its own: the overlay of `--rootfs
        // PATH:O` does not show what is mounted under its lower
        // directory, so what the walk reads there is not what the container
        // sees)
        let root = lead_in_dir_root(std::path::Path::new("/")).unwrap();
        assert_eq!(lead_dir(&root, "/proc/self/x"), None);
        assert_eq!(lead_dir(&root, "/proc"), None);
        // (a file system whose root is that of the directory is fine, and
        // names that are not there are text)
        assert_eq!(lead_dir(&root, "/nothing/x").as_deref(), Some("/nothing/x"));
        // (unless the mount is one of the container's: text from there)
        let mounts = ["/proc".to_string()].into_iter().collect();
        assert_eq!(
            lead_in_dir(&root, "/proc/self/x", &mounts, &mut 4096).as_deref(),
            Some("/proc/self/x")
        );
    }

    #[test]
    fn a_path_that_the_links_of_the_image_loop_in_is_refused() {
        use velarx_storage::{Toc, TocEntry, TocEntryType};
        let link = |name: &str, to: &str| {
            let mut e = TocEntry::new(name.to_string(), TocEntryType::Symlink);
            e.link_name = Some(to.into());
            e
        };
        let toc = Toc {
            version: 1,
            entries: vec![link("a", "/b"), link("b", "/a")],
            tar_split_digest: None,
        };
        let tree = velarx_fuse::MergedView::new(&[&toc]).unwrap();
        let tree: &dyn velarx_fuse::view::ImageTree = &tree;
        // (judged as text without the image, refused with it: the runtime
        // would fail on the loop, and the text says nothing of where)
        adjust_plain(&mut generated(), &facts(), None, mount_at("/a/x")).unwrap();
        let mut spec = generated();
        let before = spec.clone();
        let e = adjust_plain(&mut spec, &facts(), Some(tree), mount_at("/a/x")).unwrap_err();
        assert!(e.to_string().contains("cannot be followed"), "{e}");
        assert_eq!(spec, before);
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
