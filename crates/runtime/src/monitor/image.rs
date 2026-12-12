// SPDX-License-Identifier: Apache-2.0
//! The root file system of a container, set up by its monitor.
//!
//! The mounts of a container's root file system and of its image mounts are
//! the engine's: it makes the overlay of the layers the storage driver gives
//! (the kernel's mounts of the EROFS images, or the FUSE file system of its
//! image server, `velarx_composefs::imageserver`) and hands the monitor the
//! detached mounts as descriptors, which the monitor attaches
//! (`RootfsPlan::MountFd`, `mount_fd`).  The monitor mounts nothing of the
//! image itself, and reads no path of a store.

use super::config::ImageConfig;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(feature = "fuse")]
mod mount_fd;
#[cfg(feature = "fuse")]
mod stubs;
#[cfg(feature = "fuse")]
pub use stubs::followed_stubs;

#[cfg(feature = "fuse")]
mod imp {
    use super::*;
    use crate::monitor::config::{OverlayVolume, SubpathVolume};
    use velarx_fuse::erofs_tree::Stubs;
    use velarx_fuse::plan::{RootfsPlan, VerityDone};
    use velarx_wire::chain::Chain;

    /// The mounts of a container's root file system.
    pub struct Rootfs {
        /// The root file system, when there is one to unmount.
        rootfs: Option<PathBuf>,
        /// The mounts of images, bound where the OCI mounts expect them.
        bound: Vec<PathBuf>,
        /// The directories of the bundle that hold the mounts of places
        /// inside volumes (`pin`, `subvol`), each a private mount of its own.
        anchors: Vec<PathBuf>,
    }

    fn io_err(e: impl std::fmt::Display) -> io::Error {
        io::Error::other(e.to_string())
    }

    /// How the root file system or an image mount is made: the plan from the
    /// bundle's `rootfs.json` (`RootfsPlan`), written by the engine at create
    /// and checked here against what the engine's own configuration says
    /// (`enforce`, `verity`).
    fn read_spec(
        path: &Path,
        (enforce, verity): (bool, VerityDone),
        chain: &Chain,
    ) -> io::Result<RootfsPlan> {
        let data = std::fs::read(path).map_err(|e| {
            chain.broken(|| ("bundle".into(), path.display().to_string(), e.to_string()));
            io::Error::new(e.kind(), format!("{}: {e}", path.display()))
        })?;
        let plan = RootfsPlan::from_slice(&data).map_err(|e| {
            chain.broken(|| ("bundle".into(), "json".into(), "invalid".into()));
            io_err(format!("{}: {e}", path.display()))
        })?;
        match plan {
            RootfsPlan::MountFd(m) => check_mount_fd_plan(&m, path, (enforce, verity), chain)
                .map(|()| RootfsPlan::MountFd(m)),
        }
    }

    /// The plan of the `mount-fd` kind: a mount the driver made states no
    /// digest, so an enforced start is refused unless the engine says (in the
    /// configuration it wrote at this start, after it checked the driver's
    /// answer) that the driver measured the images and made a mount that
    /// enforces them (`verity`); and the index must be one a monitor can have
    /// got (the descriptor itself is checked when it is attached).
    fn check_mount_fd_plan(
        m: &velarx_fuse::plan::MountFd,
        path: &Path,
        (enforce, verity): (bool, VerityDone),
        chain: &Chain,
    ) -> io::Result<()> {
        if enforce && verity == VerityDone::None {
            chain.broken(|| ("bundle".into(), "mount-fd".into(), "enforced".into()));
            return Err(io_err(format!(
                "the digests are enforced and the root file system of {} is a mount of the storage driver, which states none",
                path.display()
            )));
        }
        if let Err(why) = m.validate() {
            chain.broken(|| ("bundle".into(), "mount-fd".into(), "invalid".into()));
            return Err(io_err(format!(
                "{}: the mount-fd plan is refused: {why}",
                path.display()
            )));
        }
        Ok(())
    }

    /// The chain of trust of an image the engine hands over: the links it
    /// checked, and the ones the monitor does, in the debug log.
    fn chain_of(
        plan: &Option<super::super::config::ChainPlan>,
        scope: impl FnOnce() -> String,
    ) -> Chain {
        match plan {
            Some(p) => {
                let chain = Chain::resume(&scope(), p.total, p.done, &p.trail, &p.layers);
                if p.fuse_layers > 0 {
                    chain.files_by_fuse(p.fuse_layers);
                }
                chain
            }
            None => Chain::off(),
        }
    }

    /// The link of a mount that failed after its checks.
    fn mount_failed() -> velarx_wire::chain::Broken {
        ("overlay".into(), "mounted".into(), "error".into())
    }

    pub fn mount(cfg: &ImageConfig, run_dir: &Path) -> io::Result<Rootfs> {
        let root_chain = chain_of(&cfg.chain, String::new);
        let volume_chains: Vec<Chain> = cfg
            .image_mounts
            .iter()
            .map(|v| chain_of(&v.chain, || format!("image mount {}: ", v.destination)))
            .collect();
        // On an error the Drop of `rootfs` undoes what was mounted.
        let mut rootfs = Rootfs {
            rootfs: None,
            bound: Vec::new(),
            anchors: Vec::new(),
        };
        let root = match cfg.mount_rootfs {
            true => Some(
                read_spec(&cfg.spec, (cfg.enforce, cfg.verity), &root_chain)
                    .inspect_err(|_| root_chain.broken(mount_failed))?,
            ),
            false => None,
        };
        let volumes = cfg
            .image_mounts
            .iter()
            .zip(&volume_chains)
            .map(|(v, chain)| {
                read_spec(&v.spec, (cfg.enforce, v.verity), chain)
                    .inspect_err(|_| chain.broken(mount_failed))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let fd_volumes = split_mount_fd_volumes(cfg, root.as_ref(), volumes)?;
        // (the root an earlier start attached is not this one)
        velarx_wire::monitor::rootid::forget(run_dir);
        match root {
            Some(RootfsPlan::MountFd(plan)) => {
                mount_fd_root(&plan, cfg, &mut rootfs, &root_chain)?;
                // A root that is a descriptor is recognised by the engine
                // through what the monitor attached, not through the driver: a
                // driver may make a new mount at every start.
                velarx_wire::monitor::rootid::record(run_dir, &cfg.rootfs)?;
            }
            None => {}
        }
        if let Some(dir) = &cfg.rootfs_dir {
            mount_rootfs_dir(dir, cfg)?;
            rootfs.rootfs = Some(cfg.rootfs.clone());
            // (an overlay of the directory is a new mount at every start
            // too; a bind is told by the directory itself)
            if dir.overlay {
                velarx_wire::monitor::rootid::record(run_dir, &cfg.rootfs)?;
            }
        }
        mount_fd_volumes(cfg, run_dir, &mut rootfs, &fd_volumes, &volume_chains)?;
        for v in &cfg.overlay_volumes {
            mount_overlay_volume(v, cfg)?;
            rootfs.bound.push(v.target.clone());
        }
        rootfs.anchor_subpath_volumes(cfg)?;
        for v in &cfg.subpath_volumes {
            if mount_subpath_volume(v)? {
                rootfs.bound.push(v.target.clone());
            }
        }
        Ok(rootfs)
    }

    /// The image mounts that are mount descriptors, with their place among
    /// the image mounts.  What the monitor refuses before it mounts anything:
    /// more than 15 (the first of the 16 descriptors is the root file
    /// system's), a descriptor named twice, and the root file system's.
    fn split_mount_fd_volumes(
        cfg: &ImageConfig,
        root: Option<&RootfsPlan>,
        volumes: Vec<RootfsPlan>,
    ) -> io::Result<Vec<(usize, velarx_fuse::plan::MountFd)>> {
        let name = |i: usize| {
            cfg.image_mounts
                .get(i)
                .map_or(i.to_string(), |v| v.destination.clone())
        };
        let mut fds = Vec::new();
        for (i, plan) in volumes.into_iter().enumerate() {
            match plan {
                RootfsPlan::MountFd(m) => fds.push((i, m)),
            }
        }
        if fds.len() > velarx_fuse::plan::MAX_VOLUME_FDS as usize {
            return Err(io_err(format!(
                "{} image mounts are mount descriptors, and a monitor gets at most {} (the first of its {} descriptors is the root file system's)",
                fds.len(),
                velarx_fuse::plan::MAX_VOLUME_FDS,
                velarx_fuse::plan::MAX_MOUNT_FDS
            )));
        }
        // (the root's descriptors first: a mount has its own and those of its
        // server and its lease, and no two mounts have one in common)
        let range = |m: &velarx_fuse::plan::MountFd| velarx_answer_core::Range {
            index: m.fd_index,
            server: m.server,
            lease: m.lease,
        };
        let mut ranges = Vec::new();
        if let Some(RootfsPlan::MountFd(r)) = root {
            ranges.push(range(r));
        }
        let first = ranges.len();
        ranges.extend(fds.iter().map(|(_, m)| range(m)));
        if let Some(c) = velarx_answer_core::first_clash(&ranges) {
            let who = |at: usize| match at.checked_sub(first) {
                Some(n) => format!("image mount {}", name(fds[n].0)),
                None => "the root file system".to_string(),
            };
            let span = |r: velarx_answer_core::Range| {
                let last = u64::from(r.index)
                    + u64::from(velarx_answer_core::width(r.server, r.lease))
                    - 1;
                match last == u64::from(r.index) {
                    true => format!("the descriptor {}", r.index),
                    false => format!("the descriptors {} to {last}", r.index),
                }
            };
            return Err(io_err(format!(
                "{} names {} (a mount's descriptors are its own, its server's pidfd and its lease), which {} names {} too: each mount has descriptors of its own",
                who(c.later),
                span(ranges[c.later]),
                who(c.earlier),
                span(ranges[c.earlier])
            )));
        }
        Ok(fds)
    }

    /// The image mounts that are mount descriptors, attached at the target
    /// of each (`mount_fd::attach_volume`): read only and `nodev`, with the
    /// container's id mapping when the plan says `idmap`.
    fn mount_fd_volumes(
        cfg: &ImageConfig,
        run_dir: &Path,
        rootfs: &mut Rootfs,
        volumes: &[(usize, velarx_fuse::plan::MountFd)],
        chains: &[Chain],
    ) -> io::Result<()> {
        for (i, plan) in volumes {
            let v = &cfg.image_mounts[*i];
            let what = format!("image mount {}", v.destination);
            let userns = || mapping_userns(cfg);
            let enforced = velarx_answer_core::way_of(v.verity.done());
            let way = super::mount_fd::Way {
                what: &what,
                read_only: true,
                idmap: plan.idmap.then_some(&userns as &super::mount_fd::Idmap<'_>),
                kernel_verity: enforced.kernel_verity,
                on_open: enforced.on_open,
                server: plan.server,
                served: plan.served,
                lease: plan.lease,
                in_cgroup: cfg.servers_in_cgroup,
            };
            let staging = run_dir.join(format!("mfd{i}"));
            if v.subpath.is_some() {
                rootfs.bound.push(staging.clone());
            }
            super::mount_fd::attach_volume(
                &super::mount_fd::HELD,
                plan.fd_index,
                (&v.target, &staging),
                v.subpath.as_deref(),
                &way,
            )
            .inspect_err(|_| chains[*i].broken(mount_failed))?;
            mounted_by_the_driver(&chains[*i], v.verity);
            rootfs.bound.push(v.target.clone());
            tracing::info!(
                "image mount {}: mount descriptor {} of the storage driver{}",
                v.destination,
                plan.fd_index,
                if plan.idmap { ", idmapped" } else { "" }
            );
        }
        Ok(())
    }

    /// The last links of the chain of an image whose mount the driver made
    /// and whose digests it enforced (`verity`), once the monitor attached
    /// it: the engine said the links of the layers the driver measured, and
    /// the monitor found the enforcement on the mount it attached.  Nothing
    /// to say for a mount that enforces none (the digests are not enforced,
    /// so the chain is off).
    fn mounted_by_the_driver(chain: &Chain, verity: VerityDone) {
        match verity {
            VerityDone::None => return,
            // (the overlay checks the digests of the files it opens; where it
            // cannot, the server of the mount does, and the chain says which)
            VerityDone::Kernel | VerityDone::OnOpen => chain.overlay("require"),
        }
        chain.complete();
    }

    /// The user namespace of the container's id mapping, for a mount whose
    /// plan says `idmap`: a container with no mapping has none to put.
    fn mapping_userns(cfg: &ImageConfig) -> io::Result<std::os::fd::OwnedFd> {
        let t = cfg
            .translate
            .as_ref()
            .filter(|t| !t.uid.is_empty() && !t.gid.is_empty())
            .ok_or_else(|| io_err("the container has no id mapping to put on the mount"))?;
        crate::imagemount::holder_userns(t)
    }

    /// The mount the engine passed as the root file system, attached where
    /// the bundle's `rootfs` is (`mount_fd::attach_held`).
    fn mount_fd_root(
        plan: &velarx_fuse::plan::MountFd,
        cfg: &ImageConfig,
        rootfs: &mut Rootfs,
        chain: &Chain,
    ) -> io::Result<()> {
        let userns = || mapping_userns(cfg);
        let enforced = velarx_answer_core::way_of(cfg.verity.done());
        let way = super::mount_fd::Way {
            what: "root file system",
            read_only: false,
            idmap: plan.idmap.then_some(&userns as &super::mount_fd::Idmap<'_>),
            kernel_verity: enforced.kernel_verity,
            on_open: enforced.on_open,
            server: plan.server,
            served: plan.served,
            lease: plan.lease,
            in_cgroup: cfg.servers_in_cgroup,
        };
        super::mount_fd::attach_held(&super::mount_fd::HELD, plan.fd_index, &cfg.rootfs, &way)
            .inspect_err(|_| chain.broken(mount_failed))?;
        mounted_by_the_driver(chain, cfg.verity);
        rootfs.rootfs = Some(cfg.rootfs.clone());
        tracing::info!(
            "root file system: mount descriptor {} of the storage driver{}",
            plan.fd_index,
            if plan.idmap { ", idmapped" } else { "" }
        );
        Ok(())
    }

    /// A directory as the root file system: bound where the runtime expects
    /// it, or under the container's overlay (the directory is never written);
    /// with an idmapped mount of it first when the container asked for one.
    fn mount_rootfs_dir(
        dir: &crate::monitor::config::RootfsMount,
        cfg: &ImageConfig,
    ) -> io::Result<()> {
        use rustix::mount::{move_mount, MoveMountFlags};
        use std::os::fd::AsFd;
        // The directory the container was made with, and no other: a path
        // that is a link now, or another directory, is refused, and the mount
        // is made of what was opened.
        let held = crate::fsdir::open_same_dir_with(&dir.path, dir.identity, dir.stable.as_ref())?;
        // (kept until the file system is mounted)
        let mut mapped = None;
        if !dir.uid_mappings.is_empty() {
            let tuples = |maps: &[crate::container::IdMapping]| -> Vec<(u32, u32, u32)> {
                maps.iter()
                    .map(|m| (m.container_id, m.host_id, m.size))
                    .collect()
            };
            let userns = crate::userns::create_userns_for_idmap(
                &tuples(&dir.uid_mappings),
                &tuples(&dir.gid_mappings),
            )?;
            let fd = crate::userns::create_idmapped_mount_fd(held.as_fd(), userns.as_fd())
                .map_err(|e| {
                    io_err(format!(
                        "failed to create idmapped mount of {}: {e}",
                        dir.path.display()
                    ))
                })?;
            mapped = Some(fd);
        }
        if dir.overlay {
            // (podman mounts the overlay of a `--rootfs` directory without it)
            let lower = match mapped {
                Some(fd) => fd,
                None => crate::imagemount::clone_fd(held.as_fd())?,
            };
            return mount_overlay(&[crate::imagemount::Layer::root(lower.as_fd())], cfg);
        }
        velarx_fuse::detach_stale(&cfg.rootfs)?;
        std::fs::create_dir_all(&cfg.rootfs)?;
        // The bind is made private before it is attached, whatever
        // `--rootfs-propagation` says (the runtime does not keep a peer
        // link of the bind of a directory to the host: neither the container's
        // mounts reach the host nor the host's the container).  A bind that
        // is a peer of the directory would have the mounts of the host
        // stacked on it, and its unmount would take them from the host; made
        // private while it is detached it is never a peer once attached (the
        // clone is a peer of a shared source for the moment between the two
        // calls, which nothing sees).
        let tree = match mapped {
            Some(fd) => fd,
            None => rustix::mount::open_tree(
                held.as_fd(),
                "",
                rustix::mount::OpenTreeFlags::OPEN_TREE_CLONE
                    | rustix::mount::OpenTreeFlags::OPEN_TREE_CLOEXEC
                    | rustix::mount::OpenTreeFlags::AT_EMPTY_PATH
                    | rustix::mount::OpenTreeFlags::AT_RECURSIVE,
            )
            .map_err(|e| io_err(format!("open_tree of {} failed: {e}", dir.path.display())))?,
        };
        velarx_sys::mount::setattr_fd_recursive(
            tree.as_fd(),
            &velarx_sys::mount::MountAttr {
                propagation: libc::MS_PRIVATE,
                ..Default::default()
            },
        )
        .map_err(|e| {
            io_err(format!(
                "mount_setattr of {} failed: {e}",
                dir.path.display()
            ))
        })?;
        move_mount(
            tree.as_fd(),
            "",
            rustix::fs::CWD,
            &cfg.rootfs,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(io_err)
    }

    /// A directory or a file of a volume (or of a host directory): looked
    /// up inside the volume, and what was looked up is what is mounted (a
    /// clone of the mount at that descriptor), so another container of the
    /// volume that swaps it for a link cannot lead the mount out of it.
    fn mount_subpath_volume(v: &SubpathVolume) -> io::Result<bool> {
        use rustix::mount::{move_mount, open_tree, MoveMountFlags, OpenTreeFlags};
        let fail = |what: &str, e: rustix::io::Errno| io_err(format!("{what} failed: {e}"));
        // (a link at the mount point is from an earlier start, made for a
        // link of the volume with a text another container chose: it goes
        // before anything is done at the path, which never follows it)
        crate::fsdir::remove_link(&v.target)?;
        let found = if v.no_follow {
            crate::fsdir::lookup_link_in_root(&v.volume, &v.subpath)?
        } else {
            crate::fsdir::lookup_in_root(&v.volume, &v.subpath, false)?
        };
        if found.is_link {
            // a link cannot be mounted: the runtime copies a link at the
            // source (`copy-symlink`), which is made the same as the one found
            let text = rustix::fs::readlinkat(&found.fd, "", Vec::new()).map_err(io_err)?;
            velarx_fuse::detach_stale(&v.target)?;
            match std::fs::symlink_metadata(&v.target) {
                Ok(m) if m.is_dir() => std::fs::remove_dir(&v.target)?,
                Ok(_) => std::fs::remove_file(&v.target)?,
                Err(_) => {}
            }
            std::os::unix::fs::symlink(
                <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(text.to_bytes()),
                &v.target,
            )?;
            return Ok(false);
        }
        let (is_dir, found) = (found.is_dir, found.fd);
        let tree = open_tree(
            &found,
            "",
            OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC
                | OpenTreeFlags::AT_EMPTY_PATH
                | OpenTreeFlags::AT_RECURSIVE,
        )
        .map_err(|e| fail("open_tree", e))?;
        velarx_fuse::detach_stale(&v.target)?;
        // the mount point (in the bundle) is of the kind of what is mounted,
        // which may not be the kind it had at the previous start
        crate::fsdir::mountpoint(&v.target, is_dir)?;
        move_mount(
            &tree,
            "",
            rustix::fs::CWD,
            &v.target,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(|e| fail("move_mount", e))?;
        Ok(true)
    }

    /// An overlay volume: the lower layer as the user gave it (never written
    /// to), an upper layer that is new at each start unless the user gave
    /// it, mounted where the OCI mount expects it.
    fn mount_overlay_volume(v: &OverlayVolume, cfg: &ImageConfig) -> io::Result<()> {
        use rustix::mount::{
            fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, move_mount,
            FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags,
        };
        use std::os::fd::AsFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // (a lower layer that is inside a volume is looked up inside it: the
        // mount is of what was found, whatever is put in its place later)
        let lower_dir = match &v.lower_in {
            Some((root, rel)) => crate::fsdir::lookup_in_root(root, rel, true)?.fd,
            None => rustix::fs::open(
                &v.lower,
                rustix::fs::OFlags::PATH
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|e| io_err(format!("{}: {e}", v.lower.display())))?,
        };
        let lower = std::fs::metadata(velarx_sys::fd::proc_path(&lower_dir))?;
        if v.discard {
            // what the previous run wrote is gone
            for d in [&v.upper, &v.work] {
                match velarx_base::tree::remove_dir_all_confined(d) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        // (an upper or work directory the user put inside a volume is made
        // and opened inside it, in the namespace of the overlay)
        let new_upper = v.upper_in.is_none() && !v.upper.exists();
        let dir = |inside: &Option<(PathBuf, String)>, path: &Path| match inside {
            Some((root, rel)) => Ok(crate::imagemount::Writable::InRoot(
                root.clone(),
                rel.clone(),
            )),
            None => std::fs::create_dir_all(path)
                .map(|()| crate::imagemount::Writable::Path(path.to_path_buf())),
        };
        let (upper, work): (io::Result<_>, io::Result<_>) =
            (dir(&v.upper_in, &v.upper), dir(&v.work_in, &v.work));
        let (upper, work) = (upper?, work?);
        if new_upper && v.discard {
            // the root of the overlay is the upper's: the mode of the lower,
            // the owner the root of the container
            std::fs::set_permissions(
                &v.upper,
                std::fs::Permissions::from_mode(lower.mode() & 0o7777),
            )?;
            if let Some((uid, gid)) = v.owner {
                std::os::unix::fs::chown(&v.upper, Some(uid), Some(gid))?;
            }
        }
        crate::fsdir::remove_link(&v.target)?;
        velarx_fuse::detach_stale(&v.target)?;
        crate::fsdir::mountpoint(&v.target, true)?;
        let fail = |what: &str, e: rustix::io::Errno| io_err(format!("{what} failed: {e}"));
        let lower = crate::imagemount::clone_fd(lower_dir.as_fd())?;
        let mut stack = crate::imagemount::Stack::default();
        let lower = stack.layer(&crate::imagemount::Layer::root(lower.as_fd()));
        stack.writable_dirs(upper, work);
        let mount_fd = stack.run(|writable| {
            let fs_fd = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
                .map_err(|e| fail("fsopen(overlay)", e))?;
            crate::imagemount::set_dir(fs_fd.as_fd(), "lowerdir+", &lower)?;
            crate::imagemount::set_layers(fs_fd.as_fd(), writable)?;
            if cfg.userxattr {
                fsconfig_set_flag(fs_fd.as_fd(), "userxattr")
                    .map_err(|e| fail("fsconfig(userxattr)", e))?;
            }
            if let Some(label) = &cfg.mount_label {
                // the container may use the files whatever the label of the
                // lower layer, which is not relabeled
                fsconfig_set_string(fs_fd.as_fd(), "context", label.as_str())
                    .map_err(|e| fail("fsconfig(context)", e))?;
            }
            fsconfig_create(fs_fd.as_fd()).map_err(|e| fail("fsconfig_create", e))?;
            fsmount(
                fs_fd.as_fd(),
                FsMountFlags::FSMOUNT_CLOEXEC,
                MountAttrFlags::MOUNT_ATTR_NODEV | MountAttrFlags::MOUNT_ATTR_NOSUID,
            )
            .map_err(|e| fail("fsmount", e))
        })?;
        move_mount(
            mount_fd.as_fd(),
            "",
            rustix::fs::CWD,
            &v.target,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(|e| fail("move_mount", e))
    }

    /// The overlay of the container over the lower layers `lowers` (a
    /// `--rootfs` directory), at its root file system (`RootOverlay`),
    /// attached at the bundle's `rootfs`.
    fn mount_overlay(lowers: &[crate::imagemount::Layer<'_>], cfg: &ImageConfig) -> io::Result<()> {
        use rustix::mount::{move_mount, MoveMountFlags};
        use std::os::fd::AsFd;
        let (upper, work) = cfg.writable_dirs();
        std::fs::create_dir_all(&upper)?;
        // The overlay of a previous run that was left behind.
        velarx_fuse::detach_stale(&cfg.rootfs)?;
        std::fs::create_dir_all(&cfg.rootfs)?;
        let mount_fd = crate::imagemount::writable_overlay(&crate::imagemount::RootOverlay {
            lowers,
            datas: &[],
            dirs: crate::imagemount::Dirs::Paths {
                upper: &upper,
                work: &work,
            },
            verity: None,
            userxattr: cfg.userxattr,
            volatile: false,
            stubs: Stubs::Every,
            label: cfg.mount_label.as_deref(),
        })?;
        move_mount(
            mount_fd.as_fd(),
            "",
            rustix::fs::CWD,
            &cfg.rootfs,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(|e| io_err(format!("move_mount failed: {e}")))?;
        crate::imagemount::mtab_link(mount_fd.as_fd())
            .map_err(|e| io_err(format!("creating /etc/mtab failed: {e}")))
    }

    impl Rootfs {
        /// The directories that hold the mounts of places inside volumes are
        /// each a mount of their own and private: what is mounted in them
        /// (a clone of a shared source is a peer of it) reaches no other
        /// namespace, so nothing of it is left there when it is unmounted.
        fn anchor_subpath_volumes(&mut self, cfg: &ImageConfig) -> io::Result<()> {
            for dir in cfg.subpath_volumes.iter().filter_map(|v| v.target.parent()) {
                if self.anchors.iter().any(|a| a == dir) {
                    continue;
                }
                if !velarx_sys::statmount::is_mount_point(dir)? {
                    rustix::mount::mount_bind(dir, dir).map_err(io_err)?;
                }
                self.anchors.push(dir.to_path_buf());
                // (everything below, a stale pin or a host mount stacked on
                // the root of one included, not only the top of each stack:
                // what is private here is not unmounted in the peers)
                rustix::mount::mount_change(
                    dir,
                    rustix::mount::MountPropagationFlags::PRIVATE
                        | rustix::mount::MountPropagationFlags::REC,
                )
                .map_err(io_err)?;
            }
            Ok(())
        }

        /// A restart looks the places inside volumes up again (what is
        /// mounted from them is of the place now, as for a new start, and as
        /// a runtime that binds the path again): the old mounts go, and the
        /// root file system and the images stay as they are.
        pub fn remount_subpath_volumes(&mut self, cfg: &ImageConfig) -> io::Result<()> {
            self.anchor_subpath_volumes(cfg)?;
            for anchor in &self.anchors {
                velarx_fuse::leave_peers(anchor);
            }
            for v in &cfg.subpath_volumes {
                velarx_fuse::unmount_or_detach(&v.target);
                // (a mount point that is a link now is no mount: nothing of
                // it is unmounted at the end, whatever it names)
                self.bound.retain(|t| t != &v.target);
                if mount_subpath_volume(v)? {
                    self.bound.push(v.target.clone());
                }
            }
            Ok(())
        }
    }

    impl Drop for Rootfs {
        /// Unmount what was bound, then the root file system.
        fn drop(&mut self) {
            // (the mounts below the anchors leave their peer groups first, the
            // stacks on a pin included: the unmount of a pin that is a peer
            // takes the host's mounts on its source away)
            for anchor in &self.anchors {
                velarx_fuse::leave_peers(anchor);
            }
            for target in self.bound.drain(..) {
                velarx_fuse::unmount_or_detach(&target);
            }
            for anchor in self.anchors.drain(..) {
                velarx_fuse::unmount_or_detach(&anchor);
            }
            if let Some(rootfs) = &self.rootfs {
                velarx_fuse::unmount_or_detach(rootfs);
            }
        }
    }

    #[cfg(test)]
    mod subpath_volume_tests {
        use super::*;

        /// A directory or a file of a volume (or of a host directory) is
        /// looked up inside it: a link that points at `/` or at a host path
        /// shows the root of the volume, or nothing, never the host.
        #[test]
        fn a_link_in_the_volume_does_not_lead_out_of_it() {
            velarx_base::testing::in_child(|| {
                use rustix::thread::UnshareFlags;
                let uid = rustix::process::getuid().as_raw();
                let gid = rustix::process::getgid().as_raw();
                let root = rustix::process::geteuid().is_root();
                let flags = if root {
                    UnshareFlags::NEWNS
                } else {
                    UnshareFlags::NEWNS | UnshareFlags::NEWUSER
                };
                // (no skip: the test fails where it cannot be run)
                velarx_sys::ns::unshare(flags)
                    .expect("a mount namespace (and a user namespace) for this test");
                if !root {
                    std::fs::write("/proc/self/setgroups", "deny").unwrap();
                    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).unwrap();
                    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).unwrap();
                }
                rustix::mount::mount_change(
                    "/",
                    rustix::mount::MountPropagationFlags::PRIVATE
                        | rustix::mount::MountPropagationFlags::REC,
                )
                .unwrap();
                let d = tempfile::tempdir().unwrap();
                let volume = d.path().join("volume");
                std::fs::create_dir_all(volume.join("a/b")).unwrap();
                std::fs::write(volume.join("a/b/file"), "inside").unwrap();
                std::fs::write(volume.join("marker"), "root of the volume").unwrap();
                std::os::unix::fs::symlink("/", volume.join("to-root")).unwrap();
                std::os::unix::fs::symlink("/usr", volume.join("to-usr")).unwrap();
                std::os::unix::fs::symlink("a/b/file", volume.join("to-file")).unwrap();
                std::os::unix::fs::symlink("/etc/passwd", volume.join("to-passwd")).unwrap();
                let mount = |sub: &str, n: u32| {
                    let target = d.path().join(format!("t{n}"));
                    let v = SubpathVolume {
                        volume: volume.clone(),
                        subpath: sub.into(),
                        target: target.clone(),
                        no_follow: false,
                    };
                    mount_subpath_volume(&v).map(|_| target)
                };
                // an ordinary sub path is that directory
                let at = mount("a", 0).unwrap();
                assert_eq!(
                    std::fs::read_to_string(at.join("b/file")).unwrap(),
                    "inside"
                );
                // `/` is the root of the volume, not of the host
                let at = mount("to-root", 1).unwrap();
                assert!(at.join("marker").exists() && !at.join("etc").exists());
                // a host path is looked up in the volume, where it is not
                let e = mount("to-usr", 2).unwrap_err().to_string();
                assert!(e.contains("has no to-usr"), "{e}");
                // a file is mounted on a file, also through a link inside
                let at = mount("a/b/file", 3).unwrap();
                assert_eq!(std::fs::read_to_string(&at).unwrap(), "inside");
                let at = mount("to-file", 4).unwrap();
                assert_eq!(std::fs::read_to_string(&at).unwrap(), "inside");
                // ... and a link to a host file is not the host's
                assert!(mount("to-passwd", 5).is_err());
                // `copy-symlink`: the link itself is what the runtime gets,
                // made the same (not what it leads to, inside the volume or
                // out of it)
                for (sub, text, n) in [("to-file", "a/b/file", 6), ("to-passwd", "/etc/passwd", 7)]
                {
                    let target = d.path().join(format!("t{n}"));
                    let v = SubpathVolume {
                        volume: volume.clone(),
                        subpath: sub.into(),
                        target: target.clone(),
                        no_follow: true,
                    };
                    assert!(!mount_subpath_volume(&v).unwrap());
                    assert_eq!(std::fs::read_link(&target).unwrap().to_str().unwrap(), text);
                }
                // the next start mounts what the sub path is now: a
                // directory where a file was (the mount point follows)
                let at = d.path().join("t3");
                rustix::mount::unmount(&at, rustix::mount::UnmountFlags::DETACH).unwrap();
                std::fs::remove_file(volume.join("a/b/file")).unwrap();
                std::fs::create_dir(volume.join("a/b/file")).unwrap();
                std::fs::write(volume.join("a/b/file/in"), "now a directory").unwrap();
                let at = mount("a/b/file", 3).unwrap();
                assert_eq!(
                    std::fs::read_to_string(at.join("in")).unwrap(),
                    "now a directory"
                );
            });
        }
    }

    #[cfg(test)]
    mod mount_point_tests {
        use super::*;

        /// The mount point of a link of a volume (`no-dereference`) is a link
        /// of the text another container chose.  At the next start the volume
        /// has a file there, and nothing the link names is created, opened or
        /// detached.
        #[test]
        fn a_link_left_at_the_mount_point_by_an_earlier_start_is_not_followed() {
            velarx_base::testing::in_child(|| {
                use rustix::mount::{mount, MountFlags};
                use std::os::unix::fs::FileTypeExt;
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let volume = d.path().join("volume");
                std::fs::create_dir_all(&volume).unwrap();
                std::fs::write(volume.join("l"), "now a file").unwrap();
                let outside = d.path().join("outside");
                let fifo = d.path().join("fifo");
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    &fifo,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::from_raw_mode(0o600),
                    0,
                )
                .unwrap();
                let victim = d.path().join("victim");
                std::fs::create_dir(&victim).unwrap();
                mount("t", &victim, "tmpfs", MountFlags::empty(), None).unwrap();
                for (n, to) in [outside.clone(), fifo.clone(), victim.clone()]
                    .into_iter()
                    .enumerate()
                {
                    let target = d.path().join(format!("pin{n}"));
                    std::os::unix::fs::symlink(&to, &target).unwrap();
                    for no_follow in [false, true] {
                        let v = SubpathVolume {
                            volume: volume.clone(),
                            subpath: "l".into(),
                            target: target.clone(),
                            no_follow,
                        };
                        // a file (or a link of the volume, copied) is made at the
                        // mount point, not at what the old link named
                        let mounted = mount_subpath_volume(&v).unwrap();
                        assert!(!outside.exists(), "created through the link");
                        assert!(
                            std::fs::symlink_metadata(&fifo)
                                .unwrap()
                                .file_type()
                                .is_fifo(),
                            "the fifo is as it was"
                        );
                        assert!(velarx_sys::statmount::is_mount_point(&victim).unwrap());
                        // (a file of the volume is mounted, a link would be copied)
                        assert!(mounted);
                        rustix::mount::unmount(&target, rustix::mount::UnmountFlags::DETACH)
                            .unwrap();
                        std::fs::remove_file(&target).unwrap();
                        std::os::unix::fs::symlink(&to, &target).unwrap();
                    }
                }
            });
        }
    }

    #[cfg(test)]
    mod restart_tests {
        use super::*;

        /// A restart mounts what the place is now, not the inode of the
        /// first start.
        #[test]
        fn a_restart_looks_the_places_in_the_volume_up_again() {
            velarx_base::testing::in_child(|| {
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let volume = d.path().join("volume");
                std::fs::create_dir_all(volume.join("sub")).unwrap();
                std::fs::write(volume.join("sub/f"), "old").unwrap();
                let target = d.path().join("pin");
                let cfg: ImageConfig = serde_json::from_value(serde_json::json!({
                    "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": "/b/rootfs",
                    "subpath_volumes": [{"volume": volume, "subpath": "sub", "target": target}],
                }))
                .unwrap();
                let v = &cfg.subpath_volumes[0];
                let mut rootfs = Rootfs {
                    rootfs: None,
                    bound: Vec::new(),
                    anchors: Vec::new(),
                };
                assert!(mount_subpath_volume(v).unwrap());
                rootfs.bound.push(target.clone());
                assert_eq!(std::fs::read_to_string(target.join("f")).unwrap(), "old");
                std::fs::rename(volume.join("sub"), volume.join("sub.old")).unwrap();
                std::fs::create_dir(volume.join("sub")).unwrap();
                std::fs::write(volume.join("sub/f"), "new").unwrap();
                rootfs.remount_subpath_volumes(&cfg).unwrap();
                assert_eq!(std::fs::read_to_string(target.join("f")).unwrap(), "new");
                assert_eq!(rootfs.bound.len(), 1);
            });
        }
    }

    #[cfg(test)]
    mod link_at_mount_point_tests {
        use super::*;

        fn config(volume: &Path, target: &Path, no_follow: bool) -> ImageConfig {
            serde_json::from_value(serde_json::json!({
                "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": "/b/rootfs",
                "subpath_volumes": [{"volume": volume, "subpath": "sub", "target": target,
                                      "no_follow": no_follow}],
            }))
            .unwrap()
        }

        fn victim(d: &Path) -> PathBuf {
            use rustix::mount::{mount, MountFlags};
            let victim = d.join("victim");
            std::fs::create_dir(&victim).unwrap();
            mount("t", &victim, "tmpfs", MountFlags::empty(), None).unwrap();
            victim
        }

        /// A link at the mount point (left by an earlier start, with the text
        /// a volume gave it) names a mount of the host: the restart and the
        /// end of the monitor unmount nothing it names.
        #[test]
        fn a_restart_and_the_end_do_not_unmount_what_a_link_names() {
            velarx_base::testing::in_child(|| {
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let volume = d.path().join("volume");
                std::fs::create_dir_all(volume.join("sub")).unwrap();
                let victim = victim(d.path());
                let (pins, target) = (d.path().join("pin"), d.path().join("pin/0"));
                std::fs::create_dir_all(&pins).unwrap();
                // (the restart: the link is there, the volume has a directory)
                std::os::unix::fs::symlink(&victim, &target).unwrap();
                let cfg = config(&volume, &target, false);
                let mut rootfs = Rootfs {
                    rootfs: None,
                    bound: vec![target.clone()],
                    anchors: Vec::new(),
                };
                rootfs.remount_subpath_volumes(&cfg).unwrap();
                assert!(velarx_sys::statmount::is_mount_point(&victim).unwrap());
                assert!(velarx_sys::statmount::is_mount_point(&target).unwrap());
                // (the volume makes a link of what was a directory, and the
                // next restart mounts nothing at the mount point)
                std::fs::remove_dir(volume.join("sub")).unwrap();
                std::os::unix::fs::symlink(&victim, volume.join("sub")).unwrap();
                let cfg = config(&volume, &target, true);
                rootfs.remount_subpath_volumes(&cfg).unwrap();
                assert!(std::fs::symlink_metadata(&target)
                    .unwrap()
                    .file_type()
                    .is_symlink());
                assert!(rootfs.bound.is_empty(), "{:?}", rootfs.bound);
                drop(rootfs);
                assert!(
                    velarx_sys::statmount::is_mount_point(&victim).unwrap(),
                    "the end of the monitor unmounted what the link names"
                );
            });
        }

        /// A mount of the host on the source itself, while the pin is used,
        /// is stacked on the pin too (they are peers): the end takes the
        /// whole stack out of the peer group, not only its top, and the
        /// host's mount stays.
        #[test]
        fn a_host_mount_on_the_source_stays_when_the_pin_goes() {
            velarx_base::testing::in_child(|| {
                use rustix::mount::MountPropagationFlags as P;
                use rustix::mount::{mount, mount_change, MountFlags};
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let src = d.path().join("src");
                std::fs::create_dir_all(&src).unwrap();
                let tmpfs = |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
                tmpfs(&src);
                mount_change(&src, P::SHARED).unwrap();
                let (pins, target) = (d.path().join("pin"), d.path().join("pin/0"));
                std::fs::create_dir_all(&target).unwrap();
                let mut cfg = config(&src, &target, false);
                cfg.subpath_volumes[0].subpath = ".".into();
                let mut rootfs = Rootfs {
                    rootfs: None,
                    bound: Vec::new(),
                    anchors: Vec::new(),
                };
                rootfs.anchor_subpath_volumes(&cfg).unwrap();
                assert!(mount_subpath_volume(&cfg.subpath_volumes[0]).unwrap());
                rootfs.bound.push(target.clone());
                // the host mounts on the source: it is stacked on the pin
                tmpfs(&src);
                std::fs::write(src.join("marker"), "host").unwrap();
                assert!(target.join("marker").exists());
                // a restart, then the end
                rootfs.remount_subpath_volumes(&cfg).unwrap();
                assert!(
                    src.join("marker").exists(),
                    "the restart unmounted the host's"
                );
                assert!(target.join("marker").exists());
                drop(rootfs);
                assert!(src.join("marker").exists(), "the end unmounted the host's");
                assert!(!velarx_sys::statmount::is_mount_point(&pins).unwrap());
            });
        }

        /// The setup of an anchor takes what is below it out of the peer
        /// groups (a pin a monitor that was killed left, and the host's mount
        /// stacked on it), and records an anchor that is a mount already.
        #[test]
        fn the_setup_of_an_anchor_privatises_what_a_stale_one_holds() {
            velarx_base::testing::in_child(|| {
                use rustix::mount::MountPropagationFlags as P;
                use rustix::mount::{
                    mount, mount_bind, mount_bind_recursive, mount_change, MountFlags,
                };
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let src = d.path().join("src");
                std::fs::create_dir_all(&src).unwrap();
                let tmpfs = |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
                tmpfs(&src);
                mount_change(&src, P::SHARED).unwrap();
                let (anchor, target) = (d.path().join("pin"), d.path().join("pin/0"));
                std::fs::create_dir_all(&target).unwrap();
                // (what a killed monitor left: the anchor, a shared pin in it,
                // and a mount of the host stacked on the pin)
                mount_bind(&anchor, &anchor).unwrap();
                mount_change(&anchor, P::PRIVATE).unwrap();
                mount_bind_recursive(&src, &target).unwrap();
                tmpfs(&src);
                let shared_below = || {
                    let a = anchor.to_str().unwrap();
                    std::fs::read_to_string("/proc/self/mountinfo")
                        .unwrap()
                        .lines()
                        .filter(|l| l.split(' ').nth(4).is_some_and(|p| p.starts_with(a)))
                        .filter(|l| l.contains(" shared:"))
                        .count()
                };
                assert!(shared_below() > 0, "the pin is a peer");
                let cfg = config(&src, &target, false);
                let mut rootfs = Rootfs {
                    rootfs: None,
                    bound: Vec::new(),
                    anchors: Vec::new(),
                };
                rootfs.anchor_subpath_volumes(&cfg).unwrap();
                assert_eq!(
                    rootfs.anchors,
                    std::slice::from_ref(&anchor),
                    "the stale anchor is recorded"
                );
                assert_eq!(shared_below(), 0, "what the anchor holds is still shared");
            });
        }

        /// The idmapped mount of a `--rootfs` is of the directory that was
        /// checked, not of what its path names a moment later (the making of the
        /// id mapping takes a child process): a path swapped for a link to
        /// another directory in a loop never gives the mount of the other.
        #[test]
        fn an_idmapped_rootfs_is_the_directory_that_was_checked_whatever_the_path_becomes() {
            velarx_base::testing::in_child(|| {
                use std::os::unix::fs::MetadataExt;
                if !rustix::process::geteuid().is_root()
                    || !velarx_base::testing::private_namespace()
                {
                    eprintln!("SKIPPED: idmapped mounts need root");
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let (real, other, link) = (
                    d.path().join("real"),
                    d.path().join("other"),
                    d.path().join("link"),
                );
                let (path, mounted) = (d.path().join("root"), d.path().join("mounted"));
                std::fs::create_dir(&real).unwrap();
                std::fs::create_dir(&other).unwrap();
                std::fs::write(real.join("marker"), "real").unwrap();
                std::fs::write(other.join("marker"), "other").unwrap();
                std::fs::rename(&real, &path).unwrap();
                let meta = std::fs::metadata(&path).unwrap();
                let cfg: ImageConfig = serde_json::from_value(serde_json::json!({
                    "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": mounted,
                }))
                .unwrap();
                let one = crate::container::IdMapping {
                    container_id: 0,
                    host_id: 0,
                    size: 1,
                };
                let dir = crate::monitor::config::RootfsMount {
                    path: path.clone(),
                    overlay: false,
                    uid_mappings: vec![one.clone()],
                    gid_mappings: vec![one],
                    identity: Some((meta.dev(), meta.ino())),
                    stable: None,
                };
                // the path is the directory, a link to the other one, the
                // directory, ... as fast as a process can
                std::os::unix::fs::symlink(&other, &link).unwrap();
                let (stop, swapped) = {
                    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let (s2, p2, l2, o2) = (
                        stop.clone(),
                        path.clone(),
                        link.clone(),
                        d.path().join("hold"),
                    );
                    let t = std::thread::spawn(move || {
                        while !s2.load(std::sync::atomic::Ordering::Relaxed) {
                            // (the directory away, the link in its place, and back)
                            if std::fs::rename(&p2, &o2).is_ok() {
                                let _ = std::fs::rename(&l2, &p2);
                                std::thread::sleep(std::time::Duration::from_micros(300));
                                let _ = std::fs::rename(&p2, &l2);
                                let _ = std::fs::rename(&o2, &p2);
                            }
                        }
                    });
                    (stop, t)
                };
                let mut mounts = 0;
                for _ in 0..200 {
                    match mount_rootfs_dir(&dir, &cfg) {
                        Ok(()) => {
                            mounts += 1;
                            let seen = std::fs::read_to_string(mounted.join("marker")).unwrap();
                            assert_eq!(seen, "real", "the mount is of the other directory");
                            velarx_fuse::unmount_or_detach(&mounted);
                        }
                        // (refused: a link or no directory there at that moment, or
                        // no idmapped mounts here)
                        Err(e) if e.to_string().contains("idmapped mount") => {
                            eprintln!("SKIPPED: {e}");
                            break;
                        }
                        Err(_) => {}
                    }
                }
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                swapped.join().unwrap();
                assert!(mounts > 0, "no mount was made");
            });
        }

        /// The bind of a `--rootfs` directory is private: the host's mount on
        /// the directory is not stacked on it, and its end takes nothing of the
        /// host's.
        #[test]
        fn a_host_mount_on_the_rootfs_directory_stays_when_the_container_ends() {
            velarx_base::testing::in_child(|| {
                use rustix::mount::MountPropagationFlags as P;
                use rustix::mount::{mount, mount_change, MountFlags};
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                {
                    let d = tempfile::tempdir().unwrap();
                    let (src, rootfs) = (d.path().join("src"), d.path().join("rootfs"));
                    std::fs::create_dir_all(&src).unwrap();
                    let tmpfs =
                        |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
                    tmpfs(&src);
                    mount_change(&src, P::SHARED).unwrap();
                    // (a mount below the directory comes with the bind)
                    std::fs::create_dir(src.join("mnt")).unwrap();
                    tmpfs(&src.join("mnt"));
                    // (one that is shared itself: its copy in the bind is its
                    // peer unless the recursion made it private)
                    std::fs::create_dir(src.join("sh")).unwrap();
                    tmpfs(&src.join("sh"));
                    mount_change(src.join("sh"), P::SHARED).unwrap();
                    let cfg: ImageConfig = serde_json::from_value(serde_json::json!({
                        "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": rootfs,
                    }))
                    .unwrap();
                    let dir = crate::monitor::config::RootfsMount {
                        path: src.clone(),
                        overlay: false,
                        uid_mappings: Vec::new(),
                        gid_mappings: Vec::new(),
                        identity: None,
                        stable: None,
                    };
                    mount_rootfs_dir(&dir, &cfg).unwrap();
                    assert!(velarx_sys::statmount::is_mount_point(&rootfs.join("mnt")).unwrap());
                    // a mount of the host made now under the shared one does
                    // not reach its copy in the bind
                    std::fs::create_dir(src.join("sh/later")).unwrap();
                    tmpfs(&src.join("sh/later"));
                    let table = || std::fs::read_to_string("/proc/self/mountinfo").unwrap();
                    assert!(table().contains(&format!(" {}/sh/later ", src.display())));
                    assert!(
                        !table().contains(&format!(" {}/sh/later ", rootfs.display())),
                        "a mount below a shared mount reached the bind"
                    );
                    tmpfs(&src);
                    std::fs::write(src.join("marker"), "host").unwrap();
                    // (the host's mount is not on the bind)
                    assert!(!rootfs.join("marker").exists());
                    drop(Rootfs {
                        rootfs: Some(rootfs.clone()),
                        bound: Vec::new(),
                        anchors: Vec::new(),
                    });
                    assert!(src.join("marker").exists(), "the end took the host's mount");
                    // (below the host's mount on the directory: in the table)
                    let at = format!(" {}/mnt ", src.display());
                    assert!(
                        std::fs::read_to_string("/proc/self/mountinfo")
                            .unwrap()
                            .lines()
                            .any(|l| l.contains(&at)),
                        "the end took the host's mount below the directory"
                    );
                }
            });
        }

        /// The directories that hold the mounts are mounts of their own, so
        /// the end of the monitor takes the anchor away and nothing else.
        #[test]
        fn the_directory_of_the_mount_points_is_a_private_mount_of_its_own() {
            velarx_base::testing::in_child(|| {
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let volume = d.path().join("volume");
                std::fs::create_dir_all(volume.join("sub")).unwrap();
                let (pins, target) = (d.path().join("pin"), d.path().join("pin/0"));
                std::fs::create_dir_all(&target).unwrap();
                let cfg = config(&volume, &target, false);
                let mut rootfs = Rootfs {
                    rootfs: None,
                    bound: Vec::new(),
                    anchors: Vec::new(),
                };
                rootfs.anchor_subpath_volumes(&cfg).unwrap();
                assert!(velarx_sys::statmount::is_mount_point(&pins).unwrap());
                assert_eq!(rootfs.anchors, std::slice::from_ref(&pins));
                drop(rootfs);
                assert!(!velarx_sys::statmount::is_mount_point(&pins).unwrap());
            });
        }
    }

    #[cfg(test)]
    mod overlay_volume_tests {
        use super::*;

        /// An overlay volume with the lower, upper and work directories
        /// `dirs`, at `base/target`, is mounted and written.
        fn mounted_volume(base: &Path, dirs: [PathBuf; 3]) {
            let [lower, upper, work] = dirs;
            let v = OverlayVolume {
                lower,
                lower_in: None,
                upper,
                work,
                upper_in: None,
                work_in: None,
                target: base.join("target"),
                discard: true,
                owner: None,
            };
            std::fs::create_dir_all(&v.lower).unwrap();
            std::fs::write(v.lower.join("file"), "lower").unwrap();
            let cfg: ImageConfig = serde_json::from_value(serde_json::json!({
                "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": "/b/rootfs",
            }))
            .unwrap();
            mount_overlay_volume(&v, &cfg).unwrap();
            std::fs::write(v.target.join("new"), "upper").unwrap();
            assert_eq!(std::fs::read(v.target.join("file")).unwrap(), b"lower");
            assert_eq!(std::fs::read(v.upper.join("new")).unwrap(), b"upper");
        }

        /// An overlay volume whose lower, upper and work directories have a
        /// path over the 256 bytes of a string for `fsconfig` is mounted.
        #[test]
        fn an_overlay_volume_with_long_paths_is_mounted() {
            velarx_base::testing::in_child(|| {
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let mut deep = d.path().to_path_buf();
                while deep.as_os_str().len() < 300 {
                    deep.push("d".repeat(50));
                }
                // (the upper and the work directory are far from each other:
                // the part of their path below their common directory is
                // over the 256 bytes too)
                let far = deep.join("e".repeat(200));
                mounted_volume(
                    d.path(),
                    [deep.join("lower"), far.join("upper"), far.join("w/work")],
                );
            });
        }

        /// A lower layer inside a volume is looked up in it: a link put in
        /// the place of a component, to a directory of the host, is not
        /// followed out of the volume.
        #[test]
        fn a_lower_layer_inside_a_volume_is_not_a_link_to_the_host() {
            velarx_base::testing::in_child(|| {
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let volume = d.path().join("volume");
                let host = d.path().join("host");
                std::fs::create_dir_all(volume.join("a/lower")).unwrap();
                std::fs::write(volume.join("a/lower/file"), "lower").unwrap();
                std::fs::create_dir_all(&host).unwrap();
                std::fs::write(host.join("file"), "host").unwrap();
                let cfg: ImageConfig = serde_json::from_value(serde_json::json!({
                    "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": "/b/rootfs",
                }))
                .unwrap();
                // (the path the user typed is not the path from the data
                // directory: an alias, a `..`; the lookup is of the latter)
                let at = |lower: &str, n: u32| OverlayVolume {
                    lower: d.path().join("alias/typed").join(lower),
                    lower_in: Some((volume.clone(), lower.to_string())),
                    upper: d.path().join(format!("u{n}")),
                    work: d.path().join(format!("w{n}")),
                    upper_in: None,
                    work_in: None,
                    target: d.path().join(format!("t{n}")),
                    discard: true,
                    owner: None,
                };
                let v = at("a/lower", 0);
                mount_overlay_volume(&v, &cfg).unwrap();
                assert_eq!(std::fs::read(v.target.join("file")).unwrap(), b"lower");
                // the component is swapped for a link to the host
                std::os::unix::fs::symlink(&host, volume.join("a/swapped")).unwrap();
                let e = mount_overlay_volume(&at("a/swapped", 1), &cfg).unwrap_err();
                assert!(e.to_string().contains("has no a/swapped"), "{e}");
            });
        }

        /// An upper and a work directory the user put inside a volume are made
        /// and opened inside it: a link in their place leads nowhere out of it.
        #[test]
        fn the_upper_and_work_directories_inside_a_volume_are_not_links_to_the_host() {
            velarx_base::testing::in_child(|| {
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let volume = d.path().join("volume");
                let host = d.path().join("host");
                std::fs::create_dir_all(volume.join("x")).unwrap();
                std::fs::create_dir_all(d.path().join("lower")).unwrap();
                std::fs::write(d.path().join("lower/file"), "lower").unwrap();
                std::fs::create_dir_all(&host).unwrap();
                let cfg: ImageConfig = serde_json::from_value(serde_json::json!({
                    "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": "/b/rootfs",
                }))
                .unwrap();
                let at = |up: &str, wk: &str, n: u32| OverlayVolume {
                    lower: d.path().join("lower"),
                    lower_in: None,
                    upper: volume.join(up),
                    work: volume.join(wk),
                    upper_in: Some((volume.clone(), up.into())),
                    work_in: Some((volume.clone(), wk.into())),
                    target: d.path().join(format!("t{n}")),
                    discard: false,
                    owner: None,
                };
                let v = at("up", "wk", 0);
                mount_overlay_volume(&v, &cfg).unwrap();
                std::fs::write(v.target.join("new"), "upper").unwrap();
                assert_eq!(std::fs::read(volume.join("up/new")).unwrap(), b"upper");
                // a component swapped for a link to a directory of the host:
                // what is written goes to the volume's own directory of that
                // path, the host has nothing
                let abs = host.strip_prefix("/").unwrap();
                std::fs::create_dir_all(volume.join(abs)).unwrap();
                std::os::unix::fs::symlink(&host, volume.join("swapped")).unwrap();
                let v = at("swapped/up", "swapped/wk", 1);
                mount_overlay_volume(&v, &cfg).unwrap();
                std::fs::write(v.target.join("new"), "upper").unwrap();
                assert!(volume.join(abs).join("up/new").exists());
                assert_eq!(std::fs::read_dir(&host).unwrap().count(), 0);
            });
        }

        /// The upper and the work directory on two file systems are refused
        /// in words; in two volumes (two mounts) of one file system, or one
        /// inside a volume and one not, the overlay is made.
        #[test]
        fn the_upper_and_work_directories_are_on_one_file_system() {
            velarx_base::testing::in_child(|| {
                use rustix::mount::{mount, MountFlags};
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let (v1, v2, other) = (
                    d.path().join("v1"),
                    d.path().join("v2"),
                    d.path().join("other"),
                );
                for p in [&v1, &v2, &other, &d.path().join("lower")] {
                    std::fs::create_dir_all(p).unwrap();
                }
                mount("t", &other, "tmpfs", MountFlags::empty(), None).unwrap();
                let cfg: ImageConfig = serde_json::from_value(serde_json::json!({
                    "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": "/b/rootfs",
                }))
                .unwrap();
                let at = |up: &Path, upin: bool, wk: &Path, wkin: bool, n: u32| OverlayVolume {
                    lower: d.path().join("lower"),
                    lower_in: None,
                    upper: up.to_path_buf(),
                    work: wk.to_path_buf(),
                    upper_in: upin.then(|| (up.to_path_buf(), ".".into())),
                    work_in: wkin.then(|| (wk.to_path_buf(), ".".into())),
                    target: d.path().join(format!("t{n}")),
                    discard: false,
                    owner: None,
                };
                // two volumes; one in a volume and one outside it
                mount_overlay_volume(&at(&v1, true, &v2, true, 0), &cfg).unwrap();
                let w = d.path().join("w");
                std::fs::create_dir(&w).unwrap();
                mount_overlay_volume(&at(&v1, true, &w, false, 1), &cfg).unwrap();
                // two file systems
                let e = mount_overlay_volume(&at(&v1, true, &other, true, 2), &cfg).unwrap_err();
                assert!(e.to_string().contains("same file system"), "{e}");
                // two mounts of one file system (the kernel: "must reside
                // under the same mount")
                let (b1, b2) = (d.path().join("b1"), d.path().join("b2"));
                for b in [&b1, &b2] {
                    std::fs::create_dir(b).unwrap();
                    rustix::mount::mount_bind(&v1, b).unwrap();
                }
                let e = mount_overlay_volume(&at(&b1, true, &b2, true, 3), &cfg).unwrap_err();
                assert!(e.to_string().contains("same mount"), "{e}");
            });
        }

        /// The kernel reads a backslash of a path as an escape, and a path
        /// that is not UTF-8 is not a string: neither reaches it.
        #[test]
        fn an_overlay_volume_whose_paths_are_not_plain_is_mounted() {
            use std::os::unix::ffi::OsStrExt;
            velarx_base::testing::in_child(|| {
                if !velarx_base::testing::private_namespace() {
                    return;
                }
                let d = tempfile::tempdir().unwrap();
                let at = |name: &[u8]| d.path().join(std::ffi::OsStr::from_bytes(name));
                mounted_volume(
                    d.path(),
                    [at(b"low\\er"), at(b"up\\per,a=b c"), at(b"wo\xffrk")],
                );
            });
        }
    }

    #[cfg(test)]
    mod mount_fd_plan_tests {
        use super::*;

        fn read(json: &str, enforce: bool) -> io::Result<RootfsPlan> {
            let d = tempfile::tempdir().unwrap();
            let file = d.path().join("rootfs.json");
            std::fs::write(&file, json).unwrap();
            read_spec(&file, (enforce, VerityDone::None), &Chain::off())
        }

        #[test]
        fn a_mount_fd_plan_is_read_with_its_index_only() {
            let plan = read(r#"{"kind":"mount-fd","fd_index":3}"#, false).unwrap();
            assert_eq!(
                plan,
                RootfsPlan::MountFd(velarx_fuse::plan::MountFd {
                    server: false,
                    served: false,
                    lease: false,
                    fd_index: 3,
                    idmap: false
                })
            );
            // an index no monitor can have got, a plan without one, and a
            // descriptor number in the place of the index are errors that
            // name the file
            let beyond = format!(
                r#"{{"kind":"mount-fd","fd_index":{}}}"#,
                velarx_fuse::plan::MAX_MOUNT_FDS
            );
            for bad in [
                beyond.as_str(),
                r#"{"kind":"mount-fd"}"#,
                r#"{"kind":"mount-fd","fd":3}"#,
            ] {
                let e = read(bad, false).unwrap_err().to_string();
                assert!(e.contains("rootfs.json"), "{bad}: {e}");
            }
        }

        #[test]
        fn a_mount_states_no_digest_so_an_enforced_start_is_refused() {
            let e = read(r#"{"kind":"mount-fd","fd_index":0}"#, true)
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("enforced") && e.contains("storage driver"),
                "{e}"
            );
        }

        /// An enforced start takes a mount of the storage driver when the
        /// engine's own configuration says the driver enforced the digests
        /// (it measured the images, or its server checks the files); a plan
        /// file cannot say it.
        #[test]
        fn a_mount_is_taken_for_enforced_digests_when_the_engine_says_it_enforces_them() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("rootfs.json");
            std::fs::write(&file, br#"{"kind":"mount-fd","fd_index":0}"#).unwrap();
            for (verity, enforce, ok) in [
                (VerityDone::None, true, false),
                (VerityDone::Kernel, true, true),
                (VerityDone::OnOpen, true, true),
                (VerityDone::None, false, true),
            ] {
                let got = read_spec(&file, (enforce, verity), &Chain::off());
                assert_eq!(got.is_ok(), ok, "{verity:?} enforced {enforce}: {got:?}");
            }
        }

        fn cfg(n: usize) -> ImageConfig {
            let v = |i: usize| serde_json::json!({"spec": format!("/b/{i}.rootfs.json"), "target": format!("/b/{i}"), "destination": format!("/v{i}")});
            serde_json::from_value(serde_json::json!({
                "spec": "/b/rootfs.json", "overlay": "/b/overlay", "rootfs": "/b/rootfs",
                "image_mounts": (0..n).map(v).collect::<Vec<_>>(),
            }))
            .unwrap()
        }

        fn fd(i: u32) -> RootfsPlan {
            RootfsPlan::MountFd(velarx_fuse::plan::MountFd {
                server: false,
                served: false,
                lease: false,
                fd_index: i,
                idmap: false,
            })
        }

        #[test]
        fn the_image_mounts_that_are_descriptors_keep_their_place() {
            let fds =
                split_mount_fd_volumes(&cfg(3), Some(&fd(0)), vec![fd(1), fd(3), fd(2)]).unwrap();
            assert_eq!(
                fds.iter()
                    .map(|(i, m)| (*i, m.fd_index))
                    .collect::<Vec<_>>(),
                [(0, 1), (1, 3), (2, 2)]
            );
        }

        fn follow(i: u32, server: bool, lease: bool) -> RootfsPlan {
            RootfsPlan::MountFd(velarx_fuse::plan::MountFd {
                server,
                served: false,
                lease,
                fd_index: i,
                idmap: false,
            })
        }

        /// A mount's descriptors are its own, its server's pidfd and its
        /// lease: another mount whose start is not the same but lies among
        /// them has one of them too, and the error says so (it was found
        /// only by the attach, as a pidfd taken for a mount).
        #[test]
        fn a_descriptor_that_is_a_servers_pidfd_is_named_twice() {
            let e = |root: Option<RootfsPlan>, v: Vec<RootfsPlan>| {
                let n = v.len();
                split_mount_fd_volumes(&cfg(n), root.as_ref(), v)
                    .unwrap_err()
                    .to_string()
            };
            let e1 = e(Some(follow(0, true, false)), vec![fd(1)]);
            assert!(
                e1.contains("image mount /v0")
                    && e1.contains("the descriptor 1")
                    && e1.contains("the root file system")
                    && e1.contains("the descriptors 0 to 1"),
                "{e1}"
            );
            let e2 = e(None, vec![fd(0), follow(2, true, true), fd(4)]);
            assert!(
                e2.contains("image mount /v2")
                    && e2.contains("the descriptor 4")
                    && e2.contains("image mount /v1")
                    && e2.contains("the descriptors 2 to 4"),
                "{e2}"
            );
            // (no wrap at the top of u32)
            let e3 = e(None, vec![follow(u32::MAX, true, true), fd(u32::MAX)]);
            assert!(
                e3.contains("the descriptors 4294967295 to 4294967297"),
                "{e3}"
            );
            // touching ranges are fine
            split_mount_fd_volumes(
                &cfg(2),
                Some(&follow(0, true, true)),
                vec![fd(3), follow(4, false, true)],
            )
            .unwrap();
        }

        #[test]
        fn a_descriptor_is_named_once_and_there_are_at_most_fifteen() {
            let e = |root: Option<RootfsPlan>, v: Vec<RootfsPlan>| {
                let n = v.len();
                split_mount_fd_volumes(&cfg(n), root.as_ref(), v)
                    .unwrap_err()
                    .to_string()
            };
            let e1 = e(Some(fd(0)), vec![fd(0)]);
            assert!(
                e1.contains("image mount /v0")
                    && e1.contains("descriptor 0")
                    && e1.contains("the root file system"),
                "{e1}"
            );
            let e2 = e(None, vec![fd(1), fd(2), fd(1)]);
            assert!(
                e2.contains("image mount /v2") && e2.contains("image mount /v0"),
                "{e2}"
            );
            // (a container with no root mount names no descriptor)
            split_mount_fd_volumes(&cfg(1), None, vec![fd(0)]).unwrap();
            let max = (1..=15).map(fd).collect::<Vec<_>>();
            split_mount_fd_volumes(&cfg(15), Some(&fd(0)), max).unwrap();
            let sixteen = (0..16).map(fd).collect::<Vec<_>>();
            let e3 = e(None, sixteen);
            assert!(
                e3.contains("16 image mounts") && e3.contains("at most 15"),
                "{e3}"
            );
        }
    }
}

#[cfg(not(feature = "fuse"))]
mod imp {
    use super::*;

    pub struct Rootfs;

    impl Rootfs {
        pub fn remount_subpath_volumes(&mut self, _cfg: &ImageConfig) -> io::Result<()> {
            Ok(())
        }
    }

    pub fn mount(_cfg: &ImageConfig, _run_dir: &Path) -> io::Result<Rootfs> {
        Err(io::Error::other("built without FUSE"))
    }
}

pub use imp::{mount, Rootfs};

/// Keep the descriptors the engine passed for the root file systems (the
/// monitor's, for its life: each is attached once, by the plan that names it).
#[cfg(feature = "fuse")]
pub fn keep_mount_fds(fds: Vec<Option<std::os::fd::OwnedFd>>) {
    mount_fd::HELD.keep(fds);
}

#[cfg(not(feature = "fuse"))]
pub fn keep_mount_fds(_fds: Vec<Option<std::os::fd::OwnedFd>>) {}

/// Close the mounts the engine passed that the monitor still holds.
pub(super) fn drop_held_mounts() {
    #[cfg(feature = "fuse")]
    mount_fd::HELD.drop_all();
}

/// The root file system bound where the runtime can reach it from the user
/// namespace of the container (see `userns::rootless::public_rootfs`),
/// unbound when it is dropped.
pub struct PublicRoot(PathBuf);

/// Set once the monitor has a mount namespace of its own.
pub static PRIVATE_MOUNTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Take a mount namespace of the monitor's own, a slave of the current one
/// (the mounts of the host still reach the containers), so that what the
/// monitor mounts stays in it and goes away with it.  Before any thread.
pub fn private_mount_namespace() -> io::Result<()> {
    velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWNS)?;
    rustix::mount::mount_change(
        "/",
        rustix::mount::MountPropagationFlags::DOWNSTREAM
            | rustix::mount::MountPropagationFlags::REC,
    )
    .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    PRIVATE_MOUNTS.store(true, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

impl PublicRoot {
    /// Bind `rootfs` on `public`, below a directory of the user that anyone
    /// may traverse and nobody list.  A root monitor first takes a mount
    /// namespace of its own: the bind is seen by nobody else.
    pub fn bind(rootfs: &Path, public: &Path) -> io::Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let err = |e: rustix::io::Errno| io::Error::from_raw_os_error(e.raw_os_error());
        if rustix::process::geteuid().is_root()
            && !crate::userns::rootless::in_user_namespace().map_err(io::Error::other)?
            && !PRIVATE_MOUNTS.load(std::sync::atomic::Ordering::Relaxed)
        {
            velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWNS)?;
            rustix::mount::mount_change(
                "/",
                rustix::mount::MountPropagationFlags::DOWNSTREAM
                    | rustix::mount::MountPropagationFlags::REC,
            )
            .map_err(err)?;
        }
        let base = public
            .parent()
            .ok_or_else(|| io::Error::other("invalid public root file system path"))?;
        match std::fs::DirBuilder::new().mode(0o711).create(base) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        crate::userns::rootless::check_public_base(base, rustix::process::geteuid().as_raw())?;
        let st = std::fs::symlink_metadata(base)?;
        if st.mode() & 0o7777 != 0o711 {
            std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o711))?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(public) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        rustix::mount::mount_bind(rootfs, public).map_err(err)?;
        Ok(Self(public.to_path_buf()))
    }
}

impl Drop for PublicRoot {
    fn drop(&mut self) {
        use rustix::mount::{unmount, UnmountFlags};
        if unmount(&self.0, UnmountFlags::empty()).is_err() {
            let _ = unmount(&self.0, UnmountFlags::DETACH);
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}
