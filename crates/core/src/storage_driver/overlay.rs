// SPDX-License-Identifier: Apache-2.0
//! The overlay of the root file system and of each image mount of a container:
//! the engine makes it, at every start, of the layers the storage driver
//! answers to [`velarx_graph::ContainerRoots::roots`] as detached mounts, with
//! the writable layer of the container, the label and the options.  The id
//! mapping is on the layers, never on the overlay.

use std::os::fd::AsFd;
use velarx_fuse::erofs_tree::Stubs;
use velarx_graph::{
    DriverError, DriverResult, Lower, Lowers, MountRequest, Mounts, MountsRequest, Planned,
    Purpose, Root, Rootfs, Server, StorageDriver, VerityDone,
};
use velarx_mount_core::{self as mount_core, Decision, Verity};
use velarx_runtime::imagemount::{
    mtab_link, readonly_overlay, writable_overlay, Dirs, Layer, RootOverlay,
};

/// The writable layer of an overlay.
#[derive(Debug, Clone, Copy)]
pub enum Upper<'a> {
    /// None: the overlay is read only.
    None,
    /// The container's own, where the driver keeps it
    /// ([`velarx_graph::ContainerRoots::writable_paths`]).
    Container,
    /// The directories `upper` and `work` of this directory, which the
    /// caller of the engine owns: made if they are not there, looked up
    /// beneath the descriptor.
    Dir(std::os::fd::BorrowedFd<'a>),
}

impl Upper<'_> {
    /// The writable layer of a mount of a container: the root has the
    /// container's, an image mounted in it has none.
    fn of(purpose: Purpose) -> Self {
        match purpose {
            Purpose::Root => Upper::Container,
            Purpose::Volume { .. } => Upper::None,
        }
    }
}

/// The mounts of a start: what the driver answers to `req`, stacked.
pub fn mounts(driver: &dyn StorageDriver, req: &MountsRequest<'_>) -> DriverResult<Mounts> {
    ask(driver, req)?.stack(driver, req)
}

/// What the driver answered to a start, before the overlays are made.
pub struct Asked(velarx_graph::Roots);

/// Ask the driver for the mounts of `req`.
pub fn ask(driver: &dyn StorageDriver, req: &MountsRequest<'_>) -> DriverResult<Asked> {
    Ok(Asked(driver.roots(req)?))
}

impl Asked {
    /// The file systems that nothing serves yet, for the monitor of the
    /// container: the caller has them served before [`Asked::stack`] (which
    /// would else start a process of its own for each).
    pub fn take_waiting(&mut self) -> Vec<velarx_wire::fsserve::FsJob> {
        let mut jobs = Vec::new();
        let roots = &mut self.0;
        for root in roots.root.iter_mut().chain(&mut roots.volumes) {
            let Root::Lowers(lowers) = root else {
                continue;
            };
            lowers.server = match lowers.server.take() {
                Some(Server::Waiting(job)) => {
                    jobs.push(*job);
                    Some(Server::Monitor)
                }
                server => server,
            };
        }
        jobs
    }

    /// The overlays of the mounts.
    pub fn stack(
        self,
        driver: &dyn StorageDriver,
        req: &MountsRequest<'_>,
    ) -> DriverResult<Mounts> {
        let roots = self.0;
        Ok(Mounts {
            root: req
                .root
                .as_ref()
                .zip(roots.root)
                .map(|(m, root)| rootfs(driver, m, root, Upper::of(m.purpose)))
                .transpose()?,
            volumes: req
                .volumes
                .iter()
                .zip(roots.volumes)
                .map(|(m, root)| rootfs(driver, m, root, Upper::of(m.purpose)))
                .collect::<DriverResult<_>>()?,
        })
    }
}

/// The mount of an image for a caller (the first volume of a mount that has
/// no container): what the driver answers for `req`, stacked as the mounts of a start are, with the
/// writable layer `upper` (read only with none).
pub fn image_mount(
    driver: &dyn StorageDriver,
    req: &MountRequest<'_>,
    upper: Upper<'_>,
) -> DriverResult<Rootfs> {
    let asked = MountsRequest {
        root: None,
        volumes: vec![req.clone()],
    };
    let mut roots = driver.roots(&asked)?.volumes;
    match (roots.pop(), roots.is_empty()) {
        (Some(root), true) => rootfs(driver, req, root, upper),
        _ => Err(DriverError::storage(
            driver.name(),
            "the driver answered other than one mount for the image",
        )),
    }
}

/// The mount of `root` for the container: a tree as the driver made it, or
/// the overlay of the lowers, which says from what the lowers claim that the
/// ids are mapped and what enforces the digests.
fn rootfs(
    driver: &dyn StorageDriver,
    req: &MountRequest<'_>,
    root: Root,
    upper: Upper<'_>,
) -> DriverResult<Rootfs> {
    let mut lowers = match root {
        Root::Lowers(lowers) => lowers,
        Root::Tree(rootfs) => return Ok(rootfs),
    };
    // (the overlay reads the file system while it is made: it is served
    // before)
    lowers.serve_alone(driver.name())?;
    let decision = decide(&lowers).map_err(|e| DriverError::storage(driver.name(), e))?;
    let overlay = overlay(driver, req, &lowers, decision.require, upper)
        .map_err(|e| DriverError::io(driver.name(), e))?;
    // (the overlay checks the digests of the files it opens from the data-only
    // layers; the files of the layers above the lowest, whose stubs it does
    // not follow, are opened and checked by the server)
    let verity = match decision.verity {
        Verity::None => VerityDone::None,
        Verity::Kernel => VerityDone::Kernel,
        Verity::OnOpen => VerityDone::OnOpen,
    };
    let measured = lowers.measured.unwrap_or_default();
    let Planned { plan, idmap, label } = Planned::overlay(decision.idmapped, req.label.is_some());
    Ok(Rootfs {
        plan,
        fd: Some(overlay),
        idmap,
        label,
        verity,
        measured,
        server: lowers.server,
        lease: lowers.lease,
    })
}

/// What the engine decides of the answer `lowers` (`velarx_mount_core`), or why
/// it refuses it.
fn decide(lowers: &Lowers) -> Result<Decision, String> {
    fn facts(of: &[Lower]) -> Vec<mount_core::Layer> {
        of.iter()
            .map(|l| mount_core::Layer {
                mapped: l.mapped,
                sub: l.sub.as_bytes().to_vec(),
            })
            .collect()
    }
    mount_core::decide(
        &facts(&lowers.lowers),
        &facts(&lowers.datas),
        lowers.measured.is_some(),
        lowers.stubs == Stubs::Lowest,
    )
    .map_err(|e| {
        let (what, of) = match e.data {
            true => ("data-only layer", &lowers.datas),
            false => ("layer", &lowers.lowers),
        };
        format!(
            "the {what} {} is the directory `{}` of its mount, which is not beneath it",
            e.index + 1,
            of[e.index].sub
        )
    })
}

/// The directories `of` as the layers of an overlay.
fn layers(of: &[Lower]) -> Vec<Layer<'_>> {
    of.iter()
        .map(|l| Layer {
            mount: l.mount.as_fd(),
            sub: l.sub.clone(),
        })
        .collect()
}

/// The mode of the root of the layer `top` on the new upper directory `upper`
/// (a place): the root of an overlay is the upper's.  Its owner stays the
/// one of the directory of the caller, who can then remove it.
fn carry_mode(top: &Lower, upper: &std::os::fd::OwnedFd) {
    use rustix::fs::{Mode, OFlags};
    let root = rustix::fs::openat(
        top.mount.as_fd(),
        if top.sub.is_empty() { "." } else { &top.sub },
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(|dir| rustix::fs::fstat(&dir));
    let Ok(st) = root else {
        return;
    };
    let _ = rustix::fs::chmod(
        velarx_sys::fd::proc_path(upper),
        Mode::from_raw_mode(st.st_mode & 0o7777),
    );
}

/// The overlay of `lowers`, detached: read only without an upper layer, with
/// the upper layer of the container for a root (and `/etc/mtab` in it).
fn overlay(
    driver: &dyn StorageDriver,
    req: &MountRequest<'_>,
    lowers: &Lowers,
    require: bool,
    upper: Upper<'_>,
) -> std::io::Result<std::os::fd::OwnedFd> {
    // (the digests are enforced: the overlay is mounted with `verity=require`
    // whatever the driver said of its option)
    let verity = if require { "require" } else { &lowers.verity };
    let (stack, datas) = (layers(&lowers.lowers), layers(&lowers.datas));
    let userxattr = velarx_base::ids::in_user_namespace().map_err(std::io::Error::other)?;
    match upper {
        Upper::None => readonly_overlay(&stack, &datas, verity, userxattr, lowers.stubs, req.label),
        Upper::Container => {
            let paths = driver
                .writable_paths(req.container)
                .map_err(DriverError::into_io)?;
            let work = paths
                .work
                .as_deref()
                .ok_or_else(|| std::io::Error::other("the writable layer has no work directory"))?;
            let fd = writable_overlay(&RootOverlay {
                lowers: &stack,
                datas: &datas,
                dirs: Dirs::Paths {
                    upper: &paths.upper,
                    work,
                },
                verity: Some(verity),
                userxattr,
                volatile: req.volatile,
                stubs: lowers.stubs,
                label: req.label,
            })?;
            mtab_link(fd.as_fd())
                .map_err(|e| std::io::Error::other(format!("creating /etc/mtab failed: {e}")))?;
            Ok(fd)
        }
        Upper::Dir(dir) => {
            // (a new upper layer is the root of the overlay: it has the mode
            // of the root of the image)
            let (upper, made) = velarx_sys::fs::make_dir_beneath(dir, "upper")?;
            if made {
                if let Some(top) = lowers.lowers.first() {
                    carry_mode(top, &upper);
                }
            }
            writable_overlay(&RootOverlay {
                lowers: &stack,
                datas: &datas,
                dirs: Dirs::Beneath(dir),
                verity: Some(verity),
                userxattr,
                volatile: false,
                stubs: lowers.stubs,
                label: req.label,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn lower(sub: &str) -> Lower {
        let mount = std::fs::File::open("/dev/null").unwrap();
        Lower {
            mount: Arc::new(mount.into()),
            sub: sub.into(),
            mapped: true,
        }
    }

    fn lowers(lowers: &[&str], datas: &[&str]) -> Lowers {
        Lowers {
            lowers: lowers.iter().map(|s| lower(s)).collect(),
            datas: datas.iter().map(|s| lower(s)).collect(),
            verity: "off".into(),
            stubs: Stubs::Every,
            measured: None,
            server: None,
            lease: None,
        }
    }

    /// A store that names a directory outside the mount of a layer makes no
    /// overlay: the layer is named in the error.
    #[test]
    fn a_layer_that_leaves_its_mount_is_refused() {
        let e = decide(&lowers(&["layer1", "../../etc"], &[])).unwrap_err();
        assert!(e.contains("layer 2") && e.contains("../../etc"), "{e}");
        let e = decide(&lowers(&["layer1"], &["/etc"])).unwrap_err();
        assert!(e.contains("data-only layer 1") && e.contains("/etc"), "{e}");
        assert!(decide(&lowers(&["layer2", ""], &["data"])).is_ok());
    }

    /// The overlay of an enforced answer is mounted with `verity=require`
    /// whatever option the driver gave.
    #[test]
    fn measured_digests_make_the_overlay_require_verity() {
        let mut l = lowers(&["layer1"], &["data"]);
        assert!(!decide(&l).unwrap().require);
        l.measured = Some(vec!["sha256:00".into()]);
        let d = decide(&l).unwrap();
        assert!(d.require && d.verity == Verity::Kernel);
    }

    /// The plan of the overlay never asks the monitor for the id mapping.
    #[test]
    fn the_plan_of_the_overlay_has_no_idmap() {
        for mapped in [false, true] {
            let Planned { plan, .. } = Planned::overlay(mapped, false);
            let velarx_fuse::plan::RootfsPlan::MountFd(m) = plan;
            assert!(!m.idmap);
        }
    }
}
