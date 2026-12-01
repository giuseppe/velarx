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
    Purpose, Root, Rootfs, StorageDriver, VerityDone,
};
use velarx_runtime::imagemount::{
    mtab_link, readonly_overlay, writable_overlay, Layer, RootOverlay,
};

/// The mounts of a start: what the driver answers to `req`, stacked.
pub fn mounts(driver: &dyn StorageDriver, req: &MountsRequest<'_>) -> DriverResult<Mounts> {
    let roots = driver.roots(req)?;
    Ok(Mounts {
        root: req
            .root
            .as_ref()
            .zip(roots.root)
            .map(|(m, root)| rootfs(driver, m, root))
            .transpose()?,
        volumes: req
            .volumes
            .iter()
            .zip(roots.volumes)
            .map(|(m, root)| rootfs(driver, m, root))
            .collect::<DriverResult<_>>()?,
    })
}

/// The mount of `root` for the container: a tree as the driver made it, or
/// the overlay of the lowers, which says from what the lowers claim that the
/// ids are mapped and what enforces the digests.
fn rootfs(driver: &dyn StorageDriver, req: &MountRequest<'_>, root: Root) -> DriverResult<Rootfs> {
    let lowers = match root {
        Root::Lowers(lowers) => lowers,
        Root::Tree(rootfs) => return Ok(rootfs),
    };
    let overlay = overlay(driver, req, &lowers).map_err(|e| DriverError::io(driver.name(), e))?;
    let mapped = lowers.lowers.iter().all(|l| l.mapped);
    let (mut verity, measured) = match lowers.measured {
        Some(measured) => (VerityDone::Kernel, measured),
        None => (VerityDone::None, Vec::new()),
    };
    // (the overlay checks the digests of the files it opens from the data-only
    // layers; the files of the layers above the lowest, whose stubs it does
    // not follow, are opened and checked by the server)
    if verity != VerityDone::None && lowers.stubs == Stubs::Lowest && lowers.lowers.len() > 1 {
        verity = VerityDone::OnOpen;
    }
    let Planned { plan, idmap, label } = Planned::overlay(mapped, req.label.is_some());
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

/// The directories `of` as the layers of an overlay.
fn layers(of: &[Lower]) -> Vec<Layer<'_>> {
    of.iter()
        .map(|l| Layer {
            mount: l.mount.as_fd(),
            sub: l.sub.clone(),
        })
        .collect()
}

/// The overlay of `lowers`, detached: read only for an image mount, with the
/// upper layer of the container for a root (and `/etc/mtab` in it).
fn overlay(
    driver: &dyn StorageDriver,
    req: &MountRequest<'_>,
    lowers: &Lowers,
) -> std::io::Result<std::os::fd::OwnedFd> {
    let (stack, datas) = (layers(&lowers.lowers), layers(&lowers.datas));
    let userxattr = velarx_base::ids::in_user_namespace().map_err(std::io::Error::other)?;
    match req.purpose {
        Purpose::Volume { .. } => readonly_overlay(
            &stack,
            &datas,
            &lowers.verity,
            userxattr,
            lowers.stubs,
            req.label,
        ),
        Purpose::Root => {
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
                upper: &paths.upper,
                work,
                verity: Some(&lowers.verity),
                userxattr,
                volatile: req.volatile,
                stubs: lowers.stubs,
                label: req.label,
            })?;
            mtab_link(fd.as_fd())
                .map_err(|e| std::io::Error::other(format!("creating /etc/mtab failed: {e}")))?;
            Ok(fd)
        }
    }
}
