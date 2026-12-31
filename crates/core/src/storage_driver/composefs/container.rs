// SPDX-License-Identifier: Apache-2.0
//! The container side of the `composefs` driver ([`ContainerRoots`]): the
//! writable layer of a container is the upper directory of an overlay in its
//! bundle, over the EROFS images of the layers of its image.  It is a module of
//! its own so that what a container has is read in one place, apart from the
//! layers.

use super::{
    ComposefsDriver, ContainerRoots, DriverError, DriverErrorKind, DriverResult, MountRequest,
    MountsRequest, Planned, Purpose, Roots, Writable, WritableOptions, WritablePaths, NAME,
};
use std::path::Path;
use tracing::warn;
use velarx_fuse::composefs as cfs;
use velarx_graph::objects::open_dir;

/// The directory of a bundle with the overlay of its container: `upper` and
/// `work` (the layout of the bundles since the first release).
const OVERLAY_DIR: &str = "overlay";

impl ContainerRoots for ComposefsDriver {
    fn graph_data(&self, w: &Writable) -> DriverResult<Vec<(String, String)>> {
        let paths = self.paths(w);
        Ok([
            ("UpperDir", Some(paths.upper)),
            ("WorkDir", paths.work),
            ("MergedDir", Some(paths.merged)),
        ]
        .into_iter()
        .filter_map(|(k, p)| Some((k.to_string(), p?.to_string_lossy().into_owned())))
        .collect())
    }

    /// Nothing is made for the container: the mount is made of the layers at
    /// each start ([`ContainerRoots::roots`]), which also checks them; the
    /// plan is what it will be.
    fn image_volume_create(&self, req: &MountRequest<'_>) -> DriverResult<Planned> {
        match req.purpose {
            Purpose::Volume { .. } => self.plan(req),
            Purpose::Root => Err(DriverError::storage(
                NAME,
                "an image volume is asked for a root file system",
            )),
        }
    }

    fn roots(&self, req: &MountsRequest<'_>) -> DriverResult<Roots> {
        Ok(Roots {
            root: req.root.as_ref().map(|m| self.mount(m)).transpose()?,
            volumes: req
                .volumes
                .iter()
                .map(|m| self.mount(m))
                .collect::<DriverResult<_>>()?,
        })
    }

    // the writable layer: the overlay of the bundle

    fn writable_create(
        &self,
        w: &Writable,
        owner: Option<(u32, u32)>,
        opts: &WritableOptions,
        base: Option<&MountRequest<'_>>,
    ) -> DriverResult<Option<Planned>> {
        if opts.size_limit.is_some() {
            return Err(DriverError::of(
                NAME,
                DriverErrorKind::Unsupported,
                "the composefs driver has no size limit for the writable layer of a container",
            ));
        }
        let p = self.paths(w);
        let make = || -> std::io::Result<()> {
            std::fs::create_dir_all(&p.upper)?;
            if let Some(work) = &p.work {
                std::fs::create_dir_all(work)?;
            }
            if let Some((uid, gid)) = owner {
                // The root of the merged tree is the root of the upper
                // directory: the root of the container must own it.
                std::os::unix::fs::chown(&p.upper, Some(uid), Some(gid))?;
            }
            Ok(())
        };
        make().map_err(|e| DriverError::io(NAME, e))?;
        let Some(b) = base else {
            return Ok(None);
        };
        let prepared = self.mount_plan(b, false)?;
        // (the root of the merged tree is the root of the upper directory,
        // which the overlay shows in place of the root of the layers: it
        // is the root of the highest layer that lists one, or a plain one)
        let root_of_image = || -> std::io::Result<()> {
            let mut layers = prepared.m.layers.iter().rev().peekable();
            while let Some(l) = layers.next() {
                // (the layer reads a copy of the descriptor: the lock is
                // let go, for a forked copy too, when the root is read)
                let image = cfs::read_layer_image(&l.image)?;
                let layer = velarx_fuse::erofs_tree::Layer::of_checked_file(
                    image.file().try_clone()?,
                    &l.image,
                )?;
                if layer.lists_root() || layers.peek().is_none() {
                    return set_root(&p.upper, &layer, b.translate);
                }
            }
            Ok(())
        };
        root_of_image().map_err(|e| DriverError::io(NAME, e))?;
        Ok(Some(Planned::overlay(
            b.mapping.is_some(),
            b.label.is_some(),
        )))
    }

    fn writable_paths(&self, w: &Writable) -> DriverResult<WritablePaths> {
        Ok(self.paths(w))
    }

    /// The upper directory, opened without following a link at its end.
    fn writable_root(&self, w: &Writable) -> DriverResult<std::os::fd::OwnedFd> {
        let upper = self.paths(w).upper;
        open_dir(&upper).map_err(|e| {
            DriverError::io(
                NAME,
                std::io::Error::new(
                    e.kind(),
                    format!(
                        "open the root of the writable layer {}: {e}",
                        upper.display()
                    ),
                ),
            )
        })
    }

    fn writable_size(&self, w: &Writable) -> DriverResult<u64> {
        Ok(velarx_graph::directory::tree_size(&self.paths(w).upper))
    }

    fn writable_remove(&self, w: &Writable) -> DriverResult<()> {
        match velarx_base::tree::remove_dir_all_confined(w.bundle().join(OVERLAY_DIR)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(DriverError::io(NAME, e)),
            _ => Ok(()),
        }
    }

    fn writable_exists(&self, w: &Writable) -> DriverResult<bool> {
        Ok(self.paths(w).upper.is_dir())
    }
}

impl ComposefsDriver {
    /// Where the writable layer is: `overlay/upper` and `overlay/work` in
    /// the bundle.
    fn paths(&self, w: &Writable) -> WritablePaths {
        let overlay = w.bundle().join(OVERLAY_DIR);
        WritablePaths {
            upper: overlay.join("upper"),
            work: Some(overlay.join("work")),
            merged: w.bundle().join("rootfs"),
        }
    }
}

/// Give the directory `upper` the mode, owner, time and attributes of the
/// root of `layer`, the owner as the container sees it (`ids`).
pub(super) fn set_root(
    upper: &Path,
    layer: &velarx_fuse::erofs_tree::Layer,
    ids: Option<&velarx_fuse::IdTranslate>,
) -> std::io::Result<()> {
    use rustix::fs::{fchmod, fchown, fsetxattr, futimens, Gid, Mode, Timestamps, Uid, XattrFlags};
    let root = layer.root();
    let a = layer
        .attr(root)
        .ok_or_else(|| std::io::Error::other("the layer has no root directory"))?;
    let dir = open_dir(upper)?;
    let (uid, gid) = ids.map_or((a.uid, a.gid), |t| (t.uid_of(a.uid), t.gid_of(a.gid)));
    let context = |what: &str, e: rustix::io::Errno| {
        std::io::Error::new(
            e.kind(),
            format!("the {what} of the root of the container cannot be set ({e})"),
        )
    };
    fchown(&dir, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .map_err(|e| context("owner", e))?;
    fchmod(&dir, Mode::from_raw_mode(a.perm.into())).map_err(|e| context("mode", e))?;
    // (the other files have their attributes in the image of their layer,
    // which nothing has to be allowed to write: here the host is asked, and
    // it may refuse one)
    let mut warned = false;
    for (name, value) in layer.raw_xattrs(root) {
        let name = String::from_utf8(name).map_err(std::io::Error::other)?;
        if velarx_fuse::hidden_xattr(&name) {
            continue;
        }
        if let Err(e) = fsetxattr(&dir, name.as_str(), &value, XattrFlags::empty()) {
            if !std::mem::replace(&mut warned, true) {
                warn!(
                    "the attribute {name} of the root of the container is not set ({e}); the other attributes the host refuses are skipped without a message"
                );
            }
        }
    }
    // (not through a date: a damaged image has times that no date says)
    let at = |t: std::time::SystemTime| {
        let (tv_sec, nsec) = velarx_fuse::unix_parts(t);
        rustix::fs::Timespec {
            tv_sec,
            tv_nsec: nsec.into(),
        }
    };
    futimens(
        &dir,
        &Timestamps {
            last_access: at(a.atime),
            last_modification: at(a.mtime),
        },
    )
    .map_err(|e| context("time", e))
}
