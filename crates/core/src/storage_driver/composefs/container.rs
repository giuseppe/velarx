// SPDX-License-Identifier: Apache-2.0
//! The container side of the `composefs` driver ([`ContainerRoots`]): the
//! writable layer of a container is the upper directory of an overlay in its
//! bundle, over the EROFS images of the layers of its image.  It is a module of
//! its own so that what a container has is read in one place, apart from the
//! layers.

use super::{
    ComposefsDriver, ContainerRoots, DiffOptions, DriverError, DriverErrorKind, DriverResult,
    MountRequest, Mounts, MountsRequest, Planned, Purpose, Writable, WritableOptions,
    WritablePaths, NAME,
};
use crate::services::cpview::StoppedView;
use crate::services::imagecopy::TreeSource;
use std::path::Path;
use std::sync::Arc;
use tracing::warn;
use velarx_content::layer::dirtar::{self, Change};
use velarx_content::layer::holes::HoleWrite;
use velarx_fuse::composefs as cfs;
use velarx_fuse::view::ImageTree;
use velarx_graph::objects::open_dir;

/// The directory of a bundle with the overlay of its container: `upper` and
/// `work` (the layout of the bundles since the first release).
const OVERLAY_DIR: &str = "overlay";

impl ContainerRoots for ComposefsDriver {
    fn graph_data(&self, w: &Writable) -> Vec<(String, String)> {
        let paths = self.writable_paths(w);
        [
            ("UpperDir", Some(paths.upper)),
            ("WorkDir", paths.work),
            ("MergedDir", Some(paths.merged)),
        ]
        .into_iter()
        .filter_map(|(k, p)| Some((k.to_string(), p?.to_string_lossy().into_owned())))
        .collect()
    }

    /// Nothing is made for the container: the mount is made of the layers at
    /// each start ([`ContainerRoots::mounts`]), which also checks them; the
    /// plan is what it will be.
    fn image_volume_create(&self, req: &MountRequest<'_>) -> DriverResult<Planned> {
        match req.purpose {
            Purpose::Volume { .. } => Ok(self.plan(req)?.planned()),
            Purpose::Root => Err(DriverError::storage(
                NAME,
                "an image volume is asked for a root file system",
            )),
        }
    }

    fn mounts(&self, req: &MountsRequest<'_>) -> DriverResult<Mounts> {
        Ok(Mounts {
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
        let p = self.writable_paths(w);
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
        // is the root of the top layer, or a plain one when it has none)
        if let Some(top) = prepared.m.layers.last() {
            let root_of_top = || -> std::io::Result<()> {
                let layer = velarx_fuse::erofs_tree::Layer::of_checked_file(
                    cfs::open_layer_image(&top.image)?,
                    &top.image,
                )?;
                set_root(&p.upper, &layer, b.translate)
            };
            root_of_top().map_err(|e| DriverError::io(NAME, e))?;
        }
        Ok(Some(Self::rootfs_of(Self::asked(b), None, None).planned()))
    }

    fn writable_paths(&self, w: &Writable) -> WritablePaths {
        let overlay = w.bundle().join(OVERLAY_DIR);
        WritablePaths {
            upper: overlay.join("upper"),
            work: Some(overlay.join("work")),
            merged: w.bundle().join("rootfs"),
        }
    }

    /// The upper directory, opened without following a link at its end.
    fn writable_root(&self, w: &Writable) -> DriverResult<std::os::fd::OwnedFd> {
        let upper = self.writable_paths(w).upper;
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
        Ok(velarx_graph::directory::tree_size(
            &self.writable_paths(w).upper,
        ))
    }

    fn writable_remove(&self, w: &Writable) -> DriverResult<()> {
        match velarx_base::tree::remove_dir_all_confined(w.bundle().join(OVERLAY_DIR)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(DriverError::io(NAME, e)),
            _ => Ok(()),
        }
    }

    fn writable_exists(&self, w: &Writable) -> DriverResult<bool> {
        Ok(self.writable_paths(w).upper.is_dir())
    }

    /// The upper directory read with the overlay's meaning: whiteouts,
    /// opaque directories, and (`metacopy`, `redirect`) what the image below
    /// says (`dirtar`).
    fn diff(
        &self,
        w: &Writable,
        lower: Option<Arc<dyn ImageTree>>,
        opts: &DiffOptions,
        out: &mut dyn HoleWrite,
    ) -> DriverResult<()> {
        let upper = self.writable_paths(w).upper;
        let fd = open_dir(&upper).map_err(|e| {
            DriverError::io(
                NAME,
                std::io::Error::new(e.kind(), format!("open {}: {e}", upper.display())),
            )
        })?;
        let walk = opts.walk(self.lower(lower));
        dirtar::write(rustix::fd::AsFd::as_fd(&fd), &walk, out)
            .map_err(|e| DriverError::io(NAME, e))
    }

    fn changes(
        &self,
        w: &Writable,
        lower: Option<Arc<dyn ImageTree>>,
        opts: &DiffOptions,
    ) -> DriverResult<Vec<(String, Change)>> {
        let fd = self.writable_root(w)?;
        let walk = opts.walk(self.lower(lower));
        dirtar::changes(rustix::fd::AsFd::as_fd(&fd), &walk).map_err(|e| DriverError::io(NAME, e))
    }

    /// Written into the upper directory as the overlay keeps a layer's
    /// whiteouts (`overlay_upper`).
    fn apply(
        &self,
        w: &Writable,
        opts: &DiffOptions,
        tar: &mut dyn std::io::Read,
    ) -> DriverResult<()> {
        // an owner the container does not map is the container's root,
        // not the host's
        let (maps, root) = (opts.id_maps(), opts.root_owner());
        let fd = self.writable_root(w)?;
        let ex = velarx_wire::cp::ExtractOptions {
            archive_owners: Some(maps),
            owner: Some(root),
            overlay_upper: true,
            layer: true,
            ..Default::default()
        };
        velarx_wire::cp::extract(tar, rustix::fd::AsFd::as_fd(&fd), &ex)
            .map_err(|e| DriverError::io(NAME, e))
    }

    fn stopped_view<'a>(
        &self,
        w: &Writable,
        image: TreeSource<'a>,
    ) -> DriverResult<StoppedView<'a>> {
        let upper = rustix::fs::openat(
            rustix::fs::CWD,
            self.writable_paths(w).upper,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| DriverError::io(NAME, e.into()))?;
        Ok(StoppedView::overlay(upper, image))
    }

    /// The root of the process is the root of an overlay that has the
    /// upper directory of the container among its options (the kernel
    /// tells the mount of the process's root, as `proc_dir/root` opens it,
    /// with the upper directory as it is on the disk: no link of its path).
    fn is_root_of(&self, w: &Writable, proc_dir: &Path) -> DriverResult<bool> {
        use rustix::fs::{open, Mode, OFlags};
        use std::os::fd::AsFd;
        let io = |e: std::io::Error| DriverError::io(NAME, e);
        let root = open(
            proc_dir.join("root"),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| io(e.into()))?;
        // (a process that is chrooted below the root of a mount is not
        // the root of it)
        if !velarx_sys::statmount::is_mount_root(root.as_fd()).map_err(io)? {
            return Ok(false);
        }
        let mount = velarx_sys::statmount::of_fd(root.as_fd()).map_err(io)?;
        let mut upper = std::ffi::OsString::from("upperdir=");
        match self.writable_paths(w).upper.canonicalize() {
            Ok(path) => upper.push(path),
            // (a container with no upper directory has no overlay)
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io(e)),
        }
        Ok(mount.fs_type == "overlay" && mount.options.contains(&upper))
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
    let at = |t: std::time::SystemTime| {
        let t = chrono::DateTime::<chrono::Utc>::from(t);
        rustix::fs::Timespec {
            tv_sec: t.timestamp(),
            tv_nsec: t.timestamp_subsec_nanos().into(),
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
