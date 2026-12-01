// SPDX-License-Identifier: Apache-2.0
//! What the engine reads and writes of the writable layer of a container,
//! whatever the store: the layer is the upper directory of the overlay the
//! engine makes ([`ContainerRoots::writable_root`]), so its changes are said
//! in the overlay's form (whiteouts, opaque directories, metadata only files
//! and redirects, the last two read with the image below).  A store gives the
//! directory; the walk is the engine's.

use crate::{
    ContainerRoots, DiffOptions, DriverError, DriverObjects, DriverResult, StoppedView,
    StorageDriver, TreeSource, Writable,
};
use std::io::Read;
use std::os::fd::AsFd;
use std::sync::Arc;
use velarx_content::layer::dirtar::{self, Change};
use velarx_content::layer::holes::HoleWrite;
use velarx_fuse::view::ImageTree;

/// The walk of `opts` with the image `lower` below, its files read through
/// the store.
fn walk(
    store: &Arc<dyn StorageDriver>,
    lower: Option<Arc<dyn ImageTree>>,
    opts: &DiffOptions,
) -> dirtar::Options {
    opts.walk(lower.map(|tree| {
        Arc::new(dirtar::Lower {
            tree,
            objects: Arc::new(DriverObjects::new(store.clone())),
        })
    }))
}

/// The changes of the writable layer `w` against the image `lower` below it
/// (none: the container was never set up with an image), as the tar stream
/// of a layer (`commit`, a build step, the rootfs diff of a checkpoint): a
/// deletion is a `.wh.` entry, a directory that hides the image's is opaque,
/// hard links and the ids the container sees are resolved, the holes of the
/// files are holes of the stream, and the same layer gives the same stream.
/// Called on a thread that may block.
pub fn diff(
    store: &Arc<dyn StorageDriver>,
    w: &Writable,
    lower: Option<Arc<dyn ImageTree>>,
    opts: &DiffOptions,
    out: &mut dyn HoleWrite,
) -> DriverResult<()> {
    let root = store.writable_root(w)?;
    dirtar::write(root.as_fd(), &walk(store, lower, opts), out)
        .map_err(|e| DriverError::io(store.name(), e))
}

/// The same changes as a list of paths (`container diff`, the changes API),
/// sorted by path; a path that is in the image `lower` is modified, else
/// added.
pub fn changes(
    store: &Arc<dyn StorageDriver>,
    w: &Writable,
    lower: Option<Arc<dyn ImageTree>>,
    opts: &DiffOptions,
) -> DriverResult<Vec<(String, Change)>> {
    let root = store.writable_root(w)?;
    dirtar::changes(root.as_fd(), &walk(store, lower, opts))
        .map_err(|e| DriverError::io(store.name(), e))
}

/// Write the layer `tar` (what [`diff`] makes: its whiteouts, opaque
/// directories and hard links) into the writable layer `w` as the overlay
/// keeps them, its ids translated to the host's by the maps of `opts` (an
/// owner the container does not map is the container's root): the restore of
/// a checkpoint's rootfs diff.  Nothing else of `opts` is read.
pub fn apply(
    store: &dyn StorageDriver,
    w: &Writable,
    opts: &DiffOptions,
    tar: &mut dyn Read,
) -> DriverResult<()> {
    let root = store.writable_root(w)?;
    let ex = velarx_wire::cp::ExtractOptions {
        archive_owners: Some(opts.id_maps()),
        owner: Some(opts.root_owner()),
        overlay_upper: true,
        layer: true,
        ..Default::default()
    };
    velarx_wire::cp::extract(tar, root.as_fd(), &ex).map_err(|e| DriverError::io(store.name(), e))
}

/// The file system of a container that does not run, as its writable layer
/// over the image it reads (`cp`, `export`, the working directory of a
/// container): the layer is read as the overlay would show it, and what is
/// written goes to the layer.
pub fn stopped_view<'a>(
    store: &dyn ContainerRoots,
    w: &Writable,
    image: TreeSource<'a>,
) -> DriverResult<StoppedView<'a>> {
    Ok(StoppedView::overlay(store.writable_root(w)?, image))
}
