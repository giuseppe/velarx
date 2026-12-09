// SPDX-License-Identifier: Apache-2.0
//! The `composefs` storage driver: the one there is, and the default.
//!
//! It holds the EROFS images of the layers of the store (`fuse::layer_erofs`):
//! made from the table of contents of each layer when it is pulled (a lazy
//! layer too: the image needs no content, only the digests of the files),
//! written next to the objects of the store with fs-verity where the file
//! system has it, and recorded with the layer (its fs-verity digest and the
//! owners of its files).  They are the store's, as the objects are: a
//! container is made of the images of the layers of its image, which are
//! checked and never made again behind the user's back; `system check
//! --repair` makes them again from the tables of contents.
//!
//! The merged EROFS of composefs-rs (`fuse::canonical`) is made only for its
//! digest, which the manifest of a sealed image states: at the pull of such
//! an image (checked), at a commit or a push (stated); it is not kept.
//!
//! This is the code that was the free functions of `ImageService`
//! (`services/image/composefs.rs`), behind [`LayerStore`] and
//! [`ContainerRoots`] and unchanged in what it does.  The container side is
//! in `container`.

use super::{
    objects, Capabilities, Collected, ContainerRoots, DriverError, DriverErrorKind, DriverResult,
    FilesChecked, IdmapWay, Keep, LayerArtifact, LayerRef, LayerStore, Leftovers, MountCaps,
    MountRequest, Mountable, MountsRequest, NewLayer, Planned, Prefs, Problem, Purpose, Remedy,
    Roots, StagedCommit, StagedLayer, StagedVerified, Swept, Synced, Unenabled, UnusedLayers,
    Usage, VerityEnforcement, Writable, WritableOptions, WritablePaths,
};
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::os::fd::BorrowedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use velarx_content::pull::staged::Staging;
use velarx_db::{Database, ImageRecord, LayerKey, LayerRecord};
use velarx_fuse::composefs::{self as cfs};
use velarx_storage::{FileStore, VerityMode};
use velarx_types::digest::Algorithm;

mod check;
mod container;
mod gc;
mod images;
mod mount;
mod options;
mod plan;
mod pool;
mod probe;
mod staged;

pub use options::{ComposefsOptions, ImageServer};

/// The name of the driver.
pub const NAME: &str = "composefs";

static CAPABILITIES: Capabilities = Capabilities {
    lazy: true,
    serve_content: true,
    rootless: true,
    // the kernel's overlay checks them on mounts of root, the FUSE file
    // system on open
    verity: Prefs::new(&[VerityEnforcement::Kernel, VerityEnforcement::OnOpen]),
    max_layers: Some(cfs::OVERLAY_MAX_STACK),
    // (no quota of the layer: `size_limit` is refused)
    writable_size_limit: false,
    root: MountCaps {
        idmap: Prefs::new(&[IdmapWay::DriverMount, IdmapWay::Translate]),
    },
    // (an image mounted in a container is made of the layers at each start,
    // as the root is, with the same ways of mapping the owners)
    volume: Some(MountCaps {
        idmap: Prefs::new(&[IdmapWay::DriverMount, IdmapWay::Translate]),
    }),
    tenants: 1,
};

/// The images of the layers whose files are missing or not the ones
/// recorded, with the remedy.
fn missing_image(image_id: &str, layer: &LayerKey, why: impl std::fmt::Display) -> DriverError {
    let image = match image_id {
        "" => String::new(),
        id => format!("image {id}: "),
    };
    DriverError::missing(
        NAME,
        Some(layer),
        format!("{image}the EROFS image of the layer {layer} {why}"),
        Remedy::Repair,
    )
}

fn storage_error(e: std::io::Error) -> DriverError {
    DriverError::storage(
        NAME,
        format!("cannot make the EROFS images of the layers: {e}"),
    )
}

fn join_error(e: tokio::task::JoinError) -> DriverError {
    DriverError::storage(NAME, e.to_string())
}

/// The driver of the store: the objects, the images of the layers, the files
/// of the staging area.
pub struct ComposefsDriver {
    db: Database,
    store: Arc<FileStore>,
    staging_dir: PathBuf,
    /// What fs-verity stored files get
    fsverity: VerityMode,
    options: ComposefsOptions,
    /// [`Self::store_has_verity`]
    store_verity: std::sync::OnceLock<bool>,
}

/// The mount of an image needs more open files than the process may have
/// ([`velarx_base::hardening::open_files_needed`]: descriptors for each of its
/// layers, two while the kernel mounts them, three for the image server of a
/// lazy image), which only a higher hard limit mends.  There is no other way
/// to mount the image.
fn no_open_files(image: &str, needed: u64) -> DriverError {
    let (soft, hard) = velarx_base::hardening::open_files();
    DriverError::storage(
        NAME,
        format!(
            "image {image}: mounting {}: raise the hard limit of open files (`ulimit -Hn`, `LimitNOFILE=` of the unit)",
            velarx_base::hardening::NoOpenFiles { needed, soft, hard }
        ),
    )
}

impl ComposefsDriver {
    /// What the driver can do, whatever its options.
    pub fn capabilities_of() -> &'static Capabilities {
        &CAPABILITIES
    }

    /// The driver of `store` (and the staging area `staging_dir` of its pulls)
    /// as `options` say.
    pub fn new(
        db: Database,
        store: Arc<FileStore>,
        staging_dir: PathBuf,
        fsverity: VerityMode,
        options: ComposefsOptions,
    ) -> Self {
        Self {
            db,
            store,
            staging_dir,
            fsverity,
            options,
            store_verity: std::sync::OnceLock::new(),
        }
    }

    fn staging(&self) -> Staging {
        Staging::new(&self.staging_dir)
    }

    /// Whether the file system of the store has fs-verity (probed once).
    fn store_has_verity(&self) -> bool {
        *self
            .store_verity
            .get_or_init(|| velarx_storage::probe(self.store.root()).is_ok())
    }

    /// Where the files are that the images of the layers hold.
    /// The objects of this store and of the read-only image stores there are.
    fn objects_dirs(&self) -> Vec<PathBuf> {
        objects::objects_dirs(&self.store)
    }

    /// The objects of this store and of every read-only one, whether they
    /// exist or not ([`objects::stores`]): where the images of the layers
    /// are.
    fn stores(&self) -> Vec<PathBuf> {
        objects::stores(&self.store)
    }

    /// The store and the additional image stores, as the messages name them.
    fn store_names(&self) -> String {
        self.stores()
            .iter()
            .map(|o| cfs::root_of(o).display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[async_trait]
impl LayerStore for ComposefsDriver {
    fn name(&self) -> &str {
        NAME
    }

    fn graph_name(&self) -> &str {
        "overlay"
    }

    fn capabilities(&self) -> &Capabilities {
        &CAPABILITIES
    }

    fn status(&self) -> DriverResult<Vec<(String, String)>> {
        self.status()
    }

    fn put(&self, put: BorrowedFd<'_>, layers: &[NewLayer]) -> DriverResult<()> {
        self.put(put, layers)
    }

    fn sync(&self) -> DriverResult<Synced> {
        self.sync()
    }

    fn holds_object(&self, key: &str, size: u64) -> DriverResult<bool> {
        Ok(self.store.holds(key, size))
    }

    async fn has_layers(&self, layers: &[LayerRef]) -> DriverResult<Vec<bool>> {
        objects::has_layers(NAME, &self.db, layers).await
    }

    async fn repair(&self, layers: &[LayerRef]) -> DriverResult<HashMap<LayerKey, LayerArtifact>> {
        self.repair(layers).await
    }

    async fn remake_staged(&self, id: &str) -> DriverResult<()> {
        self.remake_staged(id).await
    }

    fn verify_staged(&self, layers: &[StagedLayer]) -> DriverResult<StagedVerified> {
        let staged = staged::Staged::of(&self.staging(), layers);
        staged::verify(&staged, &self.store, self.fsverity)
            .map_err(|e| DriverError::storage(NAME, e.to_string()))
    }

    fn commit_staged(
        &self,
        layers: &[StagedLayer],
        verified: StagedVerified,
        done: &[velarx_graph::LayerDone],
    ) -> DriverResult<StagedCommit> {
        let staged = staged::Staged::of(&self.staging(), layers);
        staged::commit(&staged, verified, &self.store, done)
            .map_err(|e| DriverError::storage(NAME, e.to_string()))
    }

    /// The object, else a temporary copy of the extent of the EROFS image
    /// that holds the file (`layers.inline`): what reads a file by its
    /// digest does not see the difference.
    fn open_object(&self, key: &str, size: u64) -> DriverResult<std::fs::File> {
        objects::open_object(NAME, &self.db, &self.store, &self.staging_dir, key, size)
    }

    fn open_file(&self, key: &str) -> DriverResult<velarx_storage::ChunkFile> {
        objects::find_content(NAME, &self.db, &self.store, key)?.range(NAME)
    }

    fn open_additional(&self, roots: &[PathBuf]) -> DriverResult<()> {
        self.open_additional(roots)
    }

    fn holds(&self, keys: &[String]) -> DriverResult<Vec<bool>> {
        Ok(keys.iter().map(|k| self.store.contains(k)).collect())
    }

    fn profile(&self, image_id: &str) -> DriverResult<Option<std::fs::File>> {
        self.profile(image_id)
    }

    fn remove_image(&self, image_id: &str) -> DriverResult<()> {
        self.remove_image(image_id)
    }

    fn image_files(
        &self,
        image_id: &str,
        layers: &[LayerRecord],
    ) -> DriverResult<Vec<std::fs::File>> {
        self.image_files(image_id, layers)
    }

    async fn leftovers(
        &self,
        recorded: &HashSet<String>,
        grace: Duration,
        repair: bool,
    ) -> DriverResult<Leftovers> {
        self.leftovers(recorded, grace, repair).await
    }

    fn check_files(
        &self,
        files: &[(String, u64)],
        full: bool,
        deadline: Option<std::time::Instant>,
    ) -> DriverResult<FilesChecked> {
        Ok(pool::check(
            &self.store,
            self.fsverity,
            files,
            full,
            deadline,
        ))
    }

    fn enable_verity(&self, keys: &[String]) -> DriverResult<Vec<Result<(), Unenabled>>> {
        pool::enable(&self.store, self.fsverity, keys)
    }

    fn staged_images(&self, layers: &[LayerKey]) -> DriverResult<Vec<bool>> {
        self.staged_images(layers)
    }

    fn measure_layers(&self, layers: &[LayerRecord]) -> DriverResult<Vec<LayerKey>> {
        self.measure_layers(layers)
    }

    fn probe_verity(&self, alg: Algorithm, required: bool) -> Result<(), String> {
        velarx_storage::probe_algorithm(self.store.root(), alg, required)
    }

    fn mountable(&self, lazy: bool) -> DriverResult<Option<Mountable>> {
        self.mountable(lazy)
    }

    async fn check(
        &self,
        image: &ImageRecord,
        layers: &[LayerRecord],
        full: bool,
    ) -> DriverResult<Vec<Problem>> {
        self.check_layers(image, layers, full).await
    }

    fn lock_unused_layers(&self, layers: &[LayerKey]) -> DriverResult<UnusedLayers> {
        self.lock_unused_layers(layers)
    }

    fn collect(&self, keep: &Keep) -> DriverResult<Collected> {
        self.collect(keep)
    }

    fn remove_files(&self, keys: &[String]) -> DriverResult<Collected> {
        Ok(pool::remove(&self.store, keys))
    }

    fn sweep(&self, live: &HashSet<String>, dry_run: bool) -> DriverResult<Swept> {
        pool::sweep(&self.store, live, dry_run)
    }

    fn destroy(&self) -> DriverResult<()> {
        self.destroy()
    }

    fn usage(&self) -> DriverResult<Usage> {
        self.usage()
    }
}

/// The image of composefs-rs of the layers `tocs`, whose files `open` gives
/// (by their fs-verity digest and size), and its id.
pub(crate) fn canonical_image_of(
    alg: Algorithm,
    tocs: &[&velarx_storage::Toc],
    open: &dyn Fn(&str, u64) -> std::io::Result<std::fs::File>,
) -> std::io::Result<(Box<[u8]>, String)> {
    velarx_fuse::canonical::image_of(alg, tocs, open)
}

#[cfg(test)]
pub(crate) use tests::util::{driver_for_tests, options_for_tests};

#[cfg(test)]
mod tests;
