// SPDX-License-Identifier: Apache-2.0
//! The storage driver of the engine: the trait, its types and the
//! conformance suite are the package `velarx-graph` (re-exported here, so
//! the engine names them as it always did); this module holds the drivers
//! that depend on the engine's services, the one place that makes a driver
//! of a kind, and the overlays the engine makes of the layers a driver gives
//! (`overlay`).
//!
//! `composefs` stays here for now.  What ties it to the engine is small: the
//! annotations of a sealed image it reads (`services::image::seal`'s
//! `LAYER_EROFS_ANNOTATION`, `layer_digests` and `expected`, functions of the
//! manifest alone), helpers the engine's tests take from it (`driver_for_tests`); the other
//! way, the engine calls `composefs::canonical_image_of` (the sealing of
//! images).  Moving that helper with the driver makes it a package of its own; no other driver
//! needs that (a driver of another package depends on `velarx-graph` and the
//! packages below it, never on `velarx-core`).

use std::sync::Arc;

use velarx_config::StoreKind;

pub use velarx_graph::*;

pub mod composefs;
pub mod marker;
pub mod overlay;
#[cfg(test)]
pub(crate) mod watching;
pub use composefs::{ComposefsDriver, ComposefsOptions, ImageServer};

/// The kind of the store and the options of the drivers (each reads its
/// own).
#[derive(Debug, Clone)]
pub struct DriverOptions {
    pub kind: StoreKind,
    pub composefs: ComposefsOptions,
}

impl DriverOptions {
    /// The options of the driver of a composefs store.
    pub fn new(composefs: ComposefsOptions) -> Self {
        Self {
            kind: StoreKind::default(),
            composefs,
        }
    }
}

/// What the driver can do, without opening it.
pub fn local_capabilities() -> &'static Capabilities {
    ComposefsDriver::capabilities_of()
}

/// The files of the composefs driver in a store, as the engine holds them: a
/// handle it gives the driver and never looks into.
#[derive(Clone)]
pub struct Pool(Arc<velarx_storage::FileStore>);

impl Pool {
    /// The pool made of the files `files` (in the pool directory of a store:
    /// [`velarx_fuse::composefs::pool_dir`]), which the caller keeps a handle
    /// of.
    pub fn of(files: Arc<velarx_storage::FileStore>) -> Self {
        Self(files)
    }

    /// The pool of the store `root`, with the durability `sync` asks for
    /// and what fs-verity its files get.  The read-only stores come with
    /// [`LayerStore::open_additional`].
    pub fn open(
        root: &std::path::Path,
        sync: velarx_base::sync::SyncMode,
        verity: velarx_storage::VerityMode,
    ) -> std::io::Result<Self> {
        use velarx_fuse::composefs::pool_dir;
        let files =
            velarx_storage::FileStore::new(pool_dir(root)).map_err(std::io::Error::other)?;
        Ok(Self::of(Arc::new(
            files.with_sync(sync).with_verity(verity),
        )))
    }

    /// The pool of the store `root` for the tests of what uses one: no
    /// read-only store, no fs-verity.
    #[cfg(test)]
    pub(crate) fn at(root: &std::path::Path) -> Self {
        Self::open(
            root,
            velarx_base::sync::SyncMode::default(),
            velarx_storage::VerityMode::Off,
        )
        .unwrap()
    }

    /// The directory of the store.
    pub fn root(&self) -> &std::path::Path {
        velarx_fuse::composefs::root_of(self.0.root())
    }

    /// What the store `driver` of this pool has, for the staging session of
    /// a pull.  `inlined`: an image of the store or of a read-only one holds
    /// files itself.
    pub fn held(
        &self,
        driver: Arc<dyn LayerStore>,
        inlined: bool,
    ) -> Arc<dyn velarx_content::pull::session::Held> {
        velarx_graph::StoreHeld::new(
            driver,
            self.0.sync_mode(),
            inlined || !self.0.additional().is_empty(),
        )
    }
}

/// What a driver is made from.
pub struct DriverParts {
    pub db: velarx_db::Database,
    pub pool: Pool,
    pub staging_dir: std::path::PathBuf,
    pub fsverity: velarx_storage::VerityMode,
}

/// The driver of the store made of `parts`, of the kind `options` names.
pub fn open(parts: DriverParts, options: &DriverOptions) -> Arc<dyn StorageDriver> {
    match options.kind {
        StoreKind::Composefs => Arc::new(ComposefsDriver::new(
            parts.db,
            parts.pool.0,
            parts.staging_dir,
            parts.fsverity,
            options.composefs.clone(),
        )),
    }
}

/// The driver of the store of `config` for what only reads its files (the
/// store service): no container is made on it.
pub fn serving(
    db: &velarx_db::Database,
    config: &velarx_config::Config,
) -> std::io::Result<Arc<dyn LayerStore>> {
    let (storage, paths) = (&config.storage, config.paths());
    let pool = Pool::open(&paths.store, storage.sync, storage.verity_mode())?;
    let server = ImageServer::new(
        velarx_base::spawn::binary(),
        storage.root.join("run"),
        Arc::new(velarx_config::Config::default()),
    );
    let driver = open(
        DriverParts {
            db: db.clone(),
            pool,
            staging_dir: paths.staging(),
            fsverity: storage.verity_mode(),
        },
        &DriverOptions {
            kind: config.store_kind(),
            composefs: ComposefsOptions::new(server),
        },
    );
    driver
        .open_additional(&db.additional_roots())
        .map_err(DriverError::into_io)?;
    Ok(driver)
}
