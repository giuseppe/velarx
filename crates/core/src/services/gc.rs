// SPDX-License-Identifier: Apache-2.0
//! Garbage collection of the store: mark and sweep under the exclusive lock
//! of the store ([`StorageLock`]), so it never runs while a pull or a fetch
//! holds it shared.  In order: the staging directories of pulls and builds
//! that died (nothing holds them), the
//! expired chunks, the layers no image uses and no pull pins, the files no
//! layer references and no pull pins (with their chunk locations), the
//! files on disk the database does not know, and the kept indexes that list
//! no image.

use crate::storage_driver::{Keep, StorageDriver};
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, info, warn};
use velarx_config::StorePaths;
use velarx_content::pull::holds;
use velarx_content::pull::staged::{PullState, Staging};
use velarx_db::Database;
use velarx_lock_core::store::{layer_verdict, Layer, Role as StoreRole};
use velarx_storage::{StorageLock, StoreHeld};

#[derive(Error, Debug)]
pub enum GcError {
    #[error(transparent)]
    Database(#[from] velarx_types::DbError),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Driver(#[from] velarx_graph::DriverError),
}

impl From<velarx_types::SqlError> for GcError {
    fn from(e: velarx_types::SqlError) -> Self {
        GcError::Database(velarx_types::DbError::Sqlite(e))
    }
}

pub type GcResult<T> = Result<T, GcError>;

/// Result of garbage collection
#[derive(Debug, Clone, Default, Serialize)]
pub struct GcReport {
    /// Number of unreferenced layers removed
    pub layers_removed: usize,
    /// Number of unreferenced files removed
    pub files_removed: usize,
    /// Staging directories of pulls that are gone, removed
    pub staging_removed: usize,
    /// The bytes the store freed: the objects (each file once, by its length
    /// on disk), the composefs images of the layers, the temporary files and
    /// the engine's copies, which is what `system df` counts under "Store
    /// space usage".  A layer row has no bytes of its own: what it names is
    /// counted as the files and the image it had.
    pub bytes_freed: u64,
    /// The size of the layers removed, each once, as the images that had
    /// them count it (`system df`, `image ls`): the uncompressed tar of the
    /// layer.  The space an image removal frees is this and the metadata of
    /// its record, not [`Self::bytes_freed`].
    pub layers_size: u64,
    /// Nothing was done: the store was in use and the collection was not
    /// asked to wait
    pub skipped: bool,
    /// Errors encountered (non-fatal)
    pub errors: Vec<String>,
    /// The staged layers of lazy pulls that were removed: the engine that
    /// runs the collection tells the fetchers of its pulls
    /// (`ImageService::forget_collected`)
    #[serde(skip)]
    pub staged_layers: Vec<velarx_types::LayerKey>,
}

impl GcReport {
    /// `n` bytes freed, never past the largest number (a report of a store
    /// of exabytes does not wrap).
    fn add_freed(&mut self, n: u64) {
        self.bytes_freed = self.bytes_freed.saturating_add(n);
    }

    /// A layer removed: its size as the images count it (a row that has none
    /// recorded, a negative number, counts for nothing).
    fn add_layer_size(&mut self, n: i64) {
        self.layers_size = self
            .layers_size
            .saturating_add(u64::try_from(n).unwrap_or(0));
    }
}

/// Every layer of the store, with whether an image names it and whether a
/// container keeps it (a container keeps the layers it was made from even
/// when its image was removed: `container_layers`).  Which of them go is
/// `layer_verdict`'s (with what a pull in progress pins).
const LAYERS: &str = "SELECT l.id, l.stream_size,
            EXISTS (SELECT 1 FROM image_layers il WHERE il.layer_id = l.id),
            EXISTS (SELECT 1 FROM container_layers cl WHERE cl.layer_id = l.id)
     FROM layers l";

/// Forget the layer `key` if nothing uses it now, in the write transaction
/// `tx` (the verdict was made from an earlier read; the store lock is what
/// keeps a pull or a create from naming it since, and it is checked again
/// here: no image has it, no container keeps it): its files' references,
/// the repositories of its blob when no other layer is of that blob (a layer
/// of its TOC and one pulled whole may be), and its row, which the key of
/// `image_layers` refuses to delete while an image has it.  Whether it was
/// forgotten.  Its directory goes with the sweep of
/// [`GcService::collect_storage`], which every removal of layers ends in.
fn forget_layer(tx: &rusqlite::Connection, key: &str) -> rusqlite::Result<bool> {
    let unused: bool = tx
        .prepare_cached(
            "SELECT NOT EXISTS (SELECT 1 FROM image_layers WHERE layer_id = ?1)
                AND NOT EXISTS (SELECT 1 FROM container_layers WHERE layer_id = ?1)",
        )?
        .query_row([key], |r| r.get(0))?;
    if !unused {
        return Ok(false);
    }
    // (by hand: the cascade of the row deletes them a row at a time, as
    // triggers, and took twice the time on a store of 2000 layers)
    for sql in [
        "DELETE FROM file_refs WHERE layer_id = ?1",
        "DELETE FROM blob_sources WHERE digest = (SELECT blob FROM layers WHERE id = ?1)
             AND NOT EXISTS (SELECT 1 FROM layers WHERE blob = blob_sources.digest AND id != ?1)",
    ] {
        tx.prepare_cached(sql)?.execute([key])?;
    }
    Ok(tx
        .prepare_cached("DELETE FROM layers WHERE id = ?1")?
        .execute([key])?
        > 0)
}

/// The most files or layers one transaction of the collector removes: the
/// store is locked meanwhile, and a transaction per file costs a round trip
/// each.
const BATCH: usize = 2000;

/// Garbage collection options
#[derive(Debug, Clone)]
pub struct GcOptions {
    /// Only report what would be deleted, don't actually delete
    pub dry_run: bool,
    /// Delete unreferenced files
    pub collect_files: bool,
    /// Delete unreferenced layers
    pub collect_layers: bool,
    /// Wait for the pulls in progress; otherwise do nothing if there are
    pub wait: bool,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            collect_files: true,
            collect_layers: true,
            wait: true,
        }
    }
}

/// Garbage collection service
pub struct GcService {
    db: Database,
    /// The directory of the store.
    root: PathBuf,
    staging_dir: PathBuf,
    lock_path: PathBuf,
    /// What the driver holds (the images of the layers, the profiles) is
    /// collected by it.
    storage: Arc<dyn StorageDriver>,
}

/// Run `f`, whose commits forget rows of files that are unlinked next, with
/// `synchronous = FULL`: the commit syncs the log.  With `NORMAL` it does
/// not, and a power loss could bring the rows back with the files gone (a
/// passive checkpoint does not sync the log while a reader holds an older
/// snapshot).
fn durably<T>(
    conn: &mut rusqlite::Connection,
    f: impl FnOnce(&mut rusqlite::Connection) -> velarx_types::SqlResult<T>,
) -> velarx_types::SqlResult<T> {
    conn.pragma_update(None, "synchronous", "FULL")?;
    let r = f(conn);
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    r
}

impl GcService {
    pub fn new(db: Database, paths: &StorePaths, driver: Arc<dyn StorageDriver>) -> Self {
        Self::of_store(driver, db, &paths.store, &paths.staging())
    }

    /// The collector of the store whose staging directory is `staging`, with
    /// the driver of the store.
    pub fn of_store(
        storage: Arc<dyn StorageDriver>,
        db: Database,
        root: &Path,
        staging: &Path,
    ) -> Self {
        Self {
            storage,
            db,
            root: root.to_path_buf(),
            staging_dir: staging.to_path_buf(),
            lock_path: StorageLock::path_of_staging(staging),
        }
    }

    /// The staging area of lazy pulls.
    fn staging(&self) -> Staging {
        Staging::new(&self.staging_dir)
    }

    /// The layers a pull in progress pins: the complete layers of a lazy
    /// pull (by its record), and those a live pull holds.
    /// A staging directory that cannot be read is an error: nothing is
    /// removed on a guess.
    fn pinned_layers(&self) -> GcResult<HashSet<String>> {
        let mut pinned: HashSet<String> = self.staging().pinned_layers().into_iter().collect();
        pinned.extend(holds::pinned(&self.staging_dir)?.layers);
        Ok(pinned)
    }

    /// The layers a collection removes, with the store held exclusive: those
    /// `layer_verdict` says go, from what the rows say (no image names
    /// them, no container keeps them) and what a pull in progress pins.
    async fn free_layers(&self) -> GcResult<Vec<(String, i64)>> {
        let rows: Vec<(String, i64, bool, bool)> = self
            .db
            .conn()
            .call(|conn| {
                let mut stmt = conn.prepare(LAYERS)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        let pinned = self.pinned_layers()?;
        Ok(rows
            .into_iter()
            .filter(|(d, _, named, used)| {
                let pinned = pinned.contains(d);
                velarx_lock_core::traced!(saw_store(|s| {
                    s.layer = Some(true);
                    s.image = Some(*named);
                    s.rows = Some(*used);
                    s.pinned = Some(pinned);
                }));
                matches!(layer_verdict(true, *named, *used, pinned), Layer::Remove)
            })
            .map(|(d, size, _, _)| (d, size))
            .collect())
    }

    /// After images were removed: remove the layers no image uses and no
    /// pull pins, then the files only those layers had.  Waits for the
    /// pulls and commits in progress (the exclusive lock of the store).
    pub async fn release_unused_layers(&self) -> GcResult<GcReport> {
        let _lock = StoreHeld::wait(&self.lock_path, StoreRole::Take).await?;
        let mut report = GcReport::default();
        let layers = self.free_layers().await?;
        // (a layer a mount or a server uses stays; the others are held until
        // their rows and files are gone, so many at a time)
        for batch in self.unused_batches(layers) {
            let mut batch = batch?;
            self.release_layers(std::mem::take(&mut batch.unused), &mut report)
                .await?;
        }
        if report.layers_removed == 0 {
            return Ok(report);
        }
        // The images the driver kept of those layers go with them (it keeps
        // what the layers still in the database name).
        self.collect_storage(&mut report).await?;
        // (the rows of the layers leave free pages in the file)
        if let Err(e) = self.db.shrink().await {
            report
                .errors
                .push(format!("the database is not shrunk: {e}"));
        }
        info!(
            "Released {} layers and {} files of removed images",
            report.layers_removed, report.files_removed
        );
        Ok(report)
    }

    /// The rows of `layers` and their files, gone: the files of those layers,
    /// and the layers, in one transaction, then the files no other layer has.
    async fn release_layers(
        &self,
        layers: Vec<(String, i64)>,
        report: &mut GcReport,
    ) -> GcResult<()> {
        if layers.is_empty() {
            return Ok(());
        }
        let digests: Vec<String> = layers.iter().map(|(d, _)| d.clone()).collect();
        let (files, forgotten): (Vec<String>, HashSet<String>) = self
            .db
            .conn()
            .call(move |conn| {
                durably(conn, |conn| {
                    // a write transaction from the start: a read one that
                    // writes after another process did fails (SQLITE_BUSY)
                    let tx =
                        conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    let mut files = HashSet::new();
                    let mut forgotten = HashSet::new();
                    for d in &digests {
                        let mut stmt = tx.prepare_cached(
                            "SELECT file_digest FROM file_refs WHERE layer_id = ?1",
                        )?;
                        let of_layer = stmt
                            .query_map([d], |row| row.get::<_, String>(0))?
                            .collect::<Result<Vec<_>, _>>()?;
                        drop(stmt);
                        if forget_layer(&tx, d)? {
                            files.extend(of_layer);
                            forgotten.insert(d.clone());
                        }
                    }
                    tx.commit()?;
                    Ok((files.into_iter().collect(), forgotten))
                })
            })
            .await?;
        for (digest, size) in layers.iter().filter(|(d, _)| forgotten.contains(d)) {
            velarx_lock_core::traced!(did_store(velarx_lock_core::store::Op::RemoveLayer));
            debug!("Released the layer {}", digest);
            report.layers_removed += 1;
            report.add_layer_size(*size);
        }
        self.forget_unused_files(files, report).await
    }

    /// Remove the files no layer references any more: their rows, in
    /// transactions of at most [`BATCH`] files (the store is locked meanwhile,
    /// and a transaction per file costs a round trip each), then the files
    /// the rows named.
    async fn forget_unused_files(
        &self,
        digests: Vec<String>,
        report: &mut GcReport,
    ) -> GcResult<()> {
        let kept = self.kept_files()?;
        let digests: Vec<String> = digests.into_iter().filter(|d| !kept.contains(d)).collect();
        let mut forgotten = Vec::new();
        for batch in digests.chunks(BATCH) {
            let digests: Vec<String> = batch.to_vec();
            let removed: Vec<String> = self
                .db
                .conn()
                .call(move |conn| {
                    durably(conn, |conn| {
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let mut removed = Vec::new();
                        {
                            let mut used = tx.prepare(
                                "SELECT EXISTS (SELECT 1 FROM file_refs WHERE file_digest = ?1)",
                            )?;
                            let mut chunks =
                                tx.prepare("DELETE FROM chunk_locations WHERE file_digest = ?1")?;
                            let mut files = tx.prepare(
                                "DELETE FROM files WHERE digest = ?1
                                     AND NOT EXISTS (SELECT 1 FROM file_refs WHERE file_digest = ?1)",
                            )?;
                            for d in &digests {
                                if used.query_row([d], |row| row.get::<_, i64>(0))? != 0 {
                                    continue;
                                }
                                chunks.execute([d])?;
                                if files.execute([d])? > 0 {
                                    removed.push(d.clone());
                                }
                            }
                        }
                        tx.commit()?;
                        Ok(removed)
                    })
                })
                .await?;
            forgotten.extend(removed);
        }
        report.files_removed += forgotten.len();
        let storage = self.storage.clone();
        let removed = crate::off_thread(move || Ok(storage.remove_files(&forgotten))).await??;
        report.add_freed(removed.bytes_freed);
        report.errors.extend(removed.errors);
        Ok(())
    }

    /// Run garbage collection with the specified options
    pub async fn collect(&self, options: GcOptions) -> GcResult<GcReport> {
        let mut report = GcReport::default();
        let lock = if options.wait {
            Some(StoreHeld::wait(&self.lock_path, StoreRole::Take).await?)
        } else {
            StoreHeld::try_take(&self.lock_path, StoreRole::Take)?
        };
        let Some(_lock) = lock else {
            debug!("The store is in use: no garbage collection this time");
            report.skipped = true;
            return Ok(report);
        };

        info!(
            "Starting garbage collection (dry_run: {}, files: {}, layers: {})",
            options.dry_run, options.collect_files, options.collect_layers
        );

        if !options.dry_run {
            self.collect_stale_staging(&mut report).await?;
            self.collect_lazy_staging(&mut report).await?;
            let removed = velarx_storage::locks::remove_unused(&self.root.join("locks"));
            debug!("Removed {removed} lock files nothing held");
        }
        let mut would_go = HashSet::new();
        if options.collect_layers {
            would_go = self
                .collect_unreferenced_layers(&options, &mut report)
                .await?;
        }
        if options.collect_files {
            self.collect_unreferenced_files(&options, &mut report, &would_go)
                .await?;
        }

        if !options.dry_run {
            // The images the driver kept of the layers the store does not
            // have, those this collection removed included: they go with
            // them, not with the next collection.
            self.collect_storage(&mut report).await?;
            // (an index is kept for the images it lists, those of the staged
            // pulls included; a pull in progress has kept its
            // indexes and not recorded its image yet)
            if let Err(e) = self.collect_indexes().await {
                report.errors.push(format!("the kept indexes: {e}"));
            }
            // (the rows the collection removed leave free pages in the file)
            if let Err(e) = self.db.shrink().await {
                report
                    .errors
                    .push(format!("the database is not shrunk: {e}"));
            }
        }
        info!(
            "Garbage collection complete: {} layers, {} files, {} staging directories removed, {} bytes freed",
            report.layers_removed,
            report.files_removed,
            report.staging_removed,
            report.bytes_freed
        );
        Ok(report)
    }

    /// Forget the kept indexes that list no image of the store nor of a
    /// staged pull, unless a pull is in progress.
    async fn collect_indexes(&self) -> GcResult<()> {
        if self.pull_in_progress()? {
            return Ok(());
        }
        let staged = self
            .staging()
            .pulls()
            .into_iter()
            .map(|p| p.pull.manifest_digest)
            .collect();
        let n = self.db.forget_unlisted_indexes(staged).await?;
        debug!("Forgot {n} indexes that list no image");
        Ok(())
    }

    /// The files no layer may reference that stay: those a pull in
    /// progress counts on (it holds a live hold, not the lock), which it
    /// found in the store for a file of its own and pinned
    /// (`Session::count_on`), and those the staged layers of a pulling
    /// image name (the store may be where they are).  The others go while
    /// pulls run.
    fn kept_files(&self) -> GcResult<HashSet<String>> {
        let mut kept = holds::pinned(&self.staging_dir)?.files;
        kept.extend(self.staging().wanted_files().into_keys());
        Ok(kept)
    }

    /// Whether a pull or a build is in progress: a process holds its hold.
    fn pull_in_progress(&self) -> GcResult<bool> {
        Ok(holds::any_live(&self.staging_dir)?)
    }

    /// Remove the staging of the layers whose stager died, and the holds
    /// nobody holds with what they staged (a pull is held from the birth of
    /// its directory; a leftover birth goes too).
    async fn collect_stale_staging(&self, report: &mut GcReport) -> GcResult<()> {
        let root = self.staging_dir.clone();
        match crate::off_thread(move || velarx_content::pull::staged_fetch::sweep(&root)).await {
            Ok(n) => report.staging_removed += n,
            Err(e) => report
                .errors
                .push(format!("cannot remove the staging of a layer: {e}")),
        }
        let root = self.staging_dir.clone();
        let (removed, errors) = crate::off_thread(move || Ok(holds::sweep(&root))).await?;
        report.staging_removed += removed;
        for e in errors {
            warn!("Cannot remove a stale hold: {e}");
            report
                .errors
                .push(format!("cannot remove a staging directory: {e}"));
        }
        Ok(())
    }

    /// The staging area of lazy pulls: pulls that are in the store, or were
    /// cancelled, and that nothing runs or holds; the staged layers (with
    /// their staging directories) no live pull names; what an interrupted
    /// publish left.
    /// A pull that is not committed is never removed because nobody holds
    /// it (one whose engine stopped is resumed; a reboot discards the pulls
    /// at the start of the next engine: `Staging::forget_earlier_boots`).
    async fn collect_lazy_staging(&self, report: &mut GcReport) -> GcResult<()> {
        let area = self.staging();
        if !area.exists() {
            return Ok(());
        }
        for entry in area.pulls() {
            let committed = self
                .db
                .get_image_by_digest(&entry.pull.manifest_digest)
                .await
                .is_ok();
            let cancelled = entry.state.state == PullState::Cancelled;
            if entry.completer_alive || !(committed || cancelled) {
                continue;
            }
            if !self
                .db
                .containers_using_image(&entry.pull.id)
                .await?
                .is_empty()
            {
                continue;
            }
            debug!("Removing the staging of the pull {}", entry.pull.id);
            match area.remove_pull(&entry.pull.id) {
                Ok(()) => report.staging_removed += 1,
                Err(e) => report.errors.push(format!(
                    "cannot remove the staging of the pull {}: {e}",
                    entry.pull.id
                )),
            }
        }
        // (one a process fetches into is left for the next collection)
        for key in area.unnamed_layers() {
            match area.remove_layer_unless_leased(&key) {
                Ok(true) => {
                    report.staging_removed += 1;
                    report.staged_layers.push(key);
                }
                Ok(false) => {}
                Err(e) => report
                    .errors
                    .push(format!("cannot remove the staged layer {key}: {e}")),
            }
        }
        // what a publish of a pull that died left
        if let Ok(entries) =
            std::fs::read_dir(area.root().join(velarx_content::pull::staged::PULLS))
        {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().starts_with(".new-") {
                    let path = e.path();
                    let shown = path.display().to_string();
                    match crate::off_thread(move || velarx_base::tree::remove_dir_all(path)).await {
                        Ok(()) => report.staging_removed += 1,
                        Err(e) => report
                            .errors
                            .push(format!("cannot remove the leftover {shown}: {e}")),
                    }
                }
            }
        }
        Ok(())
    }

    /// The layers of `layers` that nothing uses, a batch at a time
    /// ([`velarx_graph::unused::unused_batches`]): a layer whose image a
    /// mount or a FUSE server holds stays (and so do its files, which the
    /// rows of the layer name), and the others are held until the caller
    /// drops their batch.  Not being able to tell is an error: nothing more
    /// is removed on a guess.
    fn unused_batches(
        &self,
        layers: Vec<(String, i64)>,
    ) -> impl Iterator<Item = GcResult<velarx_graph::unused::UnusedBatch<(String, i64)>>> + '_ {
        velarx_graph::unused::unused_batches(self.storage.as_ref(), layers, |(d, _)| {
            velarx_types::LayerKey::parse(d)
        })
        .map(|batch| {
            let batch = batch?;
            for (d, _) in &batch.in_use {
                debug!("The layer {d} is in use: it stays");
            }
            Ok(batch)
        })
    }

    /// Remove the layers no image uses and no pull pins.  A dry run removes
    /// nothing and returns the layers it would remove, so that the files only
    /// they have are counted as the collection frees them.
    async fn collect_unreferenced_layers(
        &self,
        options: &GcOptions,
        report: &mut GcReport,
    ) -> GcResult<HashSet<String>> {
        let mut would_go = HashSet::new();
        debug!("Collecting unreferenced layers");
        let unreferenced = self.free_layers().await?;
        // (a layer a mount or a server uses stays; the others are held until
        // their rows are gone, so many at a time)
        for batch in self.unused_batches(unreferenced) {
            let mut held = batch?;
            let batch = std::mem::take(&mut held.unused);
            if options.dry_run {
                for (digest, size) in &batch {
                    report.layers_removed += 1;
                    report.add_layer_size(*size);
                    would_go.insert(digest.clone());
                }
                continue;
            }
            if batch.is_empty() {
                continue;
            }
            let layers = batch.clone();
            let removed = self
                .db
                .conn()
                .call(move |conn| {
                    // (the sweep that follows unlinks their files)
                    durably(conn, |conn| {
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let mut forgotten = HashSet::new();
                        for (d, _) in &layers {
                            if forget_layer(&tx, d)? {
                                forgotten.insert(d.clone());
                            }
                        }
                        tx.commit()?;
                        Ok(forgotten)
                    })
                })
                .await;
            let forgotten = match removed {
                Ok(forgotten) => forgotten,
                Err(e) => {
                    warn!("Failed to remove {} layers: {}", batch.len(), e);
                    report
                        .errors
                        .push(format!("Failed to remove {} layers: {}", batch.len(), e));
                    continue;
                }
            };
            for (digest, size) in batch.iter().filter(|(d, _)| forgotten.contains(d)) {
                velarx_lock_core::traced!(did_store(velarx_lock_core::store::Op::RemoveLayer));
                debug!("Removed unreferenced layer: {}", digest);
                report.layers_removed += 1;
                report.add_layer_size(*size);
            }
        }
        Ok(would_go)
    }

    /// The files the layers reference, and those the pulls in progress
    /// keep ([`Self::kept_files`]).
    /// (without those of the layers `leaving`, which a dry run did not
    /// remove)
    async fn referenced_files(&self, leaving: &HashSet<String>) -> GcResult<HashSet<String>> {
        let leaving = leaving.clone();
        let mut digests = self
            .db
            .conn()
            .call(move |conn| {
                let mut stmt = conn.prepare("SELECT layer_id, file_digest FROM file_refs")?;
                let mut digests = HashSet::new();
                for row in stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })? {
                    let (layer, file) = row?;
                    if !leaving.contains(&layer) {
                        digests.insert(file);
                    }
                }
                Ok(digests)
            })
            .await?;
        digests.extend(self.kept_files()?);
        Ok(digests)
    }

    /// The files the store has rows for, with their sizes.
    async fn file_rows(&self) -> GcResult<Vec<(String, i64)>> {
        Ok(self
            .db
            .conn()
            .call(|conn| {
                let mut stmt = conn.prepare("SELECT digest, size FROM files")?;
                let rows = stmt
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?)
    }

    /// Remove the files no layer references, their rows and their chunk
    /// locations, then the files on disk the database does not know.
    async fn collect_unreferenced_files(
        &self,
        options: &GcOptions,
        report: &mut GcReport,
        leaving: &HashSet<String>,
    ) -> GcResult<()> {
        debug!("Collecting unreferenced files");
        let mut live = self.referenced_files(leaving).await?;
        // (a dry run counts what the collection would remove by what the
        // scan finds)
        if !options.dry_run {
            let unreferenced: Vec<String> = self
                .file_rows()
                .await?
                .into_iter()
                .map(|(d, _)| d)
                .filter(|d| !live.contains(d))
                .collect();
            self.forget_unused_files(unreferenced, report).await?;
            // the objects with no row (a pull that died after the commit):
            // a file whose row stays is kept
            live.extend(self.file_rows().await?.into_iter().map(|(d, _)| d));
        }
        let (storage, dry_run) = (self.storage.clone(), options.dry_run);
        match crate::off_thread(move || Ok(storage.sweep(&live, dry_run))).await? {
            Ok(swept) => {
                report.files_removed += swept.files as usize;
                report.add_freed(swept.bytes_freed);
                report.errors.extend(swept.errors);
            }
            Err(e) => report.errors.push(e.to_string()),
        }
        Ok(())
    }

    /// Remove the images of the layers the store does not have any more,
    /// the startup profiles of the images it does not have, the files of
    /// the layers no row names, and what an interrupted pull left.
    async fn collect_storage(&self, report: &mut GcReport) -> GcResult<()> {
        let layers = self.db.layer_digests().await?;
        let named = layers
            .iter()
            .map(velarx_types::LayerKey::file_stem)
            .collect();
        report.add_freed(velarx_db::layer_files::sweep(&self.root, &named)?);
        let pulls = self.staging().pulls().into_iter().map(|p| p.pull.id);
        let image_records = self.db.list_images().await?;
        let images = image_records.into_iter().map(|i| i.id);
        let keep = Keep {
            layers,
            images: images.collect(),
            pulls: pulls.collect(),
        };
        let out = self
            .storage
            .collect(&keep)
            .map_err(|e| GcError::Io(e.into_io()))?;
        report.add_freed(out.bytes_freed);
        report.errors.extend(out.errors);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::watching::Watching;
    use crate::storage_driver::{ComposefsDriver, StorageDriver};
    use velarx_storage::FileStore;

    /// A container is made in two steps that the engine keeps together, the
    /// root that the driver makes and the row of the database, under the
    /// shared lock of the store.  A collection that comes in between waits
    /// for the lock (or is skipped, if it does not wait): the driver is never
    /// told, between the two steps, that the container does not exist, and
    /// when it is told, the container is among those to keep.
    #[tokio::test]
    async fn a_collection_never_runs_between_the_root_and_the_row_of_a_container() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db")).await.unwrap();
        let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
        let staging = dir.path().join("staging");
        let inner: Arc<dyn StorageDriver> = Arc::new(ComposefsDriver::new(
            db.clone(),
            store.clone(),
            staging.clone(),
            velarx_storage::VerityMode::Off,
            crate::storage_driver::composefs::options_for_tests(&staging),
        ));
        let caps = inner.capabilities().clone();
        let watching = Arc::new(Watching::new(inner, caps));
        let gc = GcService::of_store(watching.clone(), db.clone(), dir.path(), &staging);
        let told = || watching.collected.lock().unwrap().clone();

        // the create: its shared lock, held from the first call to the driver
        // until the row is recorded
        let create = StorageLock::shared(&StorageLock::path_of_staging(&staging))
            .await
            .unwrap();
        let skipped = gc
            .collect(GcOptions {
                wait: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(skipped.skipped, "a collection does not run under a create");
        assert!(told().is_empty(), "the driver was told nothing");
        // one that waits is still waiting when the create ends
        let waiting = {
            let (db, staging, watching) = (db.clone(), staging.clone(), watching.clone());
            let root = dir.path().to_path_buf();
            tokio::spawn(async move {
                GcService::of_store(watching, db, &root, &staging)
                    .collect(GcOptions::default())
                    .await
            })
        };
        // (asleep in the lock: a task that never ran would prove nothing)
        let lock = StorageLock::path_of_staging(&staging);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !velarx_base::testing::lock_has_waiter(&lock) {
            assert!(std::time::Instant::now() < until, "it never waited");
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert!(!waiting.is_finished(), "it waits for the create");
        assert!(told().is_empty());

        // the row is recorded, then the lock goes
        let image = velarx_db::ImageRecord {
            id: "img".into(),
            manifest_digest: velarx_types::digest::Digest::empty(
                velarx_types::digest::Algorithm::Sha256,
            ),
            config_digest: velarx_types::digest::Digest::empty(
                velarx_types::digest::Algorithm::Sha256,
            ),
            created_at: String::new(),
            ..Default::default()
        };
        db.insert_image(&image).await.unwrap();
        drop(create);
        waiting.await.unwrap().unwrap();
        let told = told();
        assert_eq!(told.len(), 1, "told once, after the create");
    }

    /// The rows of the layers an `rmi` releases do not stay in the file as
    /// free pages, and their files (the table of contents) go with them.
    #[tokio::test]
    async fn releasing_layers_removes_their_rows_and_their_files() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db")).await.unwrap();
        let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
        let staging = dir.path().join("staging");
        let driver: Arc<dyn StorageDriver> = Arc::new(ComposefsDriver::new(
            db.clone(),
            store.clone(),
            staging.clone(),
            velarx_storage::VerityMode::Off,
            crate::storage_driver::composefs::options_for_tests(&staging),
        ));
        let gc = GcService::of_store(driver, db.clone(), dir.path(), &staging);
        let digest: velarx_types::digest::Digest =
            format!("sha256:{}", "ab".repeat(32)).parse().unwrap();
        let key = velarx_types::LayerKey::Whole(digest);
        // (a table of contents of a big layer: a file of its directory)
        db.insert_layer_with_toc(
            dir.path(),
            &velarx_db::LayerRecord {
                stream_size: Some(0),
                inline: 0,
                key,
                blob: Some(digest),
                diff_id: Some(digest),
                other_diff_id: None,
                size: 1,
                status: velarx_db::LayerStatus::Ready,
                created_at: String::new(),
                registry_ref: None,
                erofs: None,
                owners: None,
            },
            &vec![7u8; 1 << 20],
        )
        .await
        .unwrap();
        let files = velarx_db::layer_files::layer_dir(dir.path(), &key);
        assert!(files.is_dir());
        let report = gc.release_unused_layers().await.unwrap();
        assert_eq!(report.layers_removed, 1);
        assert!(!files.exists(), "the files of the layer stay");
        let free: i64 = db
            .conn()
            .call(|conn| Ok(conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(free, 0, "free pages stay in the file");
    }

    /// A layer the collector chose is forgotten only if nothing names it
    /// when it is deleted: one an image or a container took since is kept,
    /// and a delete that skips the check is refused by the key of the
    /// image's layers (no image is left with a hole in its layers).
    #[tokio::test]
    async fn a_layer_named_since_the_verdict_is_kept() {
        let db = Database::open_in_memory().await.unwrap();
        let key = format!("sha256:{}", "ab".repeat(32));
        let k = key.clone();
        db.conn()
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO layers (id, blob, size, created_at, stream_size)
                         VALUES (?1, ?1, 1, '', 0)",
                    [&k],
                )?;
                conn.execute(
                    "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at)
                         VALUES ('img', 'm', 'c', '{}', '{}', '')",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO image_layers (image_id, layer_id, layer_index) VALUES ('img', ?1, 0)",
                    [&k],
                )?;
                conn.execute(
                    "INSERT INTO containers (id, image_id, config, created_at)
                         VALUES ('c', 'img', '{}', '')",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO container_layers (container_id, layer_id) VALUES ('c', ?1)",
                    [&k],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let k = key.clone();
        let (by_image, unchecked, by_container, unused) = db
            .conn()
            .call(move |conn| {
                let by_image = forget_layer(conn, &k)?;
                let unchecked = conn
                    .execute("DELETE FROM layers WHERE id = ?1", [&k])
                    .map_err(|e| e.sqlite_error_code());
                conn.execute("DELETE FROM images WHERE id = 'img'", [])?;
                let by_container = forget_layer(conn, &k)?;
                conn.execute("DELETE FROM containers WHERE id = 'c'", [])?;
                let unused = forget_layer(conn, &k)?;
                Ok((by_image, unchecked, by_container, unused))
            })
            .await
            .unwrap();
        assert!(!by_image && !by_container && unused);
        assert_eq!(
            unchecked,
            Err(Some(rusqlite::ErrorCode::ConstraintViolation))
        );
    }

    /// The rows of the layers a collection forgets are synced to the log
    /// before the sweep unlinks their files: a power loss would bring the
    /// rows back with the files gone.  (a trigger records the setting of
    /// the connection while the rows are deleted)
    #[tokio::test]
    async fn the_rows_of_unreferenced_layers_are_forgotten_durably() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db")).await.unwrap();
        let staging = dir.path().join("staging");
        let driver: Arc<dyn StorageDriver> = Arc::new(ComposefsDriver::new(
            db.clone(),
            Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap()),
            staging.clone(),
            velarx_storage::VerityMode::Off,
            crate::storage_driver::composefs::options_for_tests(&staging),
        ));
        let gc = GcService::of_store(driver, db.clone(), dir.path(), &staging);
        let digest: velarx_types::digest::Digest =
            format!("sha256:{}", "cd".repeat(32)).parse().unwrap();
        db.insert_layer_with_toc(
            dir.path(),
            &velarx_db::LayerRecord {
                stream_size: Some(0),
                inline: 0,
                key: velarx_types::LayerKey::Whole(digest),
                blob: Some(digest),
                diff_id: Some(digest),
                other_diff_id: None,
                size: 1,
                status: velarx_db::LayerStatus::Ready,
                created_at: String::new(),
                registry_ref: None,
                erofs: None,
                owners: None,
            },
            &[7u8; 16],
        )
        .await
        .unwrap();
        db.conn()
            .call(|conn| {
                conn.execute_batch(
                    "CREATE TEMP TABLE probe (synchronous INTEGER);
                     CREATE TEMP TRIGGER probe_delete AFTER DELETE ON main.layers
                     BEGIN INSERT INTO probe SELECT synchronous FROM pragma_synchronous; END;",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let mut report = GcReport::default();
        gc.collect_unreferenced_layers(&GcOptions::default(), &mut report)
            .await
            .unwrap();
        assert_eq!(report.layers_removed, 1);
        let seen: Vec<i64> = db
            .conn()
            .call(|conn| {
                let mut stmt = conn.prepare("SELECT synchronous FROM probe")?;
                let rows = stmt
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                Ok(rows)
            })
            .await
            .unwrap();
        // 2 is FULL
        assert_eq!(seen, [2], "the rows were deleted without syncing the log");
    }

    /// A collection removes the directories of the layers no row names (a
    /// pull that wrote its files and did not commit) and the temporary file
    /// of a writer that died, and leaves the files a row names; so does the
    /// sweep of a store nobody holds, which a busy store leaves alone.
    #[tokio::test]
    async fn a_collection_removes_the_layer_files_no_row_names() {
        use velarx_db::layer_files::{self, TOC};
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db")).await.unwrap();
        let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
        let staging = dir.path().join("staging");
        let driver: Arc<dyn StorageDriver> = Arc::new(ComposefsDriver::new(
            db.clone(),
            store.clone(),
            staging.clone(),
            velarx_storage::VerityMode::Off,
            crate::storage_driver::composefs::options_for_tests(&staging),
        ));
        let image = crate::services::ImageService::new(
            db.clone(),
            crate::storage_driver::Pool::at(dir.path()),
            staging.clone(),
            velarx_storage::VerityMode::Off,
        )
        .unwrap();
        let gc = GcService::of_store(driver, db.clone(), dir.path(), &staging);
        let layer = |n: u8| {
            let d: velarx_types::digest::Digest =
                format!("sha256:{}", format!("{n:02x}").repeat(32))
                    .parse()
                    .unwrap();
            velarx_types::LayerKey::Whole(d)
        };
        let (named, orphan) = (layer(1), layer(2));
        let record = |key: velarx_types::LayerKey| velarx_db::LayerRecord {
            stream_size: Some(0),
            inline: 0,
            key,
            blob: Some(*key.digest()),
            diff_id: Some(*key.digest()),
            other_diff_id: None,
            size: 1,
            status: velarx_db::LayerStatus::Ready,
            created_at: String::new(),
            registry_ref: None,
            erofs: None,
            owners: None,
        };
        db.insert_layer_with_toc(dir.path(), &record(named), b"table")
            .await
            .unwrap();
        let table = velarx_types::digest::Digest::of(named.digest().alg(), b"table");
        layer_files::write(dir.path(), &orphan, TOC, b"table").unwrap();
        // (what another store has, a read-only one, is not this store's)
        let other = tempfile::tempdir().unwrap();
        layer_files::write(other.path(), &orphan, TOC, b"table").unwrap();
        let temporary = layer_files::layers_dir(dir.path()).join(".tmpdead");
        std::fs::write(&temporary, b"half").unwrap();
        // a store that a pull holds is left alone
        let busy = StorageLock::shared(&StorageLock::path_of_staging(&staging))
            .await
            .unwrap();
        image.sweep_layer_files().await;
        assert!(layer_files::layer_dir(dir.path(), &orphan).exists());
        drop(busy);
        image.sweep_layer_files().await;
        assert!(layer_files::file(dir.path(), &named, TOC, &table).is_file());
        assert!(!layer_files::layer_dir(dir.path(), &orphan).exists());
        assert!(!temporary.exists());
        // and the collection does the same
        layer_files::write(dir.path(), &orphan, TOC, b"table").unwrap();
        let report = gc.collect(GcOptions::default()).await.unwrap();
        assert!(report.bytes_freed >= 5, "{report:?}");
        assert!(!layer_files::layer_dir(dir.path(), &orphan).exists());
        // (no image uses the layer: it goes with its row)
        assert!(!layer_files::layer_dir(dir.path(), &named).exists());
        assert!(layer_files::layer_dir(other.path(), &orphan).exists());
    }
}

/// What the report says it freed: each object once, by what it took, and the
/// layers by their size as the images count it.
#[cfg(test)]
mod layer_tests {
    use super::*;
    use crate::storage_driver::ComposefsDriver;
    use velarx_fuse::composefs as cfs;
    use velarx_graph::forward_storage_driver;
    use velarx_storage::FileStore;

    struct Fixture {
        _dir: tempfile::TempDir,
        db: velarx_db::Database,
        store: Arc<FileStore>,
        gc: GcService,
        key: velarx_db::LayerKey,
    }

    /// A store with the layer `key` that no image uses: its row, its object
    /// and its image.
    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let db = velarx_db::Database::open(dir.path().join("db"))
            .await
            .unwrap();
        let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
        let staging = dir.path().join("staging");
        let driver = Arc::new(ComposefsDriver::new(
            db.clone(),
            store.clone(),
            staging.clone(),
            velarx_storage::VerityMode::Off,
            crate::storage_driver::composefs::options_for_tests(&staging),
        ));
        let gc = GcService::of_store(driver, db.clone(), dir.path(), &staging);
        let key = velarx_db::LayerKey::Toc(format!("sha256:{}", "ab".repeat(32)).parse().unwrap());
        let file = format!("sha256-12:{}", "cd".repeat(32));
        let toc = serde_json::json!({"version": 1, "entries": [
            {"name": "f", "type": "reg", "size": 4, "fsverity": file}
        ]});
        db.insert_layer_with_toc(
            dir.path(),
            &velarx_db::LayerRecord {
                stream_size: Some(0),
                inline: 0,
                key,
                blob: Some(format!("sha256:{}", "ef".repeat(32)).parse().unwrap()),
                diff_id: None,
                other_diff_id: None,
                size: 1,
                status: velarx_db::LayerStatus::Ready,
                created_at: String::new(),
                registry_ref: None,
                erofs: Some("sha256:ee".into()),
                owners: None,
            },
            &zstd::encode_all(toc.to_string().as_bytes(), 3).unwrap(),
        )
        .await
        .unwrap();
        let f = Fixture {
            _dir: dir,
            db,
            store,
            gc,
            key,
        };
        for p in [f.object(), f.image()] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"data").unwrap();
        }
        f
    }

    impl Fixture {
        fn object(&self) -> std::path::PathBuf {
            self.store
                .local_path(&format!("fsverity-sha256-12:{}", "cd".repeat(32)))
                .unwrap()
        }

        fn image(&self) -> std::path::PathBuf {
            cfs::layer_image_path(self.store.root(), &self.key.file_stem())
        }
    }

    /// The staged layers a collection removes are reported: the engine that
    /// runs it tells the fetchers of its pulls to forget them.
    #[tokio::test]
    async fn a_collection_reports_the_staged_layers_it_removes() {
        use velarx_content::pull::staged::{NewLayer, StagedLayerMeta};
        let f = fixture().await;
        let key =
            velarx_types::LayerKey::Toc(format!("sha256:{}", "12".repeat(32)).parse().unwrap());
        let area = f.gc.staging();
        area.publish_layer(&NewLayer {
            meta: StagedLayerMeta {
                key: key.to_string(),
                blob: format!("sha256:{}", "34".repeat(32)),
                size: 1,
                registry_ref: None,
                reach: Default::default(),
                erofs: "sha256:ee".into(),
                owners: String::new(),
                inline: 0,
                inlined: Vec::new(),
                created_at: String::new(),
            },
            tarsplit: b"",
            toc_z: b"",
        })
        .unwrap();
        assert_eq!(area.unnamed_layers(), [key]);
        let report = f.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(report.staged_layers, [key]);
        assert!(area.unnamed_layers().is_empty());
    }

    /// A layer no row uses whose image a mount or a server holds open stays,
    /// with its row and its image, in the release after an `rmi` and in a
    /// collection (its dry run too); once nothing holds it, it goes.
    /// (in a process of its own: the lock is the open file's, which a
    /// process that another test forks shares until it runs its program,
    /// and would hold beyond the drop here)
    #[test]
    fn a_layer_whose_image_is_held_is_not_collected() {
        velarx_base::testing::in_child(|| {
            block_on(async {
                let f = fixture().await;
                let held = cfs::open_layer_image(&f.image()).unwrap();
                let dry = GcOptions {
                    dry_run: true,
                    ..Default::default()
                };
                assert_eq!(f.gc.collect(dry.clone()).await.unwrap().layers_removed, 0);
                let report = f.gc.release_unused_layers().await.unwrap();
                assert_eq!(report.layers_removed, 0);
                let report = f.gc.collect(GcOptions::default()).await.unwrap();
                assert_eq!(report.layers_removed, 0);
                assert!(report.errors.is_empty(), "{:?}", report.errors);
                assert_eq!(f.db.layer_digests().await.unwrap(), [f.key]);
                assert!(f.image().exists(), "the image stays");
                drop(held);
                assert_eq!(f.gc.collect(dry).await.unwrap().layers_removed, 1);
                let report = f.gc.collect(GcOptions::default()).await.unwrap();
                assert_eq!(report.layers_removed, 1);
                assert!(f.db.layer_digests().await.unwrap().is_empty());
                assert!(!f.image().exists());
            });
        });
    }

    /// The question is never answered by a guess: an image that cannot be
    /// opened for the lock (a link that loops, where it should be) is an
    /// error, and the collection removes nothing.
    #[tokio::test]
    async fn a_layer_that_cannot_be_asked_is_not_collected() {
        let f = fixture().await;
        std::fs::remove_file(f.image()).unwrap();
        std::os::unix::fs::symlink(f.image(), f.image()).unwrap();
        let e = f.gc.release_unused_layers().await.unwrap_err();
        assert!(matches!(e, GcError::Driver(_)), "{e}");
        let e = f.gc.collect(GcOptions::default()).await.unwrap_err();
        assert!(matches!(e, GcError::Driver(_)), "{e}");
        assert_eq!(f.db.layer_digests().await.unwrap(), [f.key]);
        assert!(f.object().exists());
    }

    /// A driver that tells how many layers it was asked to lock at most at
    /// once (a descriptor each, held until they are removed).
    struct Counting {
        inner: Arc<dyn StorageDriver>,
        most: std::sync::atomic::AtomicUsize,
    }

    forward_storage_driver! {
        impl LayerStore for Counting {
            inner: inner;
            forward: [name graph_name capabilities status put sync holds_object has_layers repair remake_staged verify_staged commit_staged open_object collect remove_image image_files image_view leftovers check usage open_file open_additional holds profile check_files enable_verity staged_images measure_layers probe_verity mountable remove_files sweep destroy];
            fn lock_unused_layers(
                &self,
                layers: &[velarx_types::LayerKey],
            ) -> velarx_graph::DriverResult<velarx_graph::UnusedLayers> {
                self.most
                    .fetch_max(layers.len(), std::sync::atomic::Ordering::Relaxed);
                self.inner.lock_unused_layers(layers)
            }
        }
    }

    forward_storage_driver! {
        impl ContainerRoots for Counting {
            inner: inner;
            forward: [graph_data image_volume_create roots writable_create writable_paths writable_root writable_size writable_remove writable_exists];
        }
    }

    /// More unused layers than a shell allows open files are collected (and
    /// counted by a dry run), with at most [`LOCK_BATCH`] images held at once: the
    /// number of layers is never a reason to remove nothing.
    #[tokio::test]
    async fn many_layers_are_collected_with_a_few_held_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let db = velarx_db::Database::open(dir.path().join("db"))
            .await
            .unwrap();
        let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
        let staging = dir.path().join("staging");
        let counting = Arc::new(Counting {
            inner: Arc::new(ComposefsDriver::new(
                db.clone(),
                store.clone(),
                staging.clone(),
                velarx_storage::VerityMode::Off,
                crate::storage_driver::composefs::options_for_tests(&staging),
            )),
            most: Default::default(),
        });
        let gc = GcService::of_store(counting.clone(), db.clone(), dir.path(), &staging);
        let n = 1100;
        // (the release after an `rmi` first, then a collection)
        for round in 0..2 {
            for i in 0..n {
                add_layer(&db, &store, i).await;
            }
            let dry = GcOptions {
                dry_run: true,
                ..Default::default()
            };
            assert_eq!(gc.collect(dry).await.unwrap().layers_removed, n);
            let report = if round == 0 {
                gc.release_unused_layers().await.unwrap()
            } else {
                gc.collect(GcOptions::default()).await.unwrap()
            };
            assert_eq!(report.layers_removed, n);
            assert!(db.layer_digests().await.unwrap().is_empty());
        }
        let most = counting.most.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            most > 0 && most <= velarx_graph::unused::LOCK_BATCH,
            "{most}"
        );
    }

    /// The layer number `i`, ready, with its image in the store.
    async fn add_layer(db: &velarx_db::Database, store: &FileStore, i: usize) {
        let key = velarx_db::LayerKey::Toc(format!("sha256:{i:064x}").parse().unwrap());
        db.insert_layer(&velarx_db::LayerRecord {
            stream_size: Some(0),
            inline: 0,
            key,
            blob: Some(format!("sha256:{}", "ef".repeat(32)).parse().unwrap()),
            diff_id: None,
            other_diff_id: None,
            size: 1,
            status: velarx_db::LayerStatus::Ready,
            created_at: String::new(),
            registry_ref: None,
            erofs: None,
            owners: None,
        })
        .await
        .unwrap();
        let image = cfs::layer_image_path(store.root(), &key.file_stem());
        std::fs::create_dir_all(image.parent().unwrap()).unwrap();
        std::fs::write(image, b"image").unwrap();
    }

    /// More layers than the soft limit of open files, that a test runs
    /// under: `body` runs in a runtime of its own in a child process whose
    /// limit is [`FEW`] descriptors, which a collection that held the lock of
    /// every layer at once would exceed.
    const FEW: u64 = 400;
    const MANY: usize = 1100;

    fn with_few_descriptors(body: impl std::future::Future<Output = ()>) {
        let now = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        rustix::process::setrlimit(
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(FEW),
                maximum: now.maximum,
            },
        )
        .unwrap();
        block_on(body);
    }

    /// `body` in a runtime of its own (a test in a child process).
    fn block_on(body: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(body);
    }

    /// The release after an `rmi` and the collection of more unused layers
    /// than the process may open files go in turns, and remove them all.
    #[test]
    fn collecting_more_layers_than_the_open_file_limit_goes_in_turns() {
        velarx_base::testing::in_child(|| {
            with_few_descriptors(async {
                let dir = tempfile::tempdir().unwrap();
                let db = velarx_db::Database::open(dir.path().join("db"))
                    .await
                    .unwrap();
                let store =
                    Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
                let staging = dir.path().join("staging");
                let driver = Arc::new(ComposefsDriver::new(
                    db.clone(),
                    store.clone(),
                    staging.clone(),
                    velarx_storage::VerityMode::Off,
                    crate::storage_driver::composefs::options_for_tests(&staging),
                ));
                let gc = GcService::of_store(driver, db.clone(), dir.path(), &staging);
                for round in 0..2 {
                    for i in 0..MANY {
                        add_layer(&db, &store, i).await;
                    }
                    let report = if round == 0 {
                        gc.release_unused_layers().await.unwrap()
                    } else {
                        gc.collect(GcOptions::default()).await.unwrap()
                    };
                    assert_eq!(report.layers_removed, MANY, "{:?}", report.errors);
                    assert!(db.layer_digests().await.unwrap().is_empty());
                }
            });
        });
    }
}

#[cfg(test)]
mod freed_tests {
    use super::*;
    use crate::storage_driver::ComposefsDriver;
    use velarx_fuse::composefs as cfs;
    use velarx_storage::FileStore;

    struct Store {
        _dir: tempfile::TempDir,
        db: velarx_db::Database,
        files: Arc<FileStore>,
        staging: PathBuf,
        gc: GcService,
    }

    async fn store() -> Store {
        let dir = tempfile::tempdir().unwrap();
        let db = velarx_db::Database::open(dir.path().join("db"))
            .await
            .unwrap();
        let files = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
        let staging = dir.path().join("staging");
        let driver: Arc<dyn StorageDriver> = Arc::new(ComposefsDriver::new(
            db.clone(),
            files.clone(),
            staging.clone(),
            velarx_storage::VerityMode::Off,
            crate::storage_driver::composefs::options_for_tests(&staging),
        ));
        let gc = GcService::of_store(driver, db.clone(), dir.path(), &staging);
        Store {
            _dir: dir,
            db,
            files,
            staging,
            gc,
        }
    }

    fn name(n: u8) -> String {
        format!("fsverity-sha256-12:{}", format!("{n:02x}").repeat(32))
    }

    impl Store {
        /// The layer `n` with the files of `files` (number, bytes): their
        /// objects, rows and references; `stream` is its size as an image
        /// counts it, and the row says it has one byte of blob.  Its image
        /// is `image` bytes when it has one.
        async fn layer(
            &self,
            n: u8,
            stream: i64,
            files: &[(u8, usize)],
            image: usize,
        ) -> velarx_db::LayerKey {
            let key = velarx_db::LayerKey::Toc(
                format!("sha256:{}", format!("{n:02x}").repeat(32))
                    .parse()
                    .unwrap(),
            );
            self.db
                .insert_layer(&velarx_db::LayerRecord {
                    stream_size: Some(stream),
                    inline: 0,
                    key,
                    blob: Some(format!("sha256:{}", "ef".repeat(32)).parse().unwrap()),
                    diff_id: None,
                    other_diff_id: None,
                    size: 1,
                    status: velarx_db::LayerStatus::Ready,
                    created_at: String::new(),
                    registry_ref: None,
                    erofs: None,
                    owners: None,
                })
                .await
                .unwrap();
            for (f, bytes) in files {
                let digest = name(*f);
                let path = self.files.local_path(&digest).unwrap();
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, vec![7u8; *bytes]).unwrap();
                let (key, digest, bytes) = (key, digest, *bytes as i64);
                self.db
                    .conn()
                    .call(move |c| {
                        c.execute(
                            "INSERT OR IGNORE INTO files (digest, size, created_at) VALUES (?1, ?2, '')",
                            rusqlite::params![digest, bytes],
                        )?;
                        c.execute(
                            "INSERT INTO file_refs (layer_id, file_digest) VALUES (?1, ?2)",
                            rusqlite::params![key, digest],
                        )?;
                        Ok(())
                    })
                    .await
                    .unwrap();
            }
            if image > 0 {
                let path = cfs::layer_image_path(self.files.root(), &key.file_stem());
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, vec![1u8; image]).unwrap();
            }
            key
        }
    }

    /// A layer with N bytes of files is N bytes once: not N and the size of
    /// the layer (whatever its row says) on top, and the layer's size, as the
    /// images count it, is a number of its own.
    #[tokio::test]
    async fn a_layer_with_files_frees_their_bytes_once() {
        let s = store().await;
        s.layer(1, 5000, &[(1, 100), (2, 300)], 0).await;
        let dry =
            s.gc.collect(GcOptions {
                dry_run: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!((dry.bytes_freed, dry.layers_size), (400, 5000));
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(report.bytes_freed, 400, "{report:?}");
        assert_eq!(
            (
                report.layers_removed,
                report.files_removed,
                report.layers_size
            ),
            (1, 2, 5000)
        );
        assert!(!s.files.contains(&name(1)));
        let again = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!((again.bytes_freed, again.layers_size), (0, 0));
    }

    /// A collection that removes a layer removes its composefs image with it
    /// and counts it, as the release after an image removal does: not the
    /// next collection.
    #[tokio::test]
    async fn a_collection_frees_the_image_of_a_layer_it_removes() {
        let s = store().await;
        let key = s.layer(1, 50, &[(1, 100)], 9).await;
        let image = cfs::layer_image_path(s.files.root(), &key.file_stem());
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(report.bytes_freed, 100 + 9, "{report:?}");
        assert!(!image.exists());
        let again = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(again.bytes_freed, 0, "{again:?}");
    }

    /// A layer a pull in flight pins survives a collection and the release
    /// after an image removal, whatever the rows say (no image names it, no
    /// container keeps it): `layer_verdict` is asked with what the live holds
    /// pin.  Once the pull lets go it is removed.
    #[tokio::test]
    async fn a_layer_a_pull_pins_survives_a_collection() {
        let s = store().await;
        let pinned = s.layer(1, 50, &[(1, 100)], 0).await;
        s.layer(2, 60, &[(2, 100)], 0).await;
        std::fs::create_dir_all(&s.staging).unwrap();
        let held = holds::Hold::create(&s.staging, "pull-0000cafe").unwrap();
        held.pin(holds::LAYER, [pinned.to_string()]).unwrap();
        let report = s.gc.release_unused_layers().await.unwrap();
        assert_eq!(report.layers_removed, 1, "{report:?}");
        assert!(s.db.get_layer(&pinned).await.is_ok());
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(report.layers_removed, 0, "{report:?}");
        assert!(s.db.get_layer(&pinned).await.is_ok());
        drop(held);
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(report.layers_removed, 1, "{report:?}");
        assert!(s.db.get_layer(&pinned).await.is_err());
    }

    /// A dry run counts what the collection then frees: an object no row
    /// names (what a pull that died left) too, and nothing of the files a
    /// pull in progress pins, which the collection keeps.
    #[tokio::test]
    async fn a_dry_run_counts_what_the_collection_frees() {
        let s = store().await;
        s.layer(1, 50, &[(1, 100)], 0).await;
        let orphan = s.files.local_path(&name(9)).unwrap();
        std::fs::create_dir_all(orphan.parent().unwrap()).unwrap();
        std::fs::write(&orphan, [3u8; 70]).unwrap();
        let dry = GcOptions {
            dry_run: true,
            ..Default::default()
        };

        std::fs::create_dir_all(&s.staging).unwrap();
        let held = holds::Hold::create(&s.staging, "pull-0000cafe").unwrap();
        held.pin(holds::FILE, [name(1)]).unwrap();
        let pulling = s.gc.collect(dry.clone()).await.unwrap();
        assert_eq!(pulling.bytes_freed, 70, "{pulling:?}");
        assert!(orphan.exists());
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(
            (report.files_removed, report.bytes_freed),
            (pulling.files_removed, pulling.bytes_freed),
            "{report:?}"
        );
        assert!(s.files.contains(&name(1)) && !orphan.exists());
        drop(held);

        let predicted = s.gc.collect(dry).await.unwrap();
        assert_eq!(predicted.bytes_freed, 100, "{predicted:?}");
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(
            (report.files_removed, report.bytes_freed),
            (predicted.files_removed, predicted.bytes_freed),
            "{report:?}"
        );
    }

    /// While pulls run, the release after an image removal and a collection
    /// free the files no layer references but those a live pull pins (it
    /// counts on them before a layer names them), whichever of the pulls
    /// pins them; the pins of a pull that died (its hold nobody holds) keep
    /// nothing.  Once the pulls are over, what they pinned goes too.
    #[tokio::test]
    async fn only_the_files_live_pulls_pin_stay_while_they_run() {
        let s = store().await;
        s.layer(1, 10, &[(1, 100), (2, 30)], 0).await;
        s.layer(2, 10, &[(3, 50), (4, 7)], 0).await;
        std::fs::create_dir_all(&s.staging).unwrap();
        let one = holds::Hold::create(&s.staging, "pull-0001").unwrap();
        one.pin(holds::FILE, [name(1)]).unwrap();
        let two = holds::Hold::create(&s.staging, "pull-0002").unwrap();
        two.pin(holds::FILE, [name(3)]).unwrap();
        let dead = s.staging.join("pull-0dead");
        std::fs::create_dir_all(&dead).unwrap();
        std::fs::write(dead.join(holds::PINS), format!("file {}\n", name(2))).unwrap();

        let report = s.gc.release_unused_layers().await.unwrap();
        assert_eq!(
            (
                report.layers_removed,
                report.files_removed,
                report.bytes_freed
            ),
            (2, 2, 37),
            "{report:?}"
        );
        assert!(s.files.contains(&name(1)) && s.files.contains(&name(3)));
        assert!(!s.files.contains(&name(2)) && !s.files.contains(&name(4)));
        let again = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!(again.bytes_freed, 0, "{again:?}");

        drop(two);
        let dry = GcOptions {
            dry_run: true,
            ..Default::default()
        };
        assert_eq!(s.gc.collect(dry).await.unwrap().bytes_freed, 50);
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!((report.files_removed, report.bytes_freed), (1, 50));
        assert!(s.files.contains(&name(1)) && !s.files.contains(&name(3)));
        drop(one);
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!((report.files_removed, report.bytes_freed), (1, 100));
    }

    /// The same for the release after an image removal, with the image of the
    /// layer counted once (the driver's) and a file two layers have.
    #[tokio::test]
    async fn releasing_layers_counts_a_shared_file_once() {
        let s = store().await;
        s.layer(1, 10, &[(1, 100), (2, 30)], 7).await;
        s.layer(2, 20, &[(1, 100), (3, 5)], 9).await;
        let report = s.gc.release_unused_layers().await.unwrap();
        // 100 + 30 + 5 of the files, 7 + 9 of the images, the shared 100
        // once
        assert_eq!(report.bytes_freed, 135 + 16, "{report:?}");
        assert_eq!((report.layers_removed, report.files_removed), (2, 3));
        assert_eq!(report.layers_size, 30);
    }

    /// A file whose object is gone frees nothing, one whose row says more
    /// than the object has frees what it has, and a layer row with a size
    /// that cannot be one counts for nothing: the numbers are what the store
    /// had, never negative.
    #[tokio::test]
    async fn the_numbers_are_what_the_store_had() {
        let s = store().await;
        s.layer(1, -5, &[(1, 100), (2, 40)], 0).await;
        let gone = s.files.local_path(&name(1)).unwrap();
        std::fs::remove_file(gone).unwrap();
        // the row of the second says more than the object has
        s.db.conn()
            .call(|c| {
                c.execute("UPDATE files SET size = 4000 WHERE digest = ?1", [name(2)])?;
                Ok(())
            })
            .await
            .unwrap();
        let dry =
            s.gc.collect(GcOptions {
                dry_run: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!((dry.bytes_freed, dry.layers_size), (40, 0));
        let report = s.gc.collect(GcOptions::default()).await.unwrap();
        assert_eq!((report.bytes_freed, report.layers_size), (40, 0));
    }

    #[test]
    fn a_report_never_wraps() {
        let mut r = GcReport {
            bytes_freed: u64::MAX - 1,
            layers_size: u64::MAX - 1,
            ..Default::default()
        };
        r.add_freed(10);
        r.add_layer_size(i64::MAX);
        r.add_layer_size(-1);
        assert_eq!((r.bytes_freed, r.layers_size), (u64::MAX, u64::MAX));
    }
}
