// SPDX-License-Identifier: Apache-2.0
//! The reset of a store (`system reset`): what the engine and the driver
//! keep in it is removed, so that the next start finds a store that was
//! never used.  The configuration files are not in the store and are never
//! touched.

use crate::storage_driver::{marker, StorageDriver};
use std::io;
use std::path::Path;
use std::sync::Arc;
use velarx_config::StorePaths;
use velarx_storage::{users, StorageLock};

/// `removed` is no error when what it removes was not there (a reset that
/// stopped half way is run again), and names the path when it is one.
fn removed(result: io::Result<()>, path: &Path) -> io::Result<()> {
    match result {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io::Error::new(
            e.kind(),
            format!("remove {}: {e}", path.display()),
        )),
        _ => Ok(()),
    }
}

/// The store at `paths` used by this process alone until it ends (the
/// engine starts again after a reset): refused, naming it, while another
/// process keeps the store open (another engine of the store, a store
/// service, a fetcher that writes its staging area), which a reset would
/// leave with a database and a staging area that are gone.  A process that starts to use the store
/// meanwhile waits for the end of this one.
pub fn claim_store(paths: &StorePaths) -> io::Result<()> {
    // (a build is no user of the store: it holds a hold of the staging
    // area for as long as it runs, and its builder its work directory;
    // asked first, so that a refusal claims nothing)
    use velarx_content::pull::holds;
    if holds::any_live_of(&paths.staging(), "build-")?
        || holds::any_live_of(&paths.build(), "build-")?
    {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "a build runs on the store (velarx-build): stop it before the reset",
        ));
    }
    users::exclusive(&paths.store).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{e}: stop it before the reset (another engine of the store, a store \
                 service or a fetcher)"
            ),
        )
    })
}

/// Remove everything the store at `paths` (whose driver is `driver`) holds,
/// under the exclusive lock of the store; the caller claimed it
/// ([`claim_store`]) and removed the images and the containers.  The driver
/// removes what it keeps, then the engine's own state goes: the marker
/// before the database, so that a reset that stops between the two leaves a
/// store that opens (a marker with no database is an error, a database with
/// no marker is not), then the files of the layers, the staging area, the
/// locks, the shared checkpoints and the work of the builds.  The lock of
/// the store and the file of its users stay: a process that waits for them
/// holds that file, a new one would not keep it out.  Nothing mounted below
/// the store is entered.
pub async fn reset_store(paths: &StorePaths, driver: Arc<dyn StorageDriver>) -> io::Result<()> {
    let _held = StorageLock::exclusive(&StorageLock::path(&paths.store)).await?;
    let paths = paths.clone();
    crate::off_thread(move || {
        driver
            .destroy()
            .map_err(velarx_graph::DriverError::into_io)?;
        let marker = marker::file(&paths.store);
        removed(std::fs::remove_file(&marker), &marker)?;
        velarx_db::Database::remove_files(&paths.database())?;
        for dir in [
            velarx_db::layer_files::layers_dir(&paths.store),
            paths.staging(),
            paths.store.join("locks"),
            super::checkpoint::SharedCheckpoints::dir(&paths.root),
            paths.build(),
        ] {
            removed(velarx_base::tree::remove_dir_all_confined(&dir), &dir)?;
        }
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::composefs::driver_for_tests;
    use velarx_config::StoreKind;

    /// The driver's data and the engine's state are gone, in a store whose
    /// directory is not the root, that holds a marker, a database with its
    /// side files, a staging area, locks, shared checkpoints and the work of
    /// a build; what is not the store's stays; a second reset is no error.
    #[tokio::test]
    async fn a_reset_removes_the_state_of_the_driver_and_of_the_engine() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StorePaths {
            root: dir.path().join("root"),
            store: dir.path().join("store"),
        };
        let (root, store) = (&paths.root, &paths.store);
        std::fs::create_dir_all(root).unwrap();
        let driver = Arc::new(driver_for_tests(store).await);
        let db = velarx_db::Database::open(paths.database()).await.unwrap();
        marker::claim(store, StoreKind::Composefs, &db, false)
            .await
            .unwrap();
        for file in [
            "root/db.sqlite-wal",
            "root/db.sqlite-shm",
            "root/db.sqlite-unsynced",
            "root/shared/content/x",
            "root/build/p1/x",
            "root/velarx.toml",
            "store/composefs/objects/x",
            "store/locks/name",
            "store/layers/key/toc",
            "store/staging/pull/x",
        ] {
            let file = dir.path().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }

        claim_store(&paths).unwrap();
        reset_store(&paths, driver.clone()).await.unwrap();
        let left = |dir: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                // (the database of the driver of the test)
                .filter(|name| name != "db" && !name.starts_with("db-"))
                .collect();
            names.sort();
            names
        };
        assert_eq!(left(root), ["velarx.toml"]);
        assert_eq!(left(store), ["storage.lock", "users.lock"]);
        reset_store(&paths, driver).await.unwrap();
    }
}
