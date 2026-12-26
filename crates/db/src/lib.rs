// SPDX-License-Identifier: Apache-2.0
// (what the derives of the varlink types name)
extern crate zlink_core as zlink;

mod build_cache;
mod changes;
mod checks;
mod conn;
mod containers;
mod files;
mod images;
pub mod layer_files;
mod layers;
mod manifests;
mod networks;
pub mod persistence;
mod pulls;
mod schema;
mod staged;
mod stores;
pub mod sync;
#[cfg(test)]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
mod userns;
pub mod volatile;
pub mod volumes;
mod wal;

pub mod container_ext;
pub mod network_ext;

pub use build_cache::SCRATCH as BUILD_SCRATCH;
pub use changes::ChangeWatch;
pub use conn::{close_all, Conn};
pub use container_ext::ContainerExt;
pub use containers::{
    clear_removal, container_dependents, containers_using_image, delete_container,
    delete_container_then, get_container, image_in_use, list_containers, mark_removing,
    record_container_exit_announcing, record_container_restarting, removal_pending,
    removals_pending, sync_commits_of, update_container_state, NewContainer, SeenState,
    StateChange,
};
pub use files::{file_key, forget_layer, forget_unreferenced_files, layer_file_digests};
pub use images::{
    delete_image, delete_image_digest_name, delete_image_rows, delete_image_tag, gc_pending,
    get_digest_names_for_image, image_tags, set_gc_pending, store_setting,
};
pub use manifests::ManifestListRecord;
pub use network_ext::{Ip6Choice, IpChoice};
pub use networks::get_network;
pub use schema::*;
pub use staged::StagedImageCommit;

use conn::KEPT;
use layers::commit_layer;
use pulls::{add_blob_source, write_image};
use rusqlite::OptionalExtension as _;
use std::path::Path;
use std::sync::Arc;
use tokio_rusqlite::Connection;
use velarx_base::sync::Locked;
use velarx_storage::Object;
use velarx_types::digest::Digest;
use velarx_types::{DbError, DbResult};
use wal::apply_pragmas;

/// A failure of the database that only has a message.
fn other(msg: String) -> DbError {
    DbError::Sqlite(velarx_types::SqlError::Other(msg.into()))
}

fn io_error(path: &Path, e: std::io::Error) -> DbError {
    other(format!("{}: {e}", path.display()))
}

/// What a change of a container's state writes elsewhere (its event) while
/// the change is not committed yet.
pub type Announce = Box<dyn FnOnce() + Send>;

#[derive(Clone)]
pub struct Database {
    conn: Arc<Conn>,
    /// The file of the database (none in memory)
    path: Option<Arc<std::path::PathBuf>>,
    /// Where the files of its layers are read from (the directory of the
    /// database; none in memory), shared by the clones of the database
    /// ([`Database::with_layer_files`])
    files: Arc<std::sync::RwLock<Option<Arc<dyn layer_files::Source>>>>,
    /// The databases of the read-only stores under this one, whose
    /// images, layers and files are found when this one has not got them
    more: Arc<Vec<Database>>,
    /// The additional stores that could not be read when this one was
    /// opened (their root, and why): see [`Database::missing_stores`]
    missing: Arc<Vec<(std::path::PathBuf, String)>>,
}

/// The image of the containers made from a directory (`--rootfs`), which is
/// not listed.
pub const ROOTFS_IMAGE_ID: &str = "-rootfs-";

/// The most keys one statement of [`query_in`] binds.
const IN_BATCH: usize = 500;

/// The rows of `sql` for each of `keys`: its `{marks}` stands for a list of
/// [`IN_BATCH`] placeholders, so that a call site is one statement, prepared
/// once and cached, whatever the number of keys.  The keys are bound by
/// batches, the last filled up with its first key (a key twice in an `IN`
/// list is one); each row through `map`.
pub(crate) fn query_in<K: rusqlite::ToSql, T>(
    conn: &rusqlite::Connection,
    sql: &str,
    keys: &[K],
    mut map: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Vec<T>> {
    static MARKS: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| vec!["?"; IN_BATCH].join(","));
    let mut out = Vec::new();
    if keys.is_empty() {
        return Ok(out);
    }
    let mut stmt = conn.prepare_cached(&sql.replace("{marks}", &MARKS))?;
    for chunk in keys.chunks(IN_BATCH) {
        let filler = std::iter::repeat_n(&chunk[0], IN_BATCH - chunk.len());
        let rows = stmt.query_map(
            rusqlite::params_from_iter(chunk.iter().chain(filler)),
            &mut map,
        )?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

/// The refusal of a write that conflicts with what is stored.
#[derive(Debug)]
struct AlreadyExists(String);

impl std::fmt::Display for AlreadyExists {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AlreadyExists {}

/// The refusal of a container whose SELinux level is taken (its text is
/// the level).
#[derive(Debug)]
struct LevelTaken(String);

impl std::fmt::Display for LevelTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LevelTaken {}

/// The refusal of a container whose image (or the image of a mount) or
/// secret is not a row any more (its text names it: `image ID`).
#[derive(Debug)]
struct Missing(String);

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Missing {}

fn already_exists(why: String) -> velarx_types::SqlError {
    velarx_types::SqlError::Other(Box::new(AlreadyExists(why)))
}

/// The refusal of a write to a row that is not there.
#[derive(Debug)]
struct NoRow;

impl std::fmt::Display for NoRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no such row")
    }
}

impl std::error::Error for NoRow {}

fn no_row() -> velarx_types::SqlError {
    velarx_types::SqlError::Other(Box::new(NoRow))
}

/// The error of a call whose closure refused with [`no_row`] (`what` names
/// what was not there) or [`already_exists`]; any other is of the database.
fn refusal(e: velarx_types::SqlError, what: impl FnOnce() -> String) -> DbError {
    if let velarx_types::SqlError::Other(inner) = &e {
        if inner.is::<NoRow>() {
            return DbError::NotFound(what());
        }
        if let Some(AlreadyExists(why)) = inner.downcast_ref::<AlreadyExists>() {
            return DbError::AlreadyExists(why.clone());
        }
        if let Some(Missing(what)) = inner.downcast_ref::<Missing>() {
            return DbError::NotFound(what.clone());
        }
        if let Some(LevelTaken(level)) = inner.downcast_ref::<LevelTaken>() {
            return DbError::LevelTaken(level.clone());
        }
    }
    // (the unique index or the key that decides a race of two inserts)
    if let velarx_types::SqlError::Rusqlite(rusqlite::Error::SqliteFailure(f, why)) = &e {
        if matches!(
            f.extended_code,
            rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
        ) {
            return DbError::AlreadyExists(why.clone().unwrap_or_default());
        }
        // (a row another one refers to, which the key keeps: an `ON DELETE
        // RESTRICT` key refuses as SQLite's trigger of the key does)
        let key = why.as_deref().is_some_and(|w| w.contains("FOREIGN KEY"));
        if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
            || (f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER && key)
        {
            return DbError::InUse(what());
        }
    }
    DbError::Sqlite(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row that is not there is told by its type, not by the words of
    /// an error: one of the database that says "not found" stays one.
    #[tokio::test]
    async fn a_missing_row_is_told_by_its_type() {
        let db = Database::open_in_memory().await.unwrap();
        for e in [
            db.delete_container("nope").await.unwrap_err(),
            db.rename_container("nope", "other").await.unwrap_err(),
            db.delete_network_unused("nope", false).await.unwrap_err(),
            db.delete_image("nope").await.unwrap_err(),
            db.delete_userns_allocation("nope").await.unwrap_err(),
        ] {
            assert!(matches!(e, DbError::NotFound(_)), "{e}");
        }
        let e = refusal(
            velarx_types::SqlError::Other("the file was not found".into()),
            || "row".into(),
        );
        assert!(matches!(e, DbError::Sqlite(_)), "{e}");
    }
}
