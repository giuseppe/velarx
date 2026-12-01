// SPDX-License-Identifier: Apache-2.0
//! The marker of a store: a file in its directory that names its kind and
//! an id of its own, which the database of the engine that writes to it
//! keeps too.  It is written when the store is first used and checked at
//! every open, so that a directory is never opened as a store of another
//! kind and never has two writers.  The id goes with the directory, so a
//! store that is moved, or reached by another path or in another mount
//! namespace, is still the same store.  The read-only stores are not
//! checked: nothing writes to them.

use std::io;
use std::path::Path;

use serde::Deserialize;
use velarx_config::StoreKind;
use velarx_db::Database;

const FILE: &str = "store.toml";
/// The setting of the database that keeps the id of the store it fills.
const SETTING: &str = "store";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    kind: String,
    id: String,
}

/// Check the marker of the store at `path` against `kind` and the store the
/// database `db` fills, and write it when the store has none.  A database
/// that has no store yet (it was lost, and this is a new one) takes the id of
/// the marker when `adopt` says so: the store is the one it wrote to, and
/// what it does not name is removed by the next collection.
pub async fn claim(path: &Path, kind: StoreKind, db: &Database, adopt: bool) -> io::Result<()> {
    let file = file(path);
    let found: Option<Marker> = match std::fs::read_to_string(&file) {
        Ok(text) => Some(
            toml::from_str(&text)
                .map_err(|e| io::Error::other(format!("{}: {e}", file.display())))?,
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", file.display()))),
    };
    let Some(found) = found else {
        // (the database first: a crash before the marker is written finds
        // the id there at the next open)
        let id = db
            .store_setting(SETTING, &velarx_base::random::token())
            .await
            .map_err(io::Error::other)?;
        let text = format!("kind = {:?}\nid = {id:?}\n", kind.name());
        return velarx_base::atomic_file::write_durable(&file, text.as_bytes(), 0o644);
    };
    if found.kind != kind.name() {
        return Err(io::Error::other(format!(
            "the store {} is a {} store, and the configuration says {}: use another \
             path, or remove the store",
            path.display(),
            found.kind,
            kind.name()
        )));
    }
    let known = db.setting(SETTING).await.map_err(io::Error::other)?;
    if known.is_none() && adopt {
        db.store_setting(SETTING, &found.id)
            .await
            .map_err(io::Error::other)?;
        return Ok(());
    }
    if known.as_deref() != Some(found.id.as_str()) {
        return Err(io::Error::other(format!(
            "the store {} is written by the engine of another database (its marker {} \
             says {}, this database {}): a store has one writer; if this engine is \
             its writer and its database was lost, `velarx system check --repair` \
             adopts the store",
            path.display(),
            file.display(),
            found.id,
            known.map_or_else(|| "has none".to_string(), |k| format!("says {k}"))
        )));
    }
    Ok(())
}

/// The id of the store the database `db` fills: the name of the engine
/// (its tenant) for a store in another process.  The marker is checked
/// first ([`claim`]).
pub async fn id(db: &Database) -> io::Result<String> {
    db.setting(SETTING)
        .await
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("the database has no store id: the store is not claimed"))
}

/// The file of the marker of the store at `path`.
pub fn file(path: &Path) -> std::path::PathBuf {
    path.join(FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_store_is_marked_once_and_its_marker_checked_at_every_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let mine = Database::open(dir.path().join("mine.sqlite"))
            .await
            .unwrap();
        let other = Database::open(dir.path().join("other.sqlite"))
            .await
            .unwrap();
        claim(&store, StoreKind::Composefs, &mine, false)
            .await
            .unwrap();
        claim(&store, StoreKind::Composefs, &mine, false)
            .await
            .unwrap();
        // a store moved elsewhere is the same store
        let moved = dir.path().join("moved");
        std::fs::rename(&store, &moved).unwrap();
        claim(&moved, StoreKind::Composefs, &mine, false)
            .await
            .unwrap();
        let e = claim(&moved, StoreKind::Composefs, &other, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("one writer") && e.contains("has none"), "{e}");
        let text = std::fs::read_to_string(moved.join(FILE)).unwrap();
        std::fs::write(moved.join(FILE), text.replace("composefs", "zfs")).unwrap();
        let e = claim(&moved, StoreKind::Composefs, &mine, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("is a zfs store") && e.contains("says composefs"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn a_marker_lost_after_its_id_was_kept_is_written_again_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db.sqlite")).await.unwrap();
        claim(dir.path(), StoreKind::Composefs, &db, false)
            .await
            .unwrap();
        let text = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
        std::fs::remove_file(dir.path().join(FILE)).unwrap();
        claim(dir.path(), StoreKind::Composefs, &db, false)
            .await
            .unwrap();
        assert_eq!(
            text,
            std::fs::read_to_string(dir.path().join(FILE)).unwrap()
        );
    }

    /// A database that was lost takes the id of the marker of the store it
    /// wrote to when it is asked to; a database of another store never does.
    #[tokio::test]
    async fn a_lost_database_adopts_the_marker_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let old = Database::open(dir.path().join("old.sqlite")).await.unwrap();
        claim(&store, StoreKind::Composefs, &old, false)
            .await
            .unwrap();
        let id = id(&old).await.unwrap();
        // the database is lost: a new one has no id
        let new = Database::open(dir.path().join("new.sqlite")).await.unwrap();
        let e = claim(&store, StoreKind::Composefs, &new, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("has none") && e.contains("check --repair"),
            "{e}"
        );
        claim(&store, StoreKind::Composefs, &new, true)
            .await
            .unwrap();
        assert_eq!(super::id(&new).await.unwrap(), id);
        claim(&store, StoreKind::Composefs, &new, false)
            .await
            .unwrap();
        // a database of another store is not the writer of this one
        let other = Database::open(dir.path().join("other.sqlite"))
            .await
            .unwrap();
        other.store_setting(SETTING, "another").await.unwrap();
        let e = claim(&store, StoreKind::Composefs, &other, true)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("says another"), "{e}");
    }
}
