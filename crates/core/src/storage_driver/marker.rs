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
/// database `db` fills, and write it when the store has none.
pub async fn claim(path: &Path, kind: StoreKind, db: &Database) -> io::Result<()> {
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
    if known.as_deref() != Some(found.id.as_str()) {
        return Err(io::Error::other(format!(
            "the store {} is written by the engine of another database (its marker {} \
             says {}, this database {}): a store has one writer; if this engine is \
             its writer, remove the marker",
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
        claim(&store, StoreKind::Composefs, &mine).await.unwrap();
        claim(&store, StoreKind::Composefs, &mine).await.unwrap();
        // a store moved elsewhere is the same store
        let moved = dir.path().join("moved");
        std::fs::rename(&store, &moved).unwrap();
        claim(&moved, StoreKind::Composefs, &mine).await.unwrap();
        let e = claim(&moved, StoreKind::Composefs, &other)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("one writer") && e.contains("has none"), "{e}");
        let text = std::fs::read_to_string(moved.join(FILE)).unwrap();
        std::fs::write(moved.join(FILE), text.replace("composefs", "zfs")).unwrap();
        let e = claim(&moved, StoreKind::Composefs, &mine)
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
        claim(dir.path(), StoreKind::Composefs, &db).await.unwrap();
        let text = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
        std::fs::remove_file(dir.path().join(FILE)).unwrap();
        claim(dir.path(), StoreKind::Composefs, &db).await.unwrap();
        assert_eq!(
            text,
            std::fs::read_to_string(dir.path().join(FILE)).unwrap()
        );
    }
}
