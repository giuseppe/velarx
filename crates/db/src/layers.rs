// SPDX-License-Identifier: Apache-2.0
//! Layers: their records, their EROFS image and its seal, the files of their
//! tables, and the commit of a layer.

use super::*;

impl Database {
    pub async fn insert_layer(&self, layer: &LayerRecord) -> DbResult<()> {
        let layer = layer.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO layers (id, diff_id, size, created_at, registry_ref, blob, stream_size)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO NOTHING",
                    rusqlite::params![
                        layer.key,
                        layer.diff_id,
                        layer.size,
                        layer.created_at,
                        layer.registry_ref,
                        layer.blob,
                        layer.stream_size,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// [`Self::insert_layer`] of a layer whose table of contents is `toc_z`,
    /// a file written in the store `root` as a pull writes it (for the tests
    /// of what reads it).
    #[cfg(any(test, feature = "test-support"))]
    pub async fn insert_layer_with_toc(
        &self,
        root: &Path,
        layer: &LayerRecord,
        toc_z: &[u8],
    ) -> DbResult<()> {
        let digest = layer_files::write(root, &layer.key, layer_files::TOC, toc_z)
            .map_err(|e| io_error(&layer_files::layer_dir(root, &layer.key), e))?;
        self.insert_layer(layer).await?;
        let key = layer.key;
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE layers SET toc_digest = ?2 WHERE id = ?1",
                    rusqlite::params![key, digest],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Whether this store itself has the layer: one probe of the primary
    /// key, not the row.
    pub(crate) async fn has_own_layer(&self, key: &LayerKey) -> DbResult<bool> {
        let key = *key;
        Ok(self
            .conn
            .call(move |conn| {
                conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM layers WHERE id = ?1)")?
                    .query_row([&key], |r| r.get(0))
                    .map_err(Into::into)
            })
            .await?)
    }

    /// The layer, of this store only (not of the read-only stores).
    pub async fn get_own_layer(&self, key: &LayerKey) -> DbResult<LayerRecord> {
        let key = *key;
        self.conn
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {} FROM layers l WHERE l.id = ?1",
                    LayerRecord::COLUMNS
                ))?;
                let layer = stmt.query_row([&key], LayerRecord::from_row)?;
                Ok(layer)
            })
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(format!("layer {key}"))
                }
                _ => DbError::Sqlite(e),
            })
    }

    /// Record the EROFS image of the layer `key`: its fs-verity digest
    /// and the owners of its files.
    pub async fn set_layer_erofs(&self, key: &LayerKey, erofs: &str, owners: &str) -> DbResult<()> {
        let (key, erofs, owners) = (*key, erofs.to_string(), owners.to_string());
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE layers SET erofs = ?2, owners = ?3 WHERE id = ?1",
                    rusqlite::params![key, erofs, owners],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Whether every layer of `keys` is sealed (`layers.sealed`: made with
    /// fs-verity).
    pub async fn layers_sealed(&self, keys: &[LayerKey]) -> DbResult<bool> {
        let keys = keys.to_vec();
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt =
                    conn.prepare_cached("SELECT coalesce(sealed, 0) FROM layers WHERE id = ?1")?;
                for key in &keys {
                    let sealed = stmt
                        .query_row([key], |r| r.get::<_, i64>(0))
                        .optional()?
                        .unwrap_or(0);
                    if sealed != 1 {
                        return Ok(false);
                    }
                }
                Ok(true)
            })
            .await?)
    }

    /// Record whether the EROFS image of the layer `key` was made with
    /// fs-verity (`layers.sealed`): the value it has now, whatever the image
    /// made before had.
    pub async fn set_layer_sealed(&self, key: &LayerKey, sealed: bool) -> DbResult<()> {
        let key = *key;
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE layers SET sealed = ?2 WHERE id = ?1",
                    rusqlite::params![key, sealed],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Mark the layer `key` incomplete: its row says it has no tar-split, so
    /// the store no longer reports it as stored (a pull fetches it again, as
    /// a layer committed without one) and an image that has it stays
    /// recorded.  The record of its EROFS image stays: `system check
    /// --repair` makes the image again against it.  No file is removed (a
    /// pull that wrote one and commits after this would name a file that is
    /// gone): the collection removes them with the layer.  The other layers
    /// are not touched.  Only a layer pulled from a registry (`registry_ref`) is
    /// marked: the tar-split of a layer made here (a commit, a build, a load)
    /// is in no registry, and a pull could not bring it back.
    pub async fn mark_layer_incomplete(&self, key: &LayerKey) -> DbResult<LayerMarking> {
        let key = *key;
        Ok(self
            .conn
            .call(move |conn| {
                let changed = conn.execute(
                    "UPDATE layers SET tarsplit_digest = NULL WHERE id = ?1 AND registry_ref IS NOT NULL",
                    [&key],
                )?;
                if changed > 0 {
                    return Ok(LayerMarking::Marked);
                }
                let here: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM layers WHERE id = ?1)",
                    [&key],
                    |row| row.get(0),
                )?;
                Ok(if here {
                    LayerMarking::NotPulled
                } else {
                    LayerMarking::NotHere
                })
            })
            .await?)
    }

    /// This database with the files of its layers read from `source`: a
    /// directory (for the tests of a database in memory, and of a store made
    /// apart).  The clones of the
    /// database have it too.
    pub fn with_layer_files(self, source: Arc<dyn layer_files::Source>) -> Self {
        *self.files.write().unwrap_or_else(|e| e.into_inner()) = Some(source);
        self
    }

    /// The row of the layer `key` as far as its files go: the digests of its
    /// table of contents and of its tar-split.
    async fn layer_files_here(
        &self,
        key: &LayerKey,
    ) -> DbResult<Option<(Option<Digest>, Option<String>)>> {
        let key = *key;
        self.call(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT toc_digest, tarsplit_digest FROM layers WHERE id = ?1",
                    [&key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?)
        })
        .await
    }

    /// The file `name` of the layer `key` once its digest is checked: the
    /// one of this store's source, or of a read-only store (an image of one
    /// has its rows copied here, not its files), whichever has the file with
    /// that digest.
    async fn read_layer_file(
        &self,
        key: &LayerKey,
        name: &'static str,
        expected: Digest,
    ) -> DbResult<Vec<u8>> {
        let key = *key;
        let sources: Vec<Arc<dyn layer_files::Source>> = std::iter::once(self)
            .chain(self.more.iter())
            .filter_map(|db| db.files.read().unwrap_or_else(|e| e.into_inner()).clone())
            .collect();
        tokio::task::spawn_blocking(move || {
            // (what the first source says if none has it)
            let mut first = None;
            for source in &sources {
                match source
                    .read(&key, name, &expected)
                    .and_then(|bytes| layer_files::checked(bytes, &expected))
                {
                    Ok(bytes) => return Ok(bytes),
                    Err(e) => {
                        first.get_or_insert(e);
                    }
                }
            }
            let e = first.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "the store has no files")
            });
            Err(other(format!("layer {key}: {name}: {e}")))
        })
        .await
        .map_err(|e| DbError::Sqlite(velarx_types::SqlError::Other(Box::new(e))))?
    }

    /// The compressed table of contents of a layer, if it has one (none for
    /// a layer with no row), checked against its digest (see `layer_files`).
    pub(super) async fn get_layer_toc_z_here(&self, key: &LayerKey) -> DbResult<Option<Vec<u8>>> {
        let Some((Some(digest), _)) = self.layer_files_here(key).await? else {
            return Ok(None);
        };
        self.read_layer_file(key, layer_files::TOC, digest)
            .await
            .map(Some)
    }

    /// The compressed tar-split of a layer, if it has one: none for a layer
    /// that is not complete, empty for a layer that needs none, checked
    /// against its digest.
    pub(super) async fn get_layer_tarsplit_here(
        &self,
        key: &LayerKey,
    ) -> DbResult<Option<Vec<u8>>> {
        let Some((_, tarsplit)) = self.layer_files_here(key).await? else {
            return Ok(None);
        };
        match tarsplit {
            None => Ok(None),
            Some(text) if text.is_empty() => Ok(Some(Vec::new())),
            Some(text) => {
                let digest = text.parse().map_err(|e| {
                    other(format!("layer {key}: its tar-split digest {text:?}: {e}"))
                })?;
                self.read_layer_file(key, layer_files::TARSPLIT, digest)
                    .await
                    .map(Some)
            }
        }
    }

    /// What the layers `keys` of this store (not the read-only ones) say of
    /// themselves, one query for every 500 keys: only the layers that have a
    /// row are returned.  Neither the table of contents nor the tar-split is
    /// read, only whether each is there: what a driver answers "which of these
    /// layers are complete" from.
    pub async fn get_own_layer_states(&self, keys: &[LayerKey]) -> DbResult<Vec<LayerState>> {
        let keys: Vec<String> = keys.iter().map(LayerKey::to_string).collect();
        self.call(move |conn| {
            Ok(query_in(
                conn,
                "SELECT l.id, l.diff_id, l.diff_id_other, \
                     l.tarsplit_digest IS NOT NULL, l.toc_digest IS NOT NULL \
                     FROM layers l WHERE l.id IN ({marks})",
                &keys,
                |row| {
                    Ok(LayerState {
                        key: row.get(0)?,
                        diff_id: row.get(1)?,
                        other_diff_id: row.get(2)?,
                        has_tarsplit: row.get(3)?,
                        has_toc: row.get(4)?,
                    })
                },
            )?)
        })
        .await
    }

    pub async fn insert_image_layer(
        &self,
        image_id: &str,
        layer: &LayerKey,
        index: i32,
    ) -> DbResult<()> {
        let image_id = image_id.to_string();
        let layer_digest = layer.to_string();
        self.call(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO image_layers (image_id, layer_id, layer_index)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![image_id, layer_digest, index],
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn get_image_layers_here(&self, image_id: &str) -> DbResult<Vec<LayerRecord>> {
        let image_id = image_id.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {} FROM layers l
                     JOIN image_layers il ON l.id = il.layer_id
                     WHERE il.image_id = ?1
                     ORDER BY il.layer_index",
                LayerRecord::COLUMNS
            ))?;
            let layers = stmt
                .query_map([&image_id], LayerRecord::from_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(layers)
        })
        .await
    }

    /// The blob of the descriptor each complete layer of this store (one with
    /// a tar-split) was pulled for, by the layer's key: the key of a layer
    /// pulled through its table of contents is not the digest of its blob,
    /// which is what a puller names the layer by.
    pub async fn layer_blobs(&self) -> DbResult<std::collections::HashMap<LayerKey, String>> {
        self.call(move |conn| {
            let mut stmt =
                conn.prepare("SELECT id, blob FROM layers WHERE tarsplit_digest IS NOT NULL")?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?;
            Ok(rows)
        })
        .await
    }

    /// The keys of every layer of this store, whatever its state.
    pub async fn layer_digests(&self) -> DbResult<Vec<LayerKey>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare("SELECT id FROM layers")?;
            let digests = stmt
                .query_map([], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(digests)
        })
        .await
    }

    /// List all layers
    pub async fn list_layers(&self) -> DbResult<Vec<LayerRecord>> {
        self.call(move |conn| {
            let mut stmt =
                conn.prepare(&format!("SELECT {} FROM layers l", LayerRecord::COLUMNS))?;
            let layers = stmt
                .query_map([], LayerRecord::from_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(layers)
        })
        .await
    }

    /// Get all file refs for a layer
    pub async fn get_layer_file_refs(&self, layer: &LayerKey) -> DbResult<Vec<FileRef>> {
        let layer_digest = layer.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT layer_id, file_digest, ref_count FROM file_refs WHERE layer_id = ?1",
            )?;
            let refs = stmt
                .query_map([&layer_digest], |row| {
                    Ok(FileRef {
                        layer: row.get(0)?,
                        file_digest: row.get(1)?,
                        ref_count: row.get(2)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(refs)
        })
        .await
    }
}

/// Record a layer pulled or completed: the row, its files, their
/// references and its chunks.  A layer that is ready is never made lazy
/// again, and its diff id, once proven, is never replaced (a lazy layer has
/// none: what claims one is the configuration of an image).
pub(super) fn commit_layer(
    tx: &rusqlite::Transaction,
    layer: &LayerCommit,
) -> rusqlite::Result<()> {
    use rusqlite::OptionalExtension;
    let key = layer.record.key;
    // (a layer says the diff id it was verified against; a layer of a table
    // of contents that was verified by its table says none)
    if layer.record.diff_id.is_none() && !key.is_toc() {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "layer {key} has no diff id: nothing proved it"
        )));
    }
    let existing: Option<(Option<Digest>, Option<Digest>, bool)> = tx
        .query_row(
            "SELECT diff_id, diff_id_other, blob_checked FROM layers WHERE id = ?1",
            [&key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    // (the diff id of the other algorithm the row gets after the insert)
    let mut other = None;
    if let (Some((Some(old), old_other, old_checked)), Some(new)) =
        (&existing, &layer.record.diff_id)
    {
        let recorded = [Some(*old), *old_other]
            .into_iter()
            .flatten()
            .find(|d| d.alg() == new.alg());
        if recorded != Some(*new) {
            // A layer of the blob that was hashed proves what the blob is:
            // a layer stored by it from what the peers had for the diff id
            // of another image's configuration, its blob never hashed, was
            // not it.  Its files go, and it is this one.
            let replaces = layer.blob_checked && !old_checked && !layer.record.key.is_toc();
            // A diff id of the other algorithm is another name of the same
            // tar when what the row holds is the tar of its key: a TOC (it
            // names the files and the tar-split), or a blob hashed by both
            // pulls.  The pull that brings it checked it against the stream.
            let same_tar = recorded.is_none()
                && (layer.record.key.is_toc() || (layer.blob_checked && *old_checked));
            if same_tar {
                other = Some(*new);
            } else if replaces {
                tx.execute("DELETE FROM file_refs WHERE layer_id = ?1", [&key])?;
                tx.execute(
                    "UPDATE layers SET diff_id = NULL, diff_id_other = NULL WHERE id = ?1",
                    [&key],
                )?;
            } else {
                return Err(rusqlite::Error::InvalidParameterName(format!(
                    "layer {key} exists with another diff id{}",
                    match recorded {
                        Some(_) => String::new(),
                        None => format!(
                            " ({old}, and nothing proves that the tar of {new} is the same: its blob was not hashed)"
                        ),
                    }
                )));
            }
        }
    }
    tx.execute(
        "INSERT INTO layers (id, diff_id, size, toc_digest, created_at, registry_ref,
                             tarsplit_digest, erofs, owners, blob, blob_checked, stream_size, sealed,
                             inline)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(id) DO UPDATE SET
             diff_id = COALESCE(layers.diff_id, excluded.diff_id),
             blob_checked = MAX(layers.blob_checked, excluded.blob_checked),
             toc_digest = excluded.toc_digest,
             tarsplit_digest = excluded.tarsplit_digest,
             stream_size = excluded.stream_size,
             registry_ref = COALESCE(excluded.registry_ref, layers.registry_ref),
             -- (the blob the registry is asked for, of the pull that names
             -- the registry: the layer of a TOC is of any blob that names it)
             blob = CASE WHEN excluded.registry_ref IS NULL THEN layers.blob ELSE excluded.blob END,
             size = CASE WHEN excluded.registry_ref IS NULL THEN layers.size ELSE excluded.size END,
             erofs = COALESCE(excluded.erofs, layers.erofs),
             owners = COALESCE(excluded.owners, layers.owners),
             -- (an EROFS image made again says whether it has fs-verity, the
             -- one it replaces had it or not; a record without one says
             -- nothing of it)
             sealed = CASE WHEN excluded.erofs IS NULL THEN layers.sealed ELSE excluded.sealed END,
             inline = CASE WHEN excluded.erofs IS NULL THEN layers.inline ELSE excluded.inline END",
        rusqlite::params![
            key,
            layer.record.diff_id,
            layer.record.size,
            layer.toc_digest,
            layer.record.created_at,
            layer.record.registry_ref,
            // (a canonical layer has an empty one)
            layer.tarsplit.map(|d| d.to_string()).unwrap_or_default(),
            layer.record.erofs,
            layer.record.owners,
            layer.record.blob.map(|d| d.to_string()).unwrap_or_default(),
            layer.blob_checked,
            layer.record.stream_size,
            layer.sealed,
            layer.record.inline,
        ],
    )?;
    if layer.record.erofs.is_some() {
        // (the files of the image that was made now: the ones of an image it
        // replaces are not in it)
        tx.execute("DELETE FROM inlined_files WHERE layer_id = ?1", [&key])?;
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO inlined_files (layer_id, file_digest, offset, size)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        for f in &layer.inlined {
            stmt.execute(rusqlite::params![
                key,
                f.digest,
                f.offset as i64,
                f.size as i64
            ])?;
        }
    }
    if let Some(other) = other {
        tx.execute(
            "UPDATE layers SET diff_id_other = ?2 WHERE id = ?1",
            rusqlite::params![key, other],
        )?;
    }
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO files (digest, size, created_at, checked)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(digest) DO UPDATE SET checked = files.checked OR excluded.checked",
        )?;
        // In the order of the keys: fewer pages of the B-trees touched.
        let mut files: Vec<_> = layer.files.iter().collect();
        files.sort_unstable_by(|a, b| a.digest.cmp(&b.digest));
        for f in files {
            stmt.execute(rusqlite::params![f.digest, f.size, f.created_at, f.checked])?;
        }
    }
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO file_refs (layer_id, file_digest, ref_count)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(layer_id, file_digest) DO UPDATE SET ref_count = excluded.ref_count",
        )?;
        let mut refs: Vec<_> = layer.refs.iter().collect();
        refs.sort_unstable();
        for (digest, count) in refs {
            stmt.execute(rusqlite::params![key, digest, count])?;
        }
    }
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO chunk_locations (chunk_digest, file_digest, offset, size)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        let mut chunks: Vec<_> = layer.chunks.iter().collect();
        chunks.sort_unstable_by_key(|c| c.chunk_digest);
        for c in chunks {
            stmt.execute(rusqlite::params![
                c.chunk_digest,
                c.file_digest,
                c.offset as i64,
                c.size as i64
            ])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::layer_commit;
    use velarx_types::digest::Algorithm;

    /// The table of contents and the tar-split of a layer are files of its
    /// directory, checked against the digests of its row whenever they are
    /// read: a layer pulled by its table keeps the bytes the registry sent,
    /// a canonical layer has no tar-split file.
    #[tokio::test]
    async fn the_files_of_a_layer_are_checked_when_they_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db.sqlite")).await.unwrap();
        let sha = |b: &[u8]| Digest::of(Algorithm::Sha256, b);
        let (table, tarsplit) = (&b"sent"[..], &b"tar-split"[..]);
        let toc = LayerKey::Toc(sha(table));
        let canonical = LayerKey::Whole(sha(b"canonical"));
        let incomplete = LayerKey::Whole(sha(b"incomplete"));
        layer_files::write(dir.path(), &toc, layer_files::TOC, table).unwrap();
        layer_files::write(dir.path(), &toc, layer_files::TARSPLIT, tarsplit).unwrap();
        layer_files::write(dir.path(), &canonical, layer_files::TOC, b"json").unwrap();
        layer_files::write(dir.path(), &incomplete, layer_files::TOC, b"json").unwrap();
        db.commit_layers(
            vec![
                layer_commit(toc, sha(table), Some(sha(tarsplit))),
                layer_commit(canonical, sha(b"json"), None),
                layer_commit(incomplete, sha(b"json"), Some(sha(b"tar-split"))),
            ],
            vec![],
        )
        .await
        .unwrap();
        db.mark_layer_incomplete(&incomplete).await.unwrap();
        assert_eq!(db.get_layer_toc_z(&toc).await.unwrap().unwrap(), table);
        assert_eq!(
            db.get_layer_tarsplit(&toc).await.unwrap().unwrap(),
            tarsplit
        );
        assert_eq!(
            db.get_layer_tarsplit(&canonical).await.unwrap(),
            Some(Vec::new())
        );
        assert_eq!(db.get_layer_tarsplit(&incomplete).await.unwrap(), None);
        // a damaged file is refused, and so is a missing one
        let file = |kind, bytes: &[u8]| layer_files::file(dir.path(), &toc, kind, &sha(bytes));
        std::fs::write(file(layer_files::TOC, table), b"damaged").unwrap();
        assert!(db.get_layer_toc_z(&toc).await.is_err());
        std::fs::remove_file(file(layer_files::TARSPLIT, tarsplit)).unwrap();
        assert!(db.get_layer_tarsplit(&toc).await.is_err());
        // (a layer the store does not have has no table)
        let other = LayerKey::Whole(sha(b"other"));
        assert!(db.get_layer_toc_z(&other).await.unwrap().is_none());
    }

    /// A layer committed again with other bytes for its table of contents
    /// (another build encodes the JSON another way) does not replace the file
    /// its row names: the row reads the old file until the new row is
    /// committed, and the new file is there beside it.
    #[tokio::test]
    async fn a_layer_written_again_with_other_bytes_keeps_the_file_its_row_names() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db.sqlite")).await.unwrap();
        let sha = |b: &[u8]| Digest::of(Algorithm::Sha256, b);
        let key = LayerKey::Whole(sha(b"layer"));
        let (a, b) = (&b"json of a build"[..], &b"json of another"[..]);
        layer_files::write(dir.path(), &key, layer_files::TOC, a).unwrap();
        db.commit_layers(vec![layer_commit(key, sha(a), None)], vec![])
            .await
            .unwrap();
        // (the second pull writes before it commits)
        layer_files::write(dir.path(), &key, layer_files::TOC, b).unwrap();
        assert_eq!(db.get_layer_toc_z(&key).await.unwrap().unwrap(), a);
        assert!(layer_files::file(dir.path(), &key, layer_files::TOC, &sha(b)).is_file());
        db.commit_layers(vec![layer_commit(key, sha(b), None)], vec![])
            .await
            .unwrap();
        assert_eq!(db.get_layer_toc_z(&key).await.unwrap().unwrap(), b);
    }

    /// A layer marked incomplete has a row that says it has no tar-split
    /// (its files stay); its table of contents is read as before, and a
    /// commit that brings the tar-split again makes it complete.
    #[tokio::test]
    async fn a_layer_marked_incomplete_has_no_tarsplit_until_it_is_pulled_again() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db.sqlite")).await.unwrap();
        let sha = |b: &[u8]| Digest::of(Algorithm::Sha256, b);
        let key = LayerKey::Whole(sha(b"layer"));
        let write = |name: &str, bytes: &[u8]| {
            layer_files::write(dir.path(), &key, name, bytes).unwrap();
        };
        write(layer_files::TOC, b"json");
        write(layer_files::TARSPLIT, b"tar-split");
        let commit = || layer_commit(key, sha(b"json"), Some(sha(b"tar-split")));
        db.commit_layers(vec![commit()], vec![]).await.unwrap();
        assert_eq!(
            db.mark_layer_incomplete(&key).await.unwrap(),
            LayerMarking::Marked
        );
        assert_eq!(db.get_layer_tarsplit(&key).await.unwrap(), None);
        assert!(db.get_layer_toc_z(&key).await.unwrap().is_some());
        let states = db.get_own_layer_states(&[key]).await.unwrap();
        assert!(!states[0].has_tarsplit && states[0].has_toc);
        write(layer_files::TARSPLIT, b"tar-split");
        db.commit_layers(vec![commit()], vec![]).await.unwrap();
        assert_eq!(
            db.get_layer_tarsplit(&key).await.unwrap().unwrap(),
            b"tar-split"
        );
        // a layer made here has no registry to bring its tar-split back
        let made = LayerKey::Whole(sha(b"made"));
        let mut c = layer_commit(made, sha(b"json"), None);
        c.record.registry_ref = None;
        db.commit_layers(vec![c], vec![]).await.unwrap();
        assert_eq!(
            db.mark_layer_incomplete(&made).await.unwrap(),
            LayerMarking::NotPulled
        );
        assert_eq!(
            db.mark_layer_incomplete(&LayerKey::Whole(sha(b"none")))
                .await
                .unwrap(),
            LayerMarking::NotHere
        );
    }

    /// A layer is sealed only when its commit says so, a layer pulled again
    /// keeps what it had, and the seal of one layer can be set.
    #[tokio::test]
    async fn a_layer_is_sealed_when_its_commit_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let sha = |b: &[u8]| Digest::of(Algorithm::Sha256, b);
        let (old, new, other) = (
            LayerKey::Whole(sha(b"old")),
            LayerKey::Whole(sha(b"new")),
            LayerKey::Whole(sha(b"other")),
        );
        let db = Database::open(&path).await.unwrap();
        for key in [old, other] {
            db.commit_layers(vec![layer_commit(key, sha(b"t"), None)], vec![])
                .await
                .unwrap();
        }
        assert!(!db.layers_sealed(&[old]).await.unwrap());
        let mut sealed = layer_commit(new, sha(b"t"), None);
        sealed.sealed = true;
        db.commit_layers(vec![sealed], vec![]).await.unwrap();
        assert!(db.layers_sealed(&[new]).await.unwrap());
        assert!(!db.layers_sealed(&[new, old]).await.unwrap());
        // (a layer pulled again without it keeps what it had; an unknown
        // layer is not sealed)
        db.commit_layers(vec![layer_commit(new, sha(b"t"), None)], vec![])
            .await
            .unwrap();
        assert!(db.layers_sealed(&[new]).await.unwrap());
        assert!(!db
            .layers_sealed(&[LayerKey::Whole(sha(b"none"))])
            .await
            .unwrap());
        db.set_layer_sealed(&old, true).await.unwrap();
        assert!(db.layers_sealed(&[old, new]).await.unwrap());
        assert!(!db.layers_sealed(&[other]).await.unwrap());
    }

    fn inlined(n: u8, offset: u64, size: u64) -> InlinedFile {
        InlinedFile {
            digest: format!("fsverity-sha256-12:{}", format!("{n:02x}").repeat(32)),
            offset,
            size,
        }
    }

    /// A layer records the threshold its image was made with and where the
    /// files it holds are; a commit that makes the image again replaces
    /// them, one without an image leaves them, and they go with the layer.
    #[tokio::test]
    async fn a_layer_records_the_files_its_image_holds() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("db.sqlite")).await.unwrap();
        let sha = |b: &[u8]| Digest::of(Algorithm::Sha256, b);
        let (one, two) = (LayerKey::Whole(sha(b"one")), LayerKey::Whole(sha(b"two")));
        let commit = |key, inline, files: Vec<InlinedFile>| {
            let mut c = layer_commit(key, sha(b"t"), None);
            c.record.erofs = Some("sha256:a".into());
            c.record.owners = Some("[]".into());
            c.record.inline = inline;
            c.inlined = files;
            c
        };
        // (the same content twice in an image has one row)
        db.commit_layers(
            vec![
                commit(
                    one,
                    4096,
                    vec![inlined(1, 0, 10), inlined(1, 4096, 10), inlined(2, 8192, 5)],
                ),
                commit(two, -1, vec![inlined(2, 0, 5)]),
            ],
            vec![],
        )
        .await
        .unwrap();
        assert_eq!(db.get_layer(&one).await.unwrap().inline, 4096);
        assert_eq!(db.get_layer(&two).await.unwrap().inline, -1);
        let (layer, found) = db
            .inlined_file_here(&inlined(1, 0, 0).digest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((layer, found.size), (one, 10));
        assert!(db
            .inlined_file_here(&inlined(3, 0, 0).digest)
            .await
            .unwrap()
            .is_none());
        assert!(db.has_inlined_files().await.unwrap());
        assert_eq!(
            db.layer_inlined_files(&one).await.unwrap(),
            vec![inlined(1, 0, 10), inlined(2, 8192, 5)]
        );
        // a record that says nothing of the image keeps what it had
        let mut again = layer_commit(one, sha(b"t"), None);
        again.record.inline = 7;
        db.commit_layers(vec![again], vec![]).await.unwrap();
        assert_eq!(db.get_layer(&one).await.unwrap().inline, 4096);
        assert!(db
            .inlined_file_here(&inlined(1, 0, 0).digest)
            .await
            .unwrap()
            .is_some());
        // an image made again replaces them
        db.commit_layers(vec![commit(one, 0, vec![])], vec![])
            .await
            .unwrap();
        assert_eq!(db.get_layer(&one).await.unwrap().inline, 0);
        assert!(db
            .inlined_file_here(&inlined(1, 0, 0).digest)
            .await
            .unwrap()
            .is_none());
        // the layer takes its files with it
        let (layer, found) = db
            .inlined_file_here(&inlined(2, 0, 0).digest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((layer, found.offset), (two, 0));
        db.conn()
            .call(move |c| Ok(c.execute("DELETE FROM layers WHERE id = ?1", [&two])?))
            .await
            .unwrap();
        assert!(!db.has_inlined_files().await.unwrap());
    }

    /// An EROFS image made again says whether it has fs-verity: one without
    /// it does not keep the seal of the image it replaces, whether it is
    /// made by a commit or by a repair.
    #[tokio::test]
    async fn an_erofs_image_made_again_has_its_own_seal() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("db.sqlite")).await.unwrap();
        let key = LayerKey::Whole(Digest::of(Algorithm::Sha256, b"layer"));
        let toc = Digest::of(Algorithm::Sha256, b"t");
        let commit = |erofs: &str, sealed: bool| {
            let mut c = layer_commit(key, toc, None);
            c.record.erofs = Some(erofs.into());
            c.record.owners = Some("[]".into());
            c.sealed = sealed;
            c
        };
        db.commit_layers(vec![commit("sha256:a", true)], vec![])
            .await
            .unwrap();
        assert!(db.layers_sealed(&[key]).await.unwrap());
        db.commit_layers(vec![commit("sha256:b", false)], vec![])
            .await
            .unwrap();
        assert!(!db.layers_sealed(&[key]).await.unwrap());
        db.set_layer_sealed(&key, true).await.unwrap();
        assert!(db.layers_sealed(&[key]).await.unwrap());
        db.set_layer_sealed(&key, false).await.unwrap();
        assert!(!db.layers_sealed(&[key]).await.unwrap());
    }
}
