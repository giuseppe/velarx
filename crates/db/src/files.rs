// SPDX-License-Identifier: Apache-2.0
//! The files of the store: their records, the sizes they are checked against,
//! the inlined ones, and the chunks that locate them.

use super::*;
use velarx_types::digest::Algorithm;

/// The bytes the tables of files key a file by: those of its fs-verity
/// digest (32 for SHA-256, 64 for SHA-512: the length says the algorithm).
/// None for a text that is no fs-verity digest, which no row has.
pub fn file_key(digest: &str) -> Option<Vec<u8>> {
    Some(Digest::parse_fsverity(digest).ok()?.raw().to_vec())
}

/// [`file_key`] of a file to write: a text that is no fs-verity digest is an
/// error.
pub(crate) fn file_key_of(digest: &str) -> rusqlite::Result<Vec<u8>> {
    Digest::parse_fsverity(digest)
        .map(|d| d.raw().to_vec())
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

/// The algorithm whose digests have `len` bytes.
fn algorithm_of(len: usize) -> Option<Algorithm> {
    Algorithm::ALL.into_iter().find(|a| a.len() == len)
}

/// `raw` in lower case hexadecimal digits, after `out`.
fn push_hex(out: &mut String, raw: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in raw {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
}

/// The fs-verity digest of the file keyed by the bytes of the column `i`
/// (as `Digest` writes it, without making one: a lookup reads tens of
/// thousands).
pub(crate) fn file_digest_at(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<String> {
    let raw = row.get_ref(i)?.as_blob()?;
    let Some(alg) = algorithm_of(raw.len()) else {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            i,
            rusqlite::types::Type::Blob,
            format!("a file key of {} bytes is no digest", raw.len()).into(),
        ));
    };
    let mut out = String::with_capacity(19 + 2 * raw.len());
    out.push_str("fsverity-");
    out.push_str(alg.name());
    out.push_str("-12:");
    push_hex(&mut out, raw);
    Ok(out)
}

/// The content digest of the chunk keyed by the bytes of the column `i`.
fn chunk_digest_at(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Digest> {
    let raw = row.get_ref(i)?.as_blob()?;
    algorithm_of(raw.len())
        .and_then(|alg| Digest::from_bytes(alg, raw).ok())
        .ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                i,
                rusqlite::types::Type::Blob,
                format!("a chunk key of {} bytes is no digest", raw.len()).into(),
            )
        })
}

/// Forget the layer `key` if nothing uses it now, in the write transaction
/// `tx` (the verdict was made from an earlier read; the store lock is what
/// keeps a pull or a create from naming it since, and it is checked again
/// here: no image has it, no container keeps it): its files' references,
/// the repositories of its blob when no other layer is of that blob (a layer
/// of its TOC and one pulled whole may be), and its row, which the key of
/// `image_layers` refuses to delete while an image has it.  Whether it was
/// forgotten.  Its directory goes with the sweep of the collector, which
/// every removal of layers ends in.
pub fn forget_layer(tx: &rusqlite::Connection, key: &str) -> rusqlite::Result<bool> {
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
        "DELETE FROM file_refs WHERE layer = (SELECT n FROM layers WHERE id = ?1)",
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

/// The digests of the files the layer `key` references.
pub fn layer_file_digests(tx: &rusqlite::Connection, key: &str) -> rusqlite::Result<Vec<String>> {
    tx.prepare_cached(
        "SELECT file FROM file_refs WHERE layer = (SELECT n FROM layers WHERE id = ?1)",
    )?
    .query_map([key], |row| file_digest_at(row, 0))?
    .collect()
}

/// Forget, in the write transaction `tx`, the files of `digests` that no
/// layer references: their chunk locations and their rows.  The files whose
/// rows went, whose objects are to be removed next.
pub fn forget_unreferenced_files(
    tx: &rusqlite::Connection,
    digests: &[String],
) -> rusqlite::Result<Vec<String>> {
    let mut removed = Vec::new();
    let mut used = tx.prepare_cached("SELECT EXISTS (SELECT 1 FROM file_refs WHERE file = ?1)")?;
    let mut chunks = tx.prepare_cached("DELETE FROM chunk_locations WHERE file_digest = ?1")?;
    let mut files = tx.prepare_cached(
        "DELETE FROM files WHERE digest = ?1
             AND NOT EXISTS (SELECT 1 FROM file_refs WHERE file = ?1)",
    )?;
    for d in digests {
        let key = file_key_of(d)?;
        if used.query_row([&key], |row| row.get::<_, bool>(0))? {
            continue;
        }
        chunks.execute([&key])?;
        if files.execute([&key])? > 0 {
            removed.push(d.clone());
        }
    }
    Ok(removed)
}

impl Database {
    /// The files the layers reference, but for the layers `leaving`.
    pub async fn referenced_files(
        &self,
        leaving: std::collections::HashSet<String>,
    ) -> DbResult<std::collections::HashSet<String>> {
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT l.id, r.file FROM file_refs r JOIN layers l ON l.n = r.layer",
                )?;
                let mut digests = std::collections::HashSet::new();
                for row in stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, file_digest_at(row, 1)?))
                })? {
                    let (layer, file) = row?;
                    if !leaving.contains(&layer) {
                        digests.insert(file);
                    }
                }
                Ok(digests)
            })
            .await?)
    }

    /// The digests of every file the store has a row for.
    pub async fn file_digests(&self) -> DbResult<Vec<String>> {
        Ok(self
            .conn
            .call(|conn| {
                let mut stmt = conn.prepare("SELECT digest FROM files")?;
                let rows = stmt
                    .query_map([], |row| file_digest_at(row, 0))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?)
    }

    /// List all files
    pub async fn list_files(&self) -> DbResult<Vec<FileRecord>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare("SELECT digest, size, checked FROM files")?;
            let files = stmt
                .query_map([], |row| {
                    Ok(FileRecord {
                        digest: file_digest_at(row, 0)?,
                        size: row.get(1)?,
                        checked: row.get(2)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(files)
        })
        .await
    }

    /// Where the chunk can be found (the file digest and offset): in a file
    /// that has it.
    pub async fn get_chunk_location(
        &self,
        chunk_digest: &Digest,
    ) -> DbResult<Option<ChunkLocation>> {
        Ok(self
            .get_chunk_locations_batch(std::slice::from_ref(chunk_digest))
            .await?
            .remove(chunk_digest))
    }

    /// Batch get chunk locations (much faster than individual calls)
    /// Returns a HashMap from chunk_digest to ChunkLocation
    pub async fn get_chunk_locations_batch(
        &self,
        chunk_digests: &[Digest],
    ) -> DbResult<std::collections::HashMap<Digest, ChunkLocation>> {
        if chunk_digests.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let chunk_digests = chunk_digests.to_vec();
        self.call(move |conn| {
                let mut result = std::collections::HashMap::new();
                // SQLite has a limit on query parameters, so batch in groups
                const BATCH_SIZE: usize = 500;
                for batch in chunk_digests.chunks(BATCH_SIZE) {
                    let placeholders: String = batch.iter().map(|_| "?").collect::<Vec<_>>().join(",");
                    let query = format!(
                        "SELECT chunk_digest, file_digest, offset, size FROM chunk_locations WHERE chunk_digest IN ({})",
                        placeholders
                    );
                    let mut stmt = conn.prepare(&query)?;
                    let rows = stmt.query_map(rusqlite::params_from_iter(batch.iter().map(Digest::raw)), |row| {
                        Ok(ChunkLocation {
                            chunk_digest: chunk_digest_at(row, 0)?,
                            file_digest: file_digest_at(row, 1)?,
                            offset: row.get::<_, i64>(2)? as u64,
                            size: row.get::<_, i64>(3)? as u64,
                        })
                    })?;
                    for row in rows {
                        let loc = row?;
                        result.insert(loc.chunk_digest, loc);
                    }
                }
                Ok(result)
            })
            .await
    }

    /// The objects of the files `digests` that are recorded, asked by
    /// batches.
    pub(crate) async fn file_objects_here(
        &self,
        digests: Vec<String>,
    ) -> DbResult<std::collections::HashMap<String, Object>> {
        const BATCH: usize = 500;
        Ok(self
            .conn
            .call(move |conn| {
                let mut out = std::collections::HashMap::new();
                // (a name that is not a digest is not an object)
                let keys: Vec<(Vec<u8>, String)> = digests
                    .into_iter()
                    .filter_map(|d| Some((file_key(&d)?, d)))
                    .collect();
                for batch in keys.chunks(BATCH) {
                    let marks = vec!["?"; batch.len()].join(",");
                    let mut stmt = conn.prepare_cached(&format!(
                        "SELECT digest, checked FROM files WHERE digest IN ({marks})"
                    ))?;
                    let rows = stmt.query_map(
                        rusqlite::params_from_iter(batch.iter().map(|(k, _)| k)),
                        |r| Ok((file_digest_at(r, 0)?, r.get::<_, bool>(1)?)),
                    )?;
                    for row in rows {
                        let (verity, checked) = row?;
                        out.insert(verity.clone(), Object { verity, checked });
                    }
                }
                Ok(out)
            })
            .await?)
    }

    /// Whether an image of this store holds any file itself.
    pub(crate) async fn has_inlined_files_here(&self) -> DbResult<bool> {
        Ok(self
            .conn
            .call(|conn| {
                Ok(
                    conn.query_row("SELECT EXISTS (SELECT 1 FROM inlined_files)", [], |r| {
                        r.get(0)
                    })?,
                )
            })
            .await?)
    }

    /// The layer of this store whose EROFS image holds the file `digest`,
    /// and where in the image: of several, always the same one (the first
    /// by its id).
    pub(crate) async fn inlined_file_here(
        &self,
        digest: &str,
    ) -> DbResult<Option<(LayerKey, InlinedFile)>> {
        let digest = digest.to_string();
        let Some(key) = file_key(&digest) else {
            return Ok(None);
        };
        Ok(self
            .conn
            .call(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT l.id, i.offset, i.size FROM inlined_files i
                         JOIN layers l ON l.n = i.layer
                         WHERE i.file_digest = ?1 ORDER BY l.id LIMIT 1",
                        [&key],
                        |r| {
                            Ok((
                                r.get(0)?,
                                InlinedFile {
                                    digest: digest.clone(),
                                    offset: r.get::<_, i64>(1)? as u64,
                                    size: r.get::<_, i64>(2)? as u64,
                                },
                            ))
                        },
                    )
                    .optional()?)
            })
            .await?)
    }

    /// The files the EROFS image of the layer holds, as `inlined_files`
    /// records them.
    pub(crate) async fn layer_inlined_files_here(
        &self,
        key: &LayerKey,
    ) -> DbResult<Vec<InlinedFile>> {
        let key = *key;
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare_cached(
                    "SELECT file_digest, offset, size FROM inlined_files
                     WHERE layer = (SELECT n FROM layers WHERE id = ?1) ORDER BY offset",
                )?;
                let files = stmt
                    .query_map([&key], |r| {
                        Ok(InlinedFile {
                            digest: file_digest_at(r, 0)?,
                            offset: r.get::<_, i64>(1)? as u64,
                            size: r.get::<_, i64>(2)? as u64,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                Ok(files)
            })
            .await?)
    }

    /// The first of the files `(digest, size)` that the store records with
    /// another size: its digest, the size the store has and the one given.
    /// A digest names one content, which has one size.
    pub async fn file_size_conflict(
        &self,
        files: Vec<(String, u64)>,
    ) -> DbResult<Option<(String, u64, u64)>> {
        const BATCH: usize = 500;
        Ok(self
            .conn
            .call(move |conn| {
                // (a name that is not a digest is no file of the store)
                let files: Vec<(Vec<u8>, String, u64)> = files
                    .into_iter()
                    .filter_map(|(d, size)| Some((file_key(&d)?, d, size)))
                    .collect();
                for batch in files.chunks(BATCH) {
                    let marks = vec!["?"; batch.len()].join(",");
                    let mut stmt = conn.prepare_cached(&format!(
                        "SELECT digest, size FROM files WHERE digest IN ({marks})"
                    ))?;
                    let stored = stmt
                        .query_map(
                            rusqlite::params_from_iter(batch.iter().map(|f| &f.0)),
                            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u64>(1)?)),
                        )?
                        .collect::<Result<std::collections::HashMap<_, _>, _>>()?;
                    let conflict = batch.iter().find_map(|(key, digest, size)| {
                        let held = *stored.get(key)?;
                        (held != *size).then(|| (digest.clone(), held, *size))
                    });
                    if conflict.is_some() {
                        return Ok(conflict);
                    }
                }
                Ok(None)
            })
            .await?)
    }

    /// The objects of all the files of this store.
    pub async fn all_file_objects(&self) -> DbResult<std::collections::HashMap<String, Object>> {
        Ok(self
            .conn
            .call(|conn| {
                let mut stmt = conn.prepare("SELECT digest, checked FROM files")?;
                let rows =
                    stmt.query_map([], |r| Ok((file_digest_at(r, 0)?, r.get::<_, bool>(1)?)))?;
                let mut out = std::collections::HashMap::new();
                for row in rows {
                    let (verity, checked) = row?;
                    out.insert(verity.clone(), Object { verity, checked });
                }
                Ok(out)
            })
            .await?)
    }

    /// Forget files whose objects are gone: the layers' references to them,
    /// their rows and the chunks they hold.
    pub async fn delete_files(&self, digests: Vec<String>) -> DbResult<()> {
        if digests.is_empty() {
            return Ok(());
        }
        self.call(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            {
                let mut refs = tx.prepare_cached("DELETE FROM file_refs WHERE file = ?1")?;
                let mut chunks =
                    tx.prepare_cached("DELETE FROM chunk_locations WHERE file_digest = ?1")?;
                let mut files = tx.prepare_cached("DELETE FROM files WHERE digest = ?1")?;
                for d in &digests {
                    let key = file_key_of(d)?;
                    refs.execute([&key])?;
                    chunks.execute([&key])?;
                    files.execute([&key])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Record files of the store (their layers are recorded after).
    pub async fn record_files(&self, files: Vec<FileRecord>) -> DbResult<()> {
        if files.is_empty() {
            return Ok(());
        }
        self.call(move |conn| {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                for file in &files {
                    tx.execute(
                        "INSERT INTO files (digest, size, checked) VALUES (?1, ?2, ?3)
                         ON CONFLICT(digest) DO UPDATE SET checked = files.checked OR excluded.checked",
                        rusqlite::params![file_key_of(&file.digest)?, file.size, file.checked],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_types::digest::Algorithm;

    /// A file key read back is the digest as it is written, of either
    /// algorithm, and a key of another length is an error of the row.
    #[test]
    fn a_file_key_reads_back_as_its_digest() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        for alg in Algorithm::ALL {
            let d = Digest::of(alg, b"x").as_fsverity();
            let read = c
                .query_row("SELECT ?1", [file_key(&d.to_string()).unwrap()], |r| {
                    file_digest_at(r, 0)
                })
                .unwrap();
            assert_eq!(read, d.to_string());
        }
        assert!(c
            .query_row("SELECT x'0102'", [], |r| file_digest_at(r, 0))
            .is_err());
    }

    /// The files of a table are checked against the store many at a time:
    /// the first that the store has with another size, in whichever query.
    #[tokio::test]
    async fn a_file_the_store_has_with_another_size_is_found() {
        let db = Database::open_in_memory().await.unwrap();
        let digest = |i: u64| format!("fsverity-sha256-12:{i:064x}");
        let files: Vec<(String, u64)> = (0..1200).map(|i| (digest(i), i)).collect();
        assert_eq!(db.file_size_conflict(files.clone()).await.unwrap(), None);
        let record = |i: u64, size: i64| FileRecord {
            digest: digest(i),
            size,
            checked: false,
        };
        db.record_files(vec![record(3, 3), record(700, 70), record(1100, 11)])
            .await
            .unwrap();
        assert_eq!(
            db.file_size_conflict(files.clone()).await.unwrap(),
            Some((digest(700), 70, 700))
        );
        assert_eq!(
            db.file_size_conflict(files[..700].to_vec()).await.unwrap(),
            None
        );
    }

    /// A chunk that two files have is found while one of them is there.
    #[tokio::test]
    async fn a_chunk_of_two_files_is_found_while_one_is_there() {
        use crate::{ChunkLocation, LayerCommit, LayerKey};
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db.sqlite")).await.unwrap();
        let sha = |s: &str| Digest::of(Algorithm::Sha256, s.as_bytes());
        let old = format!("fsverity-sha256-12:{}", "0d".repeat(32));
        let new = format!("fsverity-sha256-12:{}", "1e".repeat(32));
        let commit = |n: &str, file: &str, chunks: &[&str]| LayerCommit {
            record: LayerRecord {
                stream_size: Some(1),
                inline: 0,
                key: LayerKey::Whole(sha(n)),
                blob: None,
                diff_id: Some(sha(n)),
                other_diff_id: None,
                size: 1,
                status: crate::LayerStatus::Ready,
                created_at: "2026-01-01T00:00:00Z".into(),
                registry_ref: None,
                erofs: None,
                owners: None,
            },
            files: vec![FileRecord {
                digest: file.into(),
                size: 10,
                checked: false,
            }],
            chunks: chunks
                .iter()
                .enumerate()
                .map(|(i, c)| ChunkLocation {
                    chunk_digest: sha(c),
                    file_digest: file.into(),
                    offset: i as u64 * 5,
                    size: 5,
                })
                .collect(),
            toc_digest: Digest::of(Algorithm::Sha256, b"json"),
            tarsplit: None,
            blob_checked: false,
            sealed: false,
            inlined: Vec::new(),
        };
        // the old file is c1 c2; the new one c1 c3, committed after it
        db.commit_layers(
            vec![
                commit("old", &old, &["c1", "c2"]),
                commit("new", &new, &["c1", "c3"]),
            ],
            vec![],
        )
        .await
        .unwrap();
        // several in one call, the missing as none
        let found = db
            .get_chunk_locations_batch(&[sha("c3"), sha("c9"), sha("c2")])
            .await
            .unwrap();
        let files: Vec<Option<&str>> = [sha("c3"), sha("c9"), sha("c2")]
            .iter()
            .map(|d| found.get(d).map(|l| l.file_digest.as_str()))
            .collect();
        assert_eq!(files, [Some(new.as_str()), None, Some(old.as_str())]);
        // a file is forgotten: c1 stays where the other has it
        db.delete_files(vec![new.clone()]).await.unwrap();
        let at = db.get_chunk_location(&sha("c1")).await.unwrap().unwrap();
        assert_eq!(at.file_digest, old);
        assert!(db.get_chunk_location(&sha("c3")).await.unwrap().is_none());
    }

    /// The rows of one layer are found by an index: a commit and the
    /// deletion of a layer do not scan the table of every layer's files.
    #[tokio::test]
    async fn the_inlined_files_of_a_layer_are_found_by_an_index() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("db.sqlite")).await.unwrap();
        for sql in [
            "DELETE FROM inlined_files WHERE layer = ?1",
            "SELECT file_digest, offset, size FROM inlined_files WHERE layer = ?1",
        ] {
            let plan: String = db
                .call(move |c| {
                    Ok(c.query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [1], |r| r.get(3))?)
                })
                .await
                .unwrap();
            assert!(plan.contains("idx_inlined_files_layer"), "{sql}: {plan}");
        }
    }
}
