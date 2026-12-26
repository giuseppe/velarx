// SPDX-License-Identifier: Apache-2.0
//! The files of the store: their records, the sizes they are checked against,
//! the inlined ones, and the chunks that locate them.

use super::*;
use velarx_types::digest::{Algorithm, Kind};

/// The kinds of the digests a key of the tables of files holds, by the tag
/// byte before the digest: the fs-verity digests of the files (the store's
/// own) and the content digests of the chunks (those an image names, of
/// whichever algorithm it chose).  The length of a digest does not say its
/// algorithm (two of one length), nor the blocks of an fs-verity digest:
/// the tag does, one byte a key (2.9% of the tables of files, measured on
/// the rows of eight images).  A new kind is a new tag; a tag is never
/// given to another kind.
const KEY_KINDS: [(u8, Kind); 4] = [
    (
        1,
        Kind::FsVerity {
            alg: Algorithm::Sha256,
            log_block: 12,
        },
    ),
    (
        2,
        Kind::FsVerity {
            alg: Algorithm::Sha512,
            log_block: 12,
        },
    ),
    (3, Kind::Content(Algorithm::Sha256)),
    (4, Kind::Content(Algorithm::Sha512)),
];

/// The key of the digest `raw` of kind `kind`: its tag, then its bytes.
fn key(kind: Kind, raw: &[u8]) -> Vec<u8> {
    let (tag, _) = KEY_KINDS
        .iter()
        .find(|(_, k)| *k == kind)
        .expect("every kind of digest has a tag");
    let mut key = Vec::with_capacity(1 + raw.len());
    key.push(*tag);
    key.extend_from_slice(raw);
    key
}

/// The key of the digest `d`.
pub(crate) fn digest_key(d: &Digest) -> Vec<u8> {
    key(d.kind(), d.raw())
}

/// The kind and the bytes of the digest of the key in the column `i`.
fn key_at<'r>(row: &'r rusqlite::Row<'_>, i: usize) -> rusqlite::Result<(Kind, &'r [u8])> {
    let key = row.get_ref(i)?.as_blob()?;
    key.split_first()
        .and_then(|(tag, raw)| {
            let (_, kind) = KEY_KINDS.iter().find(|(t, _)| t == tag)?;
            (raw.len() == kind.alg().len()).then_some((*kind, raw))
        })
        .ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                i,
                rusqlite::types::Type::Blob,
                format!("a key of {} bytes is no digest", key.len()).into(),
            )
        })
}

/// The bytes the tables of files key a file by: the tag of the kind of its
/// fs-verity digest, then the bytes of the digest.  None for a text that is no fs-verity digest,
/// which no row has.
pub fn file_key(digest: &str) -> Option<Vec<u8>> {
    Some(digest_key(&Digest::parse_fsverity(digest).ok()?))
}

/// [`file_key`] of a file to write: a text that is no fs-verity digest is an
/// error.
pub(crate) fn file_key_of(digest: &str) -> rusqlite::Result<Vec<u8>> {
    Digest::parse_fsverity(digest)
        .map(|d| digest_key(&d))
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

/// `raw` in lower case hexadecimal digits, after `out`.
fn push_hex(out: &mut String, raw: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in raw {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
}

/// The fs-verity digest of the file keyed by the column `i` (as `Digest`
/// writes it, without making one: a lookup reads tens of thousands).
pub(crate) fn file_digest_at(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<String> {
    let (kind, raw) = key_at(row, i)?;
    let Kind::FsVerity { alg, log_block } = kind else {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            i,
            rusqlite::types::Type::Blob,
            format!("the key of a file is a digest of {kind:?}").into(),
        ));
    };
    let mut out = String::with_capacity(24 + 2 * raw.len());
    out.push_str("fsverity-");
    out.push_str(alg.name());
    out.push('-');
    out.push_str(&log_block.to_string());
    out.push(':');
    push_hex(&mut out, raw);
    Ok(out)
}

/// The content digest of the chunk keyed by the column `i`.
fn chunk_digest_at(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Digest> {
    let (kind, raw) = key_at(row, i)?;
    Digest::with_kind(kind, raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Blob, e.into())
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
        let leaving = serde_json::to_string(&leaving).map_err(|e| other(e.to_string()))?;
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare_cached(
                    "SELECT DISTINCT file FROM file_refs WHERE layer NOT IN
                         (SELECT n FROM layers WHERE id IN (SELECT value FROM json_each(?1)))",
                )?;
                let digests = stmt
                    .query_map([leaving], |row| file_digest_at(row, 0))?
                    .collect::<rusqlite::Result<_>>()?;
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
            let keys: Vec<Vec<u8>> = chunk_digests.iter().map(digest_key).collect();
            let keys: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
            let rows = query_in(
                conn,
                "SELECT chunk_digest, file_digest, offset, size FROM chunk_locations
                 WHERE chunk_digest IN ({marks})",
                &keys,
                |row| {
                    Ok(ChunkLocation {
                        chunk_digest: chunk_digest_at(row, 0)?,
                        file_digest: file_digest_at(row, 1)?,
                        offset: row.get::<_, i64>(2)? as u64,
                        size: row.get::<_, i64>(3)? as u64,
                    })
                },
            )?;
            Ok(rows.into_iter().map(|l| (l.chunk_digest, l)).collect())
        })
        .await
    }

    /// The objects of the files `digests` that are recorded, asked by
    /// batches.
    pub(crate) async fn file_objects_here(
        &self,
        digests: Vec<String>,
    ) -> DbResult<std::collections::HashMap<String, Object>> {
        // (a name that is not a digest is not an object)
        let wanted: Vec<Vec<u8>> = digests.iter().filter_map(|d| file_key(d)).collect();
        Ok(self
            .conn
            .call(move |conn| {
                let keys: Vec<&[u8]> = wanted.iter().map(Vec::as_slice).collect();
                let rows = query_in(
                    conn,
                    "SELECT digest, checked FROM files WHERE digest IN ({marks})",
                    &keys,
                    |r| Ok((file_digest_at(r, 0)?, r.get::<_, bool>(1)?)),
                )?;
                Ok(rows
                    .into_iter()
                    .map(|(verity, checked)| (verity.clone(), Object { verity, checked }))
                    .collect())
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
        // (a name that is not a digest is no file of the store)
        let files: Vec<(Vec<u8>, String, u64)> = files
            .into_iter()
            .filter_map(|(d, size)| Some((file_key(&d)?, d, size)))
            .collect();
        Ok(self
            .conn
            .call(move |conn| {
                let keys: Vec<&[u8]> = files.iter().map(|f| f.0.as_slice()).collect();
                let stored: std::collections::HashMap<Vec<u8>, u64> = query_in(
                    conn,
                    "SELECT digest, size FROM files WHERE digest IN ({marks})",
                    &keys,
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?
                .into_iter()
                .collect();
                Ok(files.into_iter().find_map(|(key, digest, size)| {
                    let held = *stored.get(&key)?;
                    (held != size).then_some((digest, held, size))
                }))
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

    /// A key read back is the digest it was made of, of either kind and
    /// either algorithm; a tag of no kind, a digest of another length than
    /// its tag says, and the key of a chunk read as a file are errors of the
    /// row.
    #[test]
    fn a_key_reads_back_as_its_digest() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        let read = |key: &[u8], f: &dyn Fn(&rusqlite::Row<'_>) -> rusqlite::Result<String>| {
            c.query_row("SELECT ?1", [key], |r| f(r))
        };
        for alg in Algorithm::ALL {
            let content = Digest::of(alg, b"x");
            let verity = content.as_fsverity();
            let file = file_key(&verity.to_string()).unwrap();
            assert_eq!(file.len(), 1 + alg.len());
            assert_eq!(
                read(&file, &|r| file_digest_at(r, 0)).unwrap(),
                verity.to_string()
            );
            let chunk = digest_key(&content);
            assert_ne!(chunk[0], file[0]);
            assert_eq!(
                read(&chunk, &|r| chunk_digest_at(r, 0).map(|d| d.to_string())).unwrap(),
                content.to_string()
            );
            assert!(read(&chunk, &|r| file_digest_at(r, 0)).is_err());
        }
        let mut no_kind = digest_key(&Digest::of(Algorithm::Sha256, b"x"));
        no_kind[0] = 0;
        assert!(read(&no_kind, &|r| file_digest_at(r, 0)).is_err());
        assert!(read(&[1, 2], &|r| file_digest_at(r, 0)).is_err());
        assert!(read(&[], &|r| file_digest_at(r, 0)).is_err());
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
