// SPDX-License-Identifier: Apache-2.0
//! What a pull records: the signatures it was pulled with, where its blobs
//! come from, the commit of a whole pull in one transaction, and the store
//! it saw.

use super::*;

impl Database {
    /// Record that the image of manifest `digest` was pulled by
    /// `reference`, with the signatures found (JSON, `signatures`); a pull
    /// by the same reference replaces it.
    pub async fn set_pulled_image(
        &self,
        digest: &Digest,
        reference: &str,
        signatures: Vec<u8>,
    ) -> DbResult<()> {
        let (digest, reference) = (*digest, reference.to_string());
        self.conn
            .call(move |conn| {
                // (a pull that finds the same record writes nothing)
                conn.execute(
                    "INSERT INTO pulled_images (manifest_digest, reference, signatures)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(manifest_digest, reference)
                     DO UPDATE SET signatures = excluded.signatures
                     WHERE signatures IS NOT excluded.signatures",
                    rusqlite::params![digest, reference, signatures],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// The pulls of the image of manifest `digest`: the references and
    /// the signatures.
    pub async fn pulled_image(&self, digest: &Digest) -> DbResult<Vec<(String, Vec<u8>)>> {
        let digest = *digest;
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare_cached(
                    "SELECT reference, signatures FROM pulled_images WHERE manifest_digest = ?1
                     ORDER BY reference",
                )?;
                let rows = stmt
                    .query_map([&digest], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?)
    }

    /// The signatures kept with the pulls of `reference`: a manifest digest
    /// (the pulls of that image), or a name with a tag (the pulls of it, also
    /// by a digest).  For each manifest digest, its `os/arch` (as the
    /// configuration of the stored image says) and the signatures of all
    /// its pulls (JSON, `signatures`), at most `limit` digests, those first
    /// pulled last.
    pub async fn signed_pulls(&self, reference: &str, limit: usize) -> DbResult<Vec<SignedPull>> {
        let reference = reference.to_string();
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare_cached(
                    "SELECT p.manifest_digest, p.signatures,
                            json_extract(i.config, '$.os') || '/'
                                || json_extract(i.config, '$.architecture')
                     FROM pulled_images p
                     LEFT JOIN images i ON i.manifest_digest = p.manifest_digest
                     WHERE p.manifest_digest = ?1 OR p.reference = ?1
                        OR substr(p.reference, 1, length(?1) + 1) = ?1 || '@'
                     ORDER BY p.rowid DESC",
                )?;
                let rows = stmt
                    .query_map([&reference], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut out: std::collections::BTreeMap<String, SignedPull> = Default::default();
                for (digest, signatures, platform) in rows {
                    if out.len() < limit || out.contains_key(&digest) {
                        out.entry(digest.clone())
                            .or_insert_with(|| SignedPull {
                                digest,
                                platform,
                                signatures: Vec::new(),
                            })
                            .signatures
                            .push(signatures);
                    }
                }
                Ok(out.into_values().collect())
            })
            .await?)
    }

    /// Remember that a registry has these blobs in a repository.
    pub async fn add_blob_sources(&self, sources: Vec<BlobSource>) -> DbResult<()> {
        self.conn
            .call(move |conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                for source in &sources {
                    add_blob_source(&tx, source)?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// The repositories of `registry` known to have `digest`.
    pub async fn blob_sources(&self, digest: &Digest, registry: &str) -> DbResult<Vec<String>> {
        let (digest, registry) = (digest.to_string(), registry.to_string());
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare_cached(
                    "SELECT repository FROM blob_sources WHERE digest = ?1 AND registry = ?2
                     ORDER BY rowid DESC",
                )?;
                let rows = stmt.query_map([&digest, &registry], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
            })
            .await?)
    }

    /// Record a whole pull in one transaction: the layers with their files,
    /// references and chunks, the image, its layers and its tags.  Nothing of
    /// the pull is visible before it commits.
    pub async fn commit_pull(&self, pull: PullCommit) -> DbResult<()> {
        self.call(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            for layer in &pull.layers {
                commit_layer(&tx, layer)?;
            }
            write_image(&tx, &pull)?;
            if let Some(seen) = &pull.seen {
                record_store_seen(&tx, seen)?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// The store in another process this engine wrote to, and the last
    /// generation it recorded: none for a store of this process.
    pub async fn store_seen(&self) -> DbResult<Option<StoreSeen>> {
        self.call(|conn| Ok(read_store_seen(conn)?)).await
    }

    /// Record the store in another process that was found, with the
    /// generation it has, as an engine does when it adopts a store or
    /// reconciles one that went back.
    pub async fn set_store_seen(&self, seen: StoreSeen) -> DbResult<()> {
        self.call(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT OR REPLACE INTO store_settings (key, value) VALUES (?1, ?2), (?3, ?4)",
                rusqlite::params![
                    STORE_REMOTE,
                    seen.store,
                    STORE_GENERATION,
                    seen.generation.to_string()
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

/// The image of a pull, its layers, the blobs' repositories, the names it
/// is given and the references it was pulled by, in the transaction of the
/// pull.
pub(super) fn write_image(tx: &rusqlite::Transaction, pull: &PullCommit) -> rusqlite::Result<()> {
    let image = &pull.image;
    // (an image pulled again has the layers of this pull: the same
    // descriptor may have taken the other route, whole or by its TOC, and
    // be another layer; an image made again from the same configuration
    // has the manifest and the layers of the last one made, the one its
    // new names ask for; a row that was changed in the store since is
    // written again whole)
    tx.execute(
        "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET
             manifest_digest = excluded.manifest_digest, manifest = excluded.manifest,
             config_digest = excluded.config_digest, config = excluded.config",
        rusqlite::params![
            image.id,
            image.manifest_digest,
            image.config_digest,
            image.manifest,
            image.config,
            image.created_at,
        ],
    )?;
    for (index, key) in pull.image_layers.iter().enumerate() {
        tx.execute(
            "INSERT OR REPLACE INTO image_layers (image_id, layer_id, layer_index)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![image.id, key, index as i32],
        )?;
    }
    // (without layers, the names are added to an image that has its own)
    if !pull.image_layers.is_empty() {
        tx.execute(
            "DELETE FROM image_layers WHERE image_id = ?1 AND layer_index >= ?2",
            rusqlite::params![image.id, pull.image_layers.len() as i64],
        )?;
    }
    for source in &pull.sources {
        add_blob_source(tx, source)?;
    }
    for tag in &pull.tags {
        // A name is an image's or a manifest list's.
        tx.execute(
            "DELETE FROM manifest_list_names WHERE repository = ?1 AND tag = ?2",
            rusqlite::params![tag.repository, tag.tag],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO image_tags (repository, tag, image_id)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![tag.repository, tag.tag, tag.image_id],
        )?;
    }
    for (repository, digest) in &pull.digest_names {
        tx.execute(
            "INSERT OR REPLACE INTO image_digest_names (repository, digest, image_id)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![repository, digest, image.id],
        )?;
    }
    for (reference, signatures) in &pull.pulled {
        tx.execute(
            "INSERT OR REPLACE INTO pulled_images (manifest_digest, reference, signatures)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![image.manifest_digest, reference, signatures],
        )?;
    }
    Ok(())
}

/// The most repositories of one registry remembered for a blob, the last
/// ones it was seen in: a pusher is told no more than this anyway.
const BLOB_SOURCES_KEPT: usize = 5;

/// Record that `source.repository` has the blob, as the latest of its
/// registry (nothing is written when it already is), and forget the
/// repositories past the [`BLOB_SOURCES_KEPT`] latest.
pub(super) fn add_blob_source(
    tx: &rusqlite::Transaction,
    source: &BlobSource,
) -> rusqlite::Result<()> {
    let params = rusqlite::params![source.digest, source.registry, source.repository];
    // (REPLACE gives the row a new rowid, which is the order they are read in)
    let recorded = tx
        .prepare_cached(
            "INSERT OR REPLACE INTO blob_sources (digest, registry, repository)
             SELECT ?1, ?2, ?3 WHERE ?3 IS NOT
                 (SELECT repository FROM blob_sources WHERE digest = ?1 AND registry = ?2
                  ORDER BY rowid DESC LIMIT 1)",
        )?
        .execute(params)?;
    if recorded > 0 {
        tx.prepare_cached(
            "DELETE FROM blob_sources WHERE rowid IN
                 (SELECT rowid FROM blob_sources WHERE digest = ?1 AND registry = ?2
                  ORDER BY rowid DESC LIMIT -1 OFFSET ?3)",
        )?
        .execute(rusqlite::params![
            source.digest,
            source.registry,
            BLOB_SOURCES_KEPT as i64
        ])?;
    }
    Ok(())
}

/// The settings that name the store in another process and the last
/// generation of this engine in it.
const STORE_REMOTE: &str = "store.remote";

const STORE_GENERATION: &str = "store.generation";

/// The store in another process recorded, and its last generation.
fn read_store_seen(conn: &rusqlite::Connection) -> rusqlite::Result<Option<StoreSeen>> {
    let get = |key: &str| -> rusqlite::Result<Option<String>> {
        conn.query_row(
            "SELECT value FROM store_settings WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()
    };
    let Some(store) = get(STORE_REMOTE)? else {
        return Ok(None);
    };
    let generation = get(STORE_GENERATION)?
        .and_then(|g| g.parse().ok())
        .unwrap_or(0);
    Ok(Some(StoreSeen { store, generation }))
}

/// What a pull records of the store that made its layers durable: its id,
/// the first time, and the generation, never less than before.
fn record_store_seen(
    tx: &rusqlite::Transaction<'_>,
    seen: &StoreSeen,
) -> Result<(), velarx_types::SqlError> {
    let recorded = read_store_seen(tx)?;
    let generation = velarx_reconcile_core::record(
        recorded.as_ref().map_or(0, |r| r.generation),
        seen.generation,
    );
    tx.execute(
        "INSERT OR IGNORE INTO store_settings (key, value) VALUES (?1, ?2)",
        rusqlite::params![STORE_REMOTE, seen.store],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO store_settings (key, value) VALUES (?1, ?2)",
        rusqlite::params![STORE_GENERATION, generation.to_string()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{data_version, m_digest};
    use velarx_types::digest::Algorithm;

    /// The repositories of a blob are the latest it was seen in, the latest
    /// first and no more than [`BLOB_SOURCES_KEPT`] a registry; seeing the
    /// latest again writes nothing.
    #[tokio::test]
    async fn only_the_latest_repositories_of_a_blob_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        let other = Database::open(&path).await.unwrap();
        let digest = m_digest();
        let source = |registry: &str, i: usize| BlobSource {
            digest,
            registry: registry.into(),
            repository: format!("r{i}"),
        };
        let names = |from: &[usize]| from.iter().map(|i| format!("r{i}")).collect::<Vec<_>>();
        db.add_blob_sources(vec![source("b", 0)]).await.unwrap();
        for i in 0..BLOB_SOURCES_KEPT + 4 {
            db.add_blob_sources(vec![source("a", i)]).await.unwrap();
        }
        let mut latest: Vec<usize> = (4..BLOB_SOURCES_KEPT + 4).rev().collect();
        assert_eq!(db.blob_sources(&digest, "a").await.unwrap(), names(&latest));
        // (the other registry has its own)
        assert_eq!(db.blob_sources(&digest, "b").await.unwrap(), names(&[0]));
        // one seen again is the latest again
        db.add_blob_sources(vec![source("a", 4)]).await.unwrap();
        latest.retain(|&i| i != 4);
        latest.insert(0, 4);
        assert_eq!(db.blob_sources(&digest, "a").await.unwrap(), names(&latest));
        let before = data_version(&other).await;
        db.add_blob_sources(vec![source("a", 4)]).await.unwrap();
        assert_eq!(data_version(&other).await, before);
    }

    /// The signatures of a pull are found by the digest of its manifest, and
    /// by its name and tag (also when it was pulled by a digest as well), not
    /// by the name of another tag or of a longer one; each manifest comes
    /// with the platform of its image, when the image is stored.
    #[tokio::test]
    async fn signed_pulls_are_found_by_digest_and_by_name() {
        let db = Database::open_in_memory().await.unwrap();
        let (m, n) = (m_digest(), Digest::of(Algorithm::Sha256, b"n"));
        db.insert_image(&ImageRecord {
            id: "img".into(),
            manifest_digest: m,
            config_digest: Digest::of(Algorithm::Sha256, b"c"),
            config: r#"{"os": "linux", "architecture": "arm64"}"#.into(),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        for (digest, reference, sigs) in [
            (&m, "r.io/a:1", "one"),
            (&m, "r.io/a:1@sha256:00", "two"),
            (&m, "r.io/a:2", "three"),
            (&n, "r.io/a:10", "four"),
            (&n, "r.io/a:1", "five"),
        ] {
            db.set_pulled_image(digest, reference, sigs.as_bytes().to_vec())
                .await
                .unwrap();
        }
        let by_name = db.signed_pulls("r.io/a:1", 8).await.unwrap();
        let shown: Vec<(String, Option<String>, Vec<String>)> = by_name
            .into_iter()
            .map(|p| {
                let mut sigs: Vec<String> = p
                    .signatures
                    .into_iter()
                    .map(|s| String::from_utf8(s).unwrap())
                    .collect();
                sigs.sort();
                (p.digest, p.platform, sigs)
            })
            .collect();
        let mut want = vec![
            (
                m.to_string(),
                Some("linux/arm64".to_string()),
                vec!["one".to_string(), "two".to_string()],
            ),
            (n.to_string(), None, vec!["five".to_string()]),
        ];
        want.sort();
        assert_eq!(shown, want);
        // by the digest: every pull of that manifest
        let by_digest = db.signed_pulls(&m.to_string(), 8).await.unwrap();
        assert_eq!(by_digest.len(), 1);
        assert_eq!(by_digest[0].signatures.len(), 3);
        // (the limit keeps the digest pulled last)
        let last = db.signed_pulls("r.io/a:1", 1).await.unwrap();
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].digest, n.to_string());
        assert!(db.signed_pulls("r.io/b:1", 8).await.unwrap().is_empty());
    }

    /// The name `repository@digest` of a pull by digest names the image
    /// (it is not dangling), is found by that name only, is in its history,
    /// moves to another image given it (podman: a name is of one image) and
    /// goes with the image.
    #[tokio::test]
    async fn an_image_pulled_by_digest_has_its_repository() {
        let db = Database::open_in_memory().await.unwrap();
        for id in ["img", "other"] {
            db.insert_image(&ImageRecord {
                id: id.into(),
                manifest_digest: Digest::of(Algorithm::Sha256, format!("m{id}").as_bytes()),
                config_digest: Digest::of(Algorithm::Sha256, format!("c{id}").as_bytes()),
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        }
        let history = |tags: Vec<ImageTag>| -> Vec<String> {
            tags.into_iter()
                .map(|t| format!("{}{}", t.repository, t.tag))
                .collect()
        };
        assert!(!db.image_is_named("img").await.unwrap());
        db.insert_image_digest_name("r.io/a", &m_digest(), "img")
            .await
            .unwrap();
        db.insert_image_digest_name("r.io/a", &m_digest(), "img")
            .await
            .unwrap();
        assert!(db.image_is_named("img").await.unwrap());
        assert_eq!(
            db.get_digest_names_for_image("img").await.unwrap(),
            [("r.io/a".to_string(), m_digest())]
        );
        assert_eq!(
            db.get_image_by_digest_name("r.io/a", &m_digest())
                .await
                .unwrap()
                .id,
            "img"
        );
        assert!(db
            .get_image_by_digest_name("r.io/b", &m_digest())
            .await
            .is_err());
        assert_eq!(
            history(db.get_name_history("img").await.unwrap()),
            [format!("r.io/a@{}", m_digest())]
        );
        // (the same list digest pulled for another platform)
        db.insert_image_digest_name("r.io/a", &m_digest(), "other")
            .await
            .unwrap();
        assert!(!db.image_is_named("img").await.unwrap());
        assert_eq!(
            db.get_image_by_digest_name("r.io/a", &m_digest())
                .await
                .unwrap()
                .id,
            "other"
        );
        assert_eq!(
            history(db.get_name_history("img").await.unwrap()),
            [format!("r.io/a@{}", m_digest())]
        );
        db.delete_image("other").await.unwrap();
        assert!(db
            .get_image_by_digest_name("r.io/a", &m_digest())
            .await
            .is_err());
    }

    /// A pull that finds the store as it would leave it writes nothing: the
    /// name, the record of the pull and the digest name that are there
    /// already do not commit (another connection sees no change).  Anything
    /// that does change still writes.
    #[tokio::test]
    async fn recording_what_is_recorded_already_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        let observer = Database::open(&path).await.unwrap();
        db.insert_image(&ImageRecord {
            id: "img".into(),
            manifest_digest: m_digest(),
            config_digest: Digest::of(Algorithm::Sha256, b"c"),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let tag = ImageTag {
            repository: "r.io/a".into(),
            tag: "1".into(),
            image_id: "img".into(),
        };
        async fn record(db: &Database, tag: &ImageTag, sigs: &[u8]) {
            db.insert_image_tag(tag).await.unwrap();
            db.set_pulled_image(&m_digest(), "r.io/a:1", sigs.to_vec())
                .await
                .unwrap();
        }
        record(&db, &tag, b"sigs").await;
        let before = data_version(&observer).await;
        record(&db, &tag, b"sigs").await;
        assert_eq!(
            data_version(&observer).await,
            before,
            "the same records were written again"
        );
        record(&db, &tag, b"other").await;
        let after = data_version(&observer).await;
        assert_ne!(after, before);
        assert_eq!(
            db.pulled_image(&m_digest()).await.unwrap(),
            [("r.io/a:1".to_string(), b"other".to_vec())]
        );
        // (a pull by digest: the name is new once)
        for _ in 0..2 {
            db.insert_image_digest_name("r.io/a", &m_digest(), "img")
                .await
                .unwrap();
        }
        assert_eq!(data_version(&observer).await, after + 1);
    }
}
