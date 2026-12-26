// SPDX-License-Identifier: Apache-2.0
//! The persistence contract of the store (`docs/STORAGE.md`, "What survives
//! a crash of the machine"): each table is of one class, which says when its
//! rows reach the disk and what is done when a crash loses them.
//!
//! The store is a WAL with `synchronous = NORMAL`: a crash of the machine
//! loses a suffix of the commits that no sync covered, and keeps a prefix of
//! them (the store is never torn: a commit is all there or not at all).

/// When the rows of a table reach the disk, and what a crash may do to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// What the user made and nothing can make again (an image, a tag, a
    /// container, a secret, a network, a volume): synced, with every file
    /// system the operation wrote, before the operation returns (one sync of
    /// the log per operation, [`crate::Database::sync_commits`] or
    /// [`crate::Database::sync_log`]).  The rows of a container thrown away
    /// (`--rm`, a build step) are not: they are [`Class::Recoverable`].
    Durable,
    /// A row that says data is on disk (the files of a layer, the chunks):
    /// written only after that data was synced, so a crash loses the row at
    /// worst, never keeps it without its data.
    Claim,
    /// What can be made again (a cache, a hint, a counter, a pool): never
    /// synced on its own; a lost row is made again or not needed, by the
    /// path named with the table in [`TABLES`].
    Recoverable,
}

/// Every table of a store, its class and, for a recoverable one, what is
/// done when a crash loses its rows.
pub const TABLES: &[(&str, Class, &str)] = &[
    ("images", Class::Durable, ""),
    ("image_layers", Class::Claim, ""),
    ("image_tags", Class::Durable, ""),
    ("image_digest_names", Class::Durable, ""),
    ("image_name_history", Class::Durable, ""),
    ("manifest_lists", Class::Durable, ""),
    ("manifest_list_names", Class::Durable, ""),
    ("pulled_images", Class::Durable, ""),
    ("store_settings", Class::Durable, ""),
    ("layers", Class::Claim, ""),
    ("files", Class::Claim, ""),
    ("file_refs", Class::Claim, ""),
    ("chunk_locations", Class::Claim, ""),
    ("inlined_files", Class::Claim, ""),
    ("containers", Class::Durable, ""),
    ("container_ext", Class::Durable, ""),
    ("container_layers", Class::Durable, ""),
    ("container_deps", Class::Durable, ""),
    ("pod_joiners", Class::Durable, ""),
    ("secrets", Class::Durable, ""),
    ("secret_users", Class::Durable, ""),
    ("networks", Class::Durable, ""),
    ("network_ipam", Class::Durable, ""),
    ("network_owners", Class::Durable, ""),
    ("network_attachments", Class::Durable, ""),
    ("host_ports", Class::Durable, ""),
    ("sandbox_levels", Class::Durable, ""),
    ("userns_allocations", Class::Durable, ""),
    ("volumes", Class::Durable, ""),
    (
        "build_cache",
        Class::Recoverable,
        "a step whose row is lost runs again (a miss of the cache)",
    ),
    (
        "image_checks",
        Class::Recoverable,
        "an image whose time is lost is checked again by the next `system check`",
    ),
    (
        "blob_sources",
        Class::Recoverable,
        "a blob whose source is lost is pushed whole, not mounted across repositories",
    ),
    (
        "netns_pool",
        Class::Recoverable,
        "a slot whose namespace is gone (a boot clears the run root) is forgotten \
         by the collection of the pool; a take checks the namespace first",
    ),
    (
        "container_inserts",
        Class::Recoverable,
        "a counter read and compared in one process: none outlives a crash",
    ),
];

/// The class of `table`.
pub fn class_of(table: &str) -> Option<Class> {
    TABLES
        .iter()
        .find(|(t, ..)| *t == table)
        .map(|(_, c, _)| *c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    /// Every table of a new store has its class, and a recoverable one says
    /// how it recovers: a new table cannot come without its contract.
    #[tokio::test]
    async fn every_table_has_its_class() {
        let db = Database::open_in_memory().await.unwrap();
        let tables: Vec<String> = db
            .call(|c| {
                let mut s = c.prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table'
                         AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )?;
                let names = s.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
                Ok(names)
            })
            .await
            .unwrap();
        for t in &tables {
            assert!(class_of(t).is_some(), "table {t} has no class");
        }
        for (t, class, recovery) in TABLES {
            assert!(tables.iter().any(|n| n == t), "{t} is no table");
            assert_eq!(
                *class == Class::Recoverable,
                !recovery.is_empty(),
                "{t}: a recoverable table, and only one, says how it recovers"
            );
        }
    }

    /// The rows of the recoverable tables lost (the commits a crash of the
    /// machine took back): what reads them goes on as with rows never made.
    #[tokio::test]
    async fn the_recoverable_tables_go_on_without_their_rows() {
        let db = Database::open_in_memory().await.unwrap();
        db.insert_image(&crate::testing::image("i")).await.unwrap();
        db.build_cache_put("scratch", "RUN x", "i").await.unwrap();
        db.set_image_checked("i", 7).await.unwrap();
        let digest: velarx_types::digest::Digest =
            format!("sha256:{}", "a".repeat(64)).parse().unwrap();
        db.add_blob_sources(vec![crate::schema::BlobSource {
            digest: digest.clone(),
            registry: "r".into(),
            repository: "a/b".into(),
        }])
        .await
        .unwrap();
        // (what a crash takes back: the rows are gone, nothing else is)
        db.call(|c| {
            c.execute_batch(
                "DELETE FROM build_cache; DELETE FROM image_checks;
                 DELETE FROM blob_sources; UPDATE container_inserts SET n = 0;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
        // a miss: the step runs again and its image is recorded again
        assert_eq!(db.build_cache_get("scratch", "RUN x").await.unwrap(), None);
        db.build_cache_put("scratch", "RUN x", "i").await.unwrap();
        assert_eq!(
            db.build_cache_get("scratch", "RUN x").await.unwrap(),
            Some("i".into())
        );
        // never checked: the next check takes it first
        assert!(!db.image_check_times().await.unwrap().contains_key("i"));
        // no source to mount from: the blob is pushed whole
        assert!(db.blob_sources(&digest, "r").await.unwrap().is_empty());
        // the counter goes on from where it is
        let n = db.container_inserts().await.unwrap();
        crate::testing::insert_container(&db, &crate::testing::container("c", "i")).await;
        assert!(db.container_inserts().await.unwrap() > n);
    }
}
