// SPDX-License-Identifier: Apache-2.0
//! What an engine does when it finds the store in another process it wrote
//! to: it compares the id and the generation the store says with what it
//! recorded with the rows of its pulls (`velarx_reconcile_core::verdict`).
//!
//! - A store it never wrote to is recorded.
//! - The store it wrote to, as far as it was: nothing.
//! - The same store at an earlier generation went back (restored from a
//!   copy, wiped): the layers it lacks are marked incomplete, so that the
//!   next pull brings them again, and the store is recorded as it is now.
//! - Another store is refused, with the remedy: `velarx system check
//!   --repair` adopts it, which reconciles and records it.
//!
//! What the store has that the engine does not name is the next
//! collection's: the store keeps what the engine declared and removes the
//! rest (`org.velarx.Storage`, retention).

use crate::storage_driver::LayerStore;
use std::io;
use tracing::warn;
use velarx_db::{Database, LayerMarking, StoreSeen};
use velarx_graph::varlink::Claim;
use velarx_graph::LayerRef;
use velarx_reconcile_core::{self as core, Recorded, Verdict};

/// What the engine found, and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A store it had not written to: recorded.
    Fresh,
    /// The store it wrote to.
    Same,
    /// The store it wrote to, gone back, or another one it adopted: the
    /// layers it lacks, marked incomplete.
    Reconciled { lacking: usize },
}

/// The layers the store lacks, among those the rows name, marked
/// incomplete; how many were.
pub async fn reconcile(db: &Database, store: &dyn LayerStore) -> io::Result<usize> {
    let io = |e: &dyn std::fmt::Display| io::Error::other(e.to_string());
    let rows: Vec<_> = db
        .list_layers()
        .await
        .map_err(|e| io(&e))?
        .into_iter()
        .filter_map(|l| Some((l.key, l.diff_id?)))
        .collect();
    // (the layers are named by their content: the chain id is the driver's
    // own business and the composefs driver ignores it)
    let asked: Vec<LayerRef> = rows
        .iter()
        .map(|(key, diff_id)| LayerRef {
            key: *key,
            diff_id: *diff_id,
            chain_id: *diff_id,
        })
        .collect();
    let has = store
        .has_layers(&asked)
        .await
        .map_err(velarx_graph::DriverError::into_io)?;
    let mut marked = 0;
    for at in core::missing(&has) {
        if db
            .mark_layer_incomplete(&rows[at].0)
            .await
            .map_err(|e| io(&e))?
            == LayerMarking::Marked
        {
            marked += 1;
        }
    }
    Ok(marked)
}

/// What the engine of the database `db` does about the store `found` that
/// said who it is when the engine claimed its tenant; `adopt` lets it take
/// another store than the one it wrote to (`system check --repair`).
pub async fn at_start(
    db: &Database,
    store: &dyn LayerStore,
    found: &Claim,
    adopt: bool,
) -> io::Result<Outcome> {
    let io = |e: velarx_types::DbError| io::Error::other(e.to_string());
    let seen = db.store_seen().await.map_err(io)?;
    let recorded = seen.map(|s| Recorded {
        store: s.store.into_bytes(),
        generation: s.generation,
    });
    let now = StoreSeen {
        store: found.store.clone(),
        generation: found.generation,
    };
    match core::verdict(recorded.as_ref(), found.store.as_bytes(), found.generation) {
        Verdict::Fresh => {
            db.set_store_seen(now).await.map_err(io)?;
            Ok(Outcome::Fresh)
        }
        Verdict::Same => Ok(Outcome::Same),
        Verdict::StoreBehind => {
            let lacking = reconcile(db, store).await?;
            warn!(
                "the store {} went back since this engine wrote to it (restored from a copy?): \
                 {lacking} layers it lacks are pulled again when used",
                found.store
            );
            db.set_store_seen(now).await.map_err(io)?;
            Ok(Outcome::Reconciled { lacking })
        }
        Verdict::OtherStore if adopt => {
            let lacking = reconcile(db, store).await?;
            warn!(
                "the store {} is adopted: {lacking} layers it lacks are pulled again when used",
                found.store
            );
            db.set_store_seen(now).await.map_err(io)?;
            Ok(Outcome::Reconciled { lacking })
        }
        Verdict::OtherStore => Err(io::Error::other(format!(
            "the store is not the one this engine wrote to (its id is {}, this engine recorded {}): \
             `velarx system check --repair` adopts it",
            found.store,
            db.store_seen()
                .await
                .map_err(io)?
                .map_or_else(String::new, |s| s.store)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::composefs::driver_for_tests;
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    use velarx_db::{LayerCommit, LayerKey, LayerRecord};
    use velarx_graph::{DriverResult, StorageDriver};
    use velarx_types::digest::{Algorithm, Digest};

    /// A store that lacks the layers it was told to.
    struct Lacking {
        inner: Arc<dyn StorageDriver>,
        lacks: Mutex<HashSet<LayerKey>>,
    }

    velarx_graph::forward_storage_driver! {
        impl LayerStore for Lacking {
            inner: inner;
            forward: [name graph_name capabilities status put sync holds_object repair remake_staged verify_staged commit_staged open_object remove_image image_files image_view leftovers open_file open_additional holds profile check_files enable_verity staged_images measure_layers probe_verity mountable remove_files sweep check collect destroy lock_unused_layers usage];
            async fn has_layers(&self, layers: &[LayerRef]) -> DriverResult<Vec<bool>> {
                let lacks = self.lacks.lock().unwrap();
                Ok(layers.iter().map(|l| !lacks.contains(&l.key)).collect())
            }
        }
    }

    fn layer(n: u8) -> (LayerKey, LayerCommit) {
        let key = LayerKey::Whole(Digest::of(Algorithm::Sha256, &[n]));
        let commit = LayerCommit {
            record: LayerRecord {
                stream_size: Some(0),
                inline: 0,
                key,
                blob: None,
                diff_id: Some(Digest::of(Algorithm::Sha256, &[n, n])),
                other_diff_id: None,
                size: 1,
                status: velarx_db::LayerStatus::Ready,
                created_at: "2026-01-01T00:00:00Z".into(),
                registry_ref: Some("example.com/image:1".into()),
                erofs: None,
                owners: None,
            },
            files: vec![],
            refs: vec![],
            chunks: vec![],
            toc_digest: Digest::of(Algorithm::Sha256, b"toc"),
            tarsplit: Some(Digest::of(Algorithm::Sha256, b"ts")),
            blob_checked: false,
            sealed: false,
            inlined: Vec::new(),
        };
        (key, commit)
    }

    async fn complete(db: &Database, key: &LayerKey) -> bool {
        db.get_own_layer_states(&[*key]).await.unwrap()[0].has_tarsplit
    }

    fn found(store: &str, generation: u64) -> Claim {
        Claim {
            store: store.into(),
            generation,
        }
    }

    /// A store found again goes by its id and its generation: a new one is
    /// recorded, the same one is left, one that went back has the layers it
    /// lacks marked incomplete (the others are not), another one is refused
    /// until `check --repair` adopts it.
    #[tokio::test]
    async fn the_store_found_again_is_recorded_reconciled_or_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db")).await.unwrap();
        let ((k1, c1), (k2, c2)) = (layer(1), layer(2));
        db.commit_layers(vec![c1, c2], vec![]).await.unwrap();
        assert!(complete(&db, &k1).await && complete(&db, &k2).await);
        let store = Lacking {
            inner: Arc::new(driver_for_tests(&dir.path().join("store")).await),
            lacks: Mutex::new([k1].into_iter().collect()),
        };
        let seen = |s: Option<StoreSeen>| s.map(|s| (s.store, s.generation));

        // a store the engine has not written to: recorded, nothing marked
        let out = at_start(&db, &store, &found("s1", 5), false).await.unwrap();
        assert_eq!(out, Outcome::Fresh);
        assert_eq!(seen(db.store_seen().await.unwrap()), Some(("s1".into(), 5)));
        assert!(complete(&db, &k1).await);

        // the store it wrote to, ahead or as it was
        for generation in [5, 9] {
            let out = at_start(&db, &store, &found("s1", generation), false)
                .await
                .unwrap();
            assert_eq!(out, Outcome::Same);
        }
        assert_eq!(seen(db.store_seen().await.unwrap()), Some(("s1".into(), 5)));

        // the same store, back at 3: what it lacks is incomplete, and recorded
        let out = at_start(&db, &store, &found("s1", 3), false).await.unwrap();
        assert_eq!(out, Outcome::Reconciled { lacking: 1 });
        assert!(!complete(&db, &k1).await && complete(&db, &k2).await);
        assert_eq!(seen(db.store_seen().await.unwrap()), Some(("s1".into(), 3)));

        // another store: refused with the remedy, and adopted by the repair
        let e = at_start(&db, &store, &found("s2", 0), false)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("s2") && e.contains("s1") && e.contains("check --repair"),
            "{e}"
        );
        assert_eq!(seen(db.store_seen().await.unwrap()), Some(("s1".into(), 3)));
        store.lacks.lock().unwrap().insert(k2);
        let out = at_start(&db, &store, &found("s2", 0), true).await.unwrap();
        // (both lack it now: the one marked before is marked again)
        assert_eq!(out, Outcome::Reconciled { lacking: 2 });
        assert!(!complete(&db, &k2).await);
        assert_eq!(seen(db.store_seen().await.unwrap()), Some(("s2".into(), 0)));
    }
}
