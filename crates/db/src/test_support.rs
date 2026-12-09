// SPDX-License-Identifier: Apache-2.0
//! What the tests of several modules of the crate share.

use crate::{Database, LayerCommit, LayerKey, LayerRecord};
use velarx_types::digest::{Algorithm, Digest};

pub(crate) fn m_digest() -> Digest {
    Digest::of(Algorithm::Sha256, b"m")
}

/// `PRAGMA data_version` of the connection: it moves when another
/// connection commits.
pub(crate) async fn data_version(db: &Database) -> i64 {
    db.conn()
        .call(|conn| Ok(conn.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

/// A layer commit that is the same but for its key and files.
pub(crate) fn layer_commit(key: LayerKey, toc: Digest, tarsplit: Option<Digest>) -> LayerCommit {
    LayerCommit {
        record: LayerRecord {
            stream_size: Some(0),
            inline: 0,
            key,
            blob: None,
            diff_id: Some(Digest::of(Algorithm::Sha256, b"diff")),
            other_diff_id: None,
            size: 1,
            status: crate::LayerStatus::Ready,
            created_at: "2026-01-01T00:00:00Z".into(),
            registry_ref: Some("example.com/image:1".into()),
            erofs: None,
            owners: None,
        },
        files: vec![],
        refs: vec![],
        chunks: vec![],
        toc_digest: toc,
        tarsplit,
        blob_checked: false,
        sealed: false,
        inlined: Vec::new(),
    }
}
