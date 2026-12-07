// SPDX-License-Identifier: Apache-2.0
//! Records for the tests of the crates that use the database.

use crate::{ContainerRecord, Database, ImageRecord, RecordState};
use velarx_types::digest::{Algorithm, Digest};

const CREATED: &str = "2026-01-01T00:00:00Z";

/// The image `id`, whose digests are those of its id, so that two images
/// differ.
pub fn image(id: &str) -> ImageRecord {
    ImageRecord {
        id: id.into(),
        manifest_digest: Digest::of(Algorithm::Sha256, format!("m{id}").as_bytes()),
        config_digest: Digest::of(Algorithm::Sha256, format!("c{id}").as_bytes()),
        created_at: CREATED.into(),
        ..Default::default()
    }
}

/// The container `id` of the image `image_id`, created and not started.
pub fn container(id: &str, image_id: &str) -> ContainerRecord {
    ContainerRecord {
        id: id.into(),
        image_id: image_id.into(),
        config: "{}".into(),
        state: RecordState::Created,
        created_at: CREATED.into(),
        ..Default::default()
    }
}

/// Insert `container` and, when its image is not there, the image.
pub async fn insert_container(db: &Database, container: &ContainerRecord) {
    if db.get_image(&container.image_id).await.is_err() {
        db.insert_image(&image(&container.image_id)).await.unwrap();
    }
    db.insert_container(container).await.unwrap();
}
