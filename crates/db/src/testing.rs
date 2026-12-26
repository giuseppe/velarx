// SPDX-License-Identifier: Apache-2.0
//! Records for the tests of the crates that use the database.

use crate::{ContainerRecord, Database, ImageRecord, RecordState};
use std::path::PathBuf;
use velarx_types::digest::{Algorithm, Digest};

thread_local! {
    /// The syncs the thread asked for ([`Database::sync_log`]): the
    /// directories whose file systems it synced and the log it synced (none
    /// in memory).
    /// A test reads it around the call it checks and awaits that call on
    /// its own thread (a current-thread runtime).
    pub static LOG_SYNCS: std::cell::RefCell<Vec<(Vec<PathBuf>, Option<PathBuf>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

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

impl Database {
    /// Set the state of the container `id` whatever it is (a test that
    /// makes a row of a state; the engine changes a state only from the one
    /// it read: [`Database::update_container_state`]).
    pub async fn set_container_state(
        &self,
        id: &str,
        state: RecordState,
        pid: Option<i32>,
        started_at: Option<String>,
        finished_at: Option<String>,
        exit_code: Option<i32>,
    ) -> velarx_types::DbResult<()> {
        let id = id.to_string();
        let change = crate::StateChange {
            state,
            pid,
            started_at,
            finished_at,
            exit_code,
        };
        self.conn()
            .call(move |c| {
                let volatile = crate::volatile::container(c, &id);
                crate::volatile::run(c, volatile, |c| {
                    crate::containers::update_container_state_in(c, &id, None, change)
                })
            })
            .await?;
        Ok(())
    }
}

/// Insert `container` and, when its image is not there, the image.
pub async fn insert_container(db: &Database, container: &ContainerRecord) {
    if db.get_image(&container.image_id).await.is_err() {
        db.insert_image(&image(&container.image_id)).await.unwrap();
    }
    db.insert_container(container).await.unwrap();
}
