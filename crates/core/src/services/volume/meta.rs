// SPDX-License-Identifier: Apache-2.0
//! `volume.json`, the file that says what a volume directory alone does not.

use super::{Volume, VolumeState};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

/// The file of a volume directory (next to `_data`) that says what the
/// directory alone does not: the directory is the volume, the row of the
/// database only a copy.  Its name is the directory's, its mount point
/// `_data`, its driver and scope `local`.
pub const VOLUME_META: &str = "volume.json";

/// What `volume.json` holds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeMeta {
    pub labels: HashMap<String, String>,
    pub options: HashMap<String, String>,
    pub created_at: String,
    pub state: VolumeState,
}

impl VolumeMeta {
    pub fn of(volume: &Volume) -> Self {
        Self {
            labels: volume.labels.clone(),
            options: volume.options.clone(),
            created_at: volume.created_at.clone(),
            state: volume.state.clone(),
        }
    }

    /// The file of the volume directory `dir`.
    pub fn read(dir: &Path) -> io::Result<Self> {
        Ok(serde_json::from_slice(&fs::read(dir.join(VOLUME_META))?)?)
    }

    /// Replace the file of `dir`: a reader sees the old one or the new one.
    /// It is not synced, as the directory is not.
    pub fn write(&self, dir: &Path) -> io::Result<()> {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(&serde_json::to_vec(self)?)?;
        file.persist(dir.join(VOLUME_META))?;
        Ok(())
    }
}
