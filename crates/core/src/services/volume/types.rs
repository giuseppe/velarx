// SPDX-License-Identifier: Apache-2.0
//! The types of a volume and of its mounts.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum VolumeError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Database(String),
    #[error("volume not found: {0}")]
    NotFound(String),
    #[error("volume already exists: {0}")]
    AlreadyExists(String),
    #[error("volume in use: {0}")]
    InUse(String),
    #[error("invalid volume name: {0}")]
    InvalidName(String),
    #[error("{0}")]
    Parse(String),
    /// An option the driver refuses, in podman's words.
    #[error("{0}")]
    InvalidOption(String),
    #[error("{0}")]
    Ids(#[from] velarx_base::ids::IdsError),
}

pub type VolumeResult<T> = Result<T, VolumeError>;

/// The directory of the data of a volume in its own directory.
pub const VOLUME_DATA: &str = "_data";

/// Volume driver type
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum VolumeDriver {
    /// Local filesystem volume
    #[default]
    Local,
    /// Named pipe or device
    Named,
    /// Custom driver
    Custom(String),
}

/// Volume mount options
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeMountOptions {
    /// Read-only mount
    pub read_only: bool,
    /// SELinux relabeling option (z or Z)
    pub selinux_relabel: Option<SelinuxRelabel>,
    /// Bind propagation mode
    pub propagation: BindPropagation,
    /// No copy (don't copy contents from container)
    pub nocopy: bool,
    /// Overlay mount (lowerdir)
    pub overlay: bool,
    /// `upperdir=` and `workdir=` of an overlay volume: where its changes
    /// are kept (else they are discarded when the container stops)
    #[serde(default)]
    pub upperdir: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    /// `idmap` or `idmap=uids=A-B-C;gids=...`
    pub idmap: Option<String>,
    /// `U`: change the owner of the source to the user of the container
    #[serde(default)]
    pub chown: bool,
    /// Other options of the OCI mount that are kept as given (`nosuid`...)
    #[serde(default)]
    pub extra: Vec<String>,
    /// Only a directory of the volume or of the image
    #[serde(default)]
    pub subpath: Option<String>,
    /// `bind-nonrecursive`
    #[serde(default)]
    pub non_recursive: bool,
    /// Options of a tmpfs (`size=`, `mode=`...)
    #[serde(default)]
    pub tmpfs: Vec<String>,
    /// Read-write image mount
    #[serde(default)]
    pub image_rw: bool,
}

/// SELinux relabeling mode
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SelinuxRelabel {
    /// Shared label (z) - multiple containers can share
    Shared,
    /// Private label (Z) - only this container
    Private,
}

/// Bind mount propagation mode
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum BindPropagation {
    /// Private (default)
    Private,
    /// Rprivate (recursive private)
    #[default]
    Rprivate,
    /// Shared
    Shared,
    /// Rshared (recursive shared)
    Rshared,
    /// Slave
    Slave,
    /// Rslave (recursive slave)
    Rslave,
    /// Unbindable
    Unbindable,
    /// Runbindable (recursive unbindable)
    Runbindable,
}

impl BindPropagation {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        velarx_volspec_core::propagation(s.as_bytes()).map(Self::from)
    }

    pub(super) fn as_str(&self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Rprivate => "rprivate",
            Self::Shared => "shared",
            Self::Rshared => "rshared",
            Self::Slave => "slave",
            Self::Rslave => "rslave",
            Self::Unbindable => "unbindable",
            Self::Runbindable => "runbindable",
        }
    }
}

/// What a volume has still to get from its first container
/// (podman's `NeedsCopyUp` and `NeedsChown`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeState {
    /// The content of the image directory is copied in at the first use
    #[serde(default)]
    pub needs_copy_up: bool,
    /// The owner is set to the user of the first container
    #[serde(default)]
    pub needs_chown: bool,
    /// The content was copied in
    #[serde(default)]
    pub copied_up: bool,
    /// Created for a container (`-v /path`, or the `VOLUME` of its image)
    #[serde(default)]
    pub anonymous: bool,
    /// The container whose create made it (an anonymous volume of the
    /// engine's create): it goes with what a crash leaves of that container
    /// when no row names it (`ContainerService::sweep_unowned`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// The owner the volume was created with (`uid=` and `gid=`)
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
}

/// Named volume record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Volume {
    /// Unique name of the volume
    pub name: String,
    /// Volume driver
    pub driver: VolumeDriver,
    /// Path on host filesystem
    pub mountpoint: PathBuf,
    /// Volume labels
    pub labels: HashMap<String, String>,
    /// Volume options (driver-specific)
    pub options: HashMap<String, String>,
    /// Creation timestamp
    pub created_at: String,
    /// Scope (local or global for swarm)
    pub scope: String,
    #[serde(default)]
    pub state: VolumeState,
}
