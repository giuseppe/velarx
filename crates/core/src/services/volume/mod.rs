// SPDX-License-Identifier: Apache-2.0
//! Named volumes, and the parsing of `-v` and `--mount` into the mounts of a
//! container (the semantics are podman's: `libpod/runtime_volume_common.go`,
//! `pkg/specgen/volumes.go`).
//!
//! - `types`: the volume and its options.
//! - `spec`: the text of `-v`, `--mount` and `--tmpfs`, and the checks of a
//!   mount (no storage here).
//! - `oci`: the mounts the runtime is given for a parsed mount.
//! - `local`: the options of the local driver.
//! - `meta`: `volume.json`.
//! - `service`: `VolumeService`, the transactional storage.

mod local;
mod meta;
mod oci;
mod service;
mod spec;
mod types;

pub(crate) use velarx_db::volumes::DEAD;

pub use local::*;
pub use meta::*;
pub use oci::*;
pub use service::*;
pub use spec::*;
pub use types::*;
