// SPDX-License-Identifier: Apache-2.0
//! What the builds leave and `system prune --build` removes: the
//! directories of RUN --mount=type=cache (the containers of the builds are
//! the container service's, `ContainerService::prune_build_containers`).

use super::*;

/// The directory of the RUN --mount=type=cache directories of the builds
/// whose work directory is `work_dir`: next to it, they stay between
/// builds.
pub fn cache_mounts_dir(work_dir: &Path) -> PathBuf {
    work_dir.with_file_name("build-cache")
}
