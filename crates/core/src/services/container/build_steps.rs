// SPDX-License-Identifier: Apache-2.0
//! The containers of the RUN steps of builds, which `system prune --build`
//! removes once their build is gone.

use super::*;

impl ContainerService {
    /// Remove the containers of builds that are gone (`system prune
    /// --build`): those whose `velarx-build` ended (killed, or its machine
    /// restarted) without removing them.
    pub async fn prune_build_containers(self: &Arc<Self>) -> Result<Vec<String>, ContainerError> {
        let mut removed = Vec::new();
        for c in self.list(true).await? {
            let Ok(cfg) = serde_json::from_str::<crate::container::ContainerConfig>(&c.config)
            else {
                continue;
            };
            let Some(owner) = cfg.build_owner else {
                continue;
            };
            if velarx_base::process::alive(i32::try_from(owner).unwrap_or(0)) {
                continue;
            }
            match self.delete(&c.id, true).await {
                Ok(()) => removed.push(c.id),
                Err(e) => warn!("Cannot remove the build container {}: {e}", c.id),
            }
        }
        Ok(removed)
    }
}
