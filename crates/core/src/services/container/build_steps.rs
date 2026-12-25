// SPDX-License-Identifier: Apache-2.0
//! The containers of the RUN steps of builds, which `system prune --build`
//! removes once their build is gone.

use super::*;

impl ContainerService {
    /// Remove the containers of builds that are gone (`system prune
    /// --build`): those of a process that ended (a build killed with its
    /// engine or its command), and this process's own that no step runs.
    pub async fn prune_build_containers(self: &Arc<Self>) -> Result<Vec<String>, ContainerError> {
        let me = std::process::id() as i32;
        let mut removed = Vec::new();
        for c in self.list(true).await? {
            let Ok(cfg) = serde_json::from_str::<crate::container::ContainerConfig>(&c.config)
            else {
                continue;
            };
            let Some(owner) = cfg.build_owner else {
                continue;
            };
            let pid = i32::try_from(owner).unwrap_or(0);
            let used = if pid == me {
                self.build_steps.locked().contains(&c.id)
            } else {
                velarx_base::process::alive(pid)
            };
            if used {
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
