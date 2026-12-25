// SPDX-License-Identifier: Apache-2.0
//! The containers of the RUN steps of builds: in use while the hold of
//! their build lives (its build keeps it), removed once it is gone (by the
//! monitor of one that has one, by `system prune --build` for the others).

use super::*;

impl ContainerService {
    /// Whether the container of `cfg` is of a build that runs: its hold
    /// lives.  A hold that cannot be probed is taken as live.
    pub fn of_a_live_build(&self, cfg: &crate::container::ContainerConfig) -> bool {
        cfg.build_hold
            .as_deref()
            .is_some_and(|h| self.image_service.build_hold_live(h).unwrap_or(true))
    }

    /// Remove the containers of builds that are gone (`system prune
    /// --build`): those whose hold nobody holds (the build ended, was
    /// killed, or its machine restarted) and that are still there.
    pub async fn prune_build_containers(self: &Arc<Self>) -> Result<Vec<String>, ContainerError> {
        let mut removed = Vec::new();
        for c in self.list(true).await? {
            let Ok(cfg) = serde_json::from_str::<crate::container::ContainerConfig>(&c.config)
            else {
                continue;
            };
            if cfg.build_hold.is_none() || self.of_a_live_build(&cfg) {
                continue;
            }
            match self.delete(&c.id, true).await {
                Ok(()) => removed.push(c.id),
                Err(e) => warn!("Cannot remove the build container {}: {e}", c.id),
            }
        }
        Ok(removed)
    }

    /// Remove the containers of the build of the hold `name` (it ends):
    /// how many.
    pub async fn remove_build_containers(
        self: &Arc<Self>,
        name: &str,
    ) -> Result<Vec<String>, ContainerError> {
        let mut removed = Vec::new();
        for c in self.list(true).await? {
            let Ok(cfg) = serde_json::from_str::<crate::container::ContainerConfig>(&c.config)
            else {
                continue;
            };
            if cfg.build_hold.as_deref() != Some(name) {
                continue;
            }
            match self.delete(&c.id, true).await {
                Ok(()) => removed.push(c.id),
                Err(ContainerError::NotFound(_)) => {}
                Err(e) => warn!("Cannot remove the build container {}: {e}", c.id),
            }
        }
        Ok(removed)
    }
}
