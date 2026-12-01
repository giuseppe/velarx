// SPDX-License-Identifier: Apache-2.0
//! Changes of resources while a pod or a container lives: a plugin sees the
//! change of the resources of a pod or a container before it is made, may
//! fail it, change how the container is updated and ask for changes of
//! other containers; it is told after.

use tracing::warn;
use velarx_nri_core::{Resources, Updates};
use velarx_nri_proto as p;
use velarx_nri_proto::{Container, Event, PodSandbox};

use super::adaptation::{Adaptation, Eviction, Failure, Notice, Reply};
use super::convert;
use super::host::{apply_updates, evict};
use super::state::Nri;
use crate::engine::Engine;

/// What the plugins asked when a container is updated.
pub struct Asked {
    /// How the container is updated, and what of the others.
    pub updates: Updates,
    pub evictions: Vec<Eviction>,
}

impl Adaptation {
    /// Tell the plugins the resources of the pod change.  A plugin that
    /// fails the call fails it: the resources are not changed.
    pub async fn update_pod(
        &self,
        pod: &PodSandbox,
        overhead: &Resources,
        resources: &Resources,
    ) -> Result<(), Failure> {
        let request = p::UpdatePodSandboxRequest {
            pod: Some(pod.clone()),
            overhead_linux_resources: Some(convert::resources_to(overhead)),
            linux_resources: Some(convert::resources_to(resources)),
        };
        for plugin in self.subscribers(Event::UpdatePodSandbox) {
            match self
                .ask::<_, p::UpdatePodSandboxResponse>(&plugin, "UpdatePodSandbox", &request)
                .await?
            {
                Reply::Unimplemented => {
                    let n = Notice::pod(Event::UpdatePodSandbox, pod.clone());
                    self.state_change(&plugin, &n).await?;
                }
                Reply::Answer(_) | Reply::Gone => {}
            }
        }
        Ok(())
    }

    /// Tell the plugins the resources of the container change, and give
    /// back what they ask: changes of the container itself (on top of the
    /// change that is asked) and of others, and containers to stop.  A plugin
    /// that fails the call fails it.
    pub async fn update_container(
        &self,
        pod: &PodSandbox,
        container: &Container,
        resources: &Resources,
    ) -> Result<Asked, Failure> {
        let mut asked = Asked {
            updates: Updates::new(None),
            evictions: Vec::new(),
        };
        let request = p::UpdateContainerRequest {
            pod: Some(pod.clone()),
            container: Some(container.clone()),
            linux_resources: Some(convert::resources_to(resources)),
        };
        for plugin in self.subscribers(Event::UpdateContainer) {
            match self
                .ask::<_, p::UpdateContainerResponse>(&plugin, "UpdateContainer", &request)
                .await?
            {
                Reply::Answer(r) => {
                    asked
                        .updates
                        .merge(&plugin.id(), &convert::updates(&r.update))
                        .map_err(|e| Failure::Merge(e.to_string()))?;
                    asked
                        .evictions
                        .extend(r.evict.into_iter().map(|e| Eviction {
                            container: e.container_id,
                            reason: e.reason,
                        }));
                }
                Reply::Unimplemented => {
                    let n =
                        Notice::container(Event::UpdateContainer, pod.clone(), container.clone());
                    self.state_change(&plugin, &n).await?;
                }
                Reply::Gone => {}
            }
        }
        Ok(asked)
    }
}

impl Nri {
    /// The resources of the pod are about to change: the plugins are told,
    /// and one of them may refuse.  The pod, for `pod_updated`.
    pub async fn pod_updating<E: Engine>(
        &self,
        engine: &E,
        id: &str,
        overhead: &Resources,
        resources: &Resources,
    ) -> Result<Option<PodSandbox>, Failure> {
        let Some(pod) = self.view_pod(engine, id).await else {
            return Ok(None);
        };
        self.adaptation
            .update_pod(&pod, overhead, resources)
            .await?;
        Ok(Some(pod))
    }

    /// The resources of the pod changed.
    pub async fn pod_updated(&self, pod: Option<PodSandbox>) {
        if let Some(pod) = pod {
            let _ = self
                .adaptation
                .notify(Notice::pod(Event::PostUpdatePodSandbox, pod), false)
                .await;
        }
    }

    /// The resources of the container are about to change; what the plugins
    /// ask is returned.
    pub async fn container_updating<E: Engine>(
        &self,
        engine: &E,
        id: &str,
        resources: &Resources,
    ) -> Result<Option<(PodSandbox, Container, Asked)>, Failure> {
        let Some((pod, container)) = self.view_container(engine, id).await else {
            return Ok(None);
        };
        let asked = self
            .adaptation
            .update_container(&pod, &container, resources)
            .await?;
        Ok(Some((pod, container, asked)))
    }

    /// The resources of the container changed: what the plugins asked of it
    /// and of the others is done, and they are told.
    pub async fn container_updated<E: Engine>(
        &self,
        engine: &E,
        id: &str,
        seen: Option<(PodSandbox, Container, Asked)>,
    ) {
        let Some((pod, container, asked)) = seen else {
            return;
        };
        let failed = apply_updates(engine, &asked.updates).await;
        if !failed.is_empty() {
            warn!("NRI: {} updates of plugins failed", failed.len());
        }
        evict(engine, "NRI plugins", &asked.evictions).await;
        // (as the container is now)
        let container = self
            .view_container(engine, id)
            .await
            .map_or(container, |(_, c)| c);
        let n = Notice::container(Event::PostUpdateContainer, pod, container);
        let _ = self.adaptation.notify(n, false).await;
    }
}
