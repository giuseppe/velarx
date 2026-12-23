// SPDX-License-Identifier: Apache-2.0
//! The lifecycle of a container as the plugins are told of it: that it is
//! created, started, stopped (once, whoever stops it: a call of the
//! kubelet, the stop of its pod, or its own end) and removed.

use std::sync::Arc;
use tracing::{debug, warn};
use velarx_nri_core::{Adjustment, Merged, Spec, Updates};
use velarx_nri_proto as p;
use velarx_nri_proto::{Container, Event, PodSandbox};

use super::adaptation::{Adaptation, Eviction, Failure, Notice, Plugin, Reply};
use super::host::apply_updates;
use super::state::{End, Nri, Told};
use super::view;
use crate::engine::{found, Engine};

/// What the plugins answered to the creation of a container.
pub struct Created {
    /// What they changed, with who owns what.
    pub merged: Merged,
    /// What they asked of the other containers.
    pub updates: Updates,
    pub evictions: Vec<Eviction>,
    /// The answer of each plugin that gave one, in the order they were
    /// asked.
    pub answers: Vec<(String, Adjustment)>,
}

impl Adaptation {
    /// Ask the plugins subscribed to the creation of the container `id` (in
    /// the order of their index) what they change in it, each shown the
    /// container as the plugins before changed it (`show` makes the
    /// container of a configuration), merge their answers, and have the
    /// validators say whether they accept the whole.  A plugin that fails
    /// the call, two that set one field, and a validator that rejects fail
    /// the creation.
    pub async fn create_container(
        &self,
        pod: &PodSandbox,
        id: &str,
        spec: &Spec,
        show: &(dyn Fn(&Spec) -> Container + Sync),
    ) -> Result<Created, Failure> {
        let merge = |e: &dyn std::fmt::Display| Failure::Merge(e.to_string());
        let mut now = spec.clone();
        let mut done = Created {
            merged: Merged::new(),
            updates: Updates::new(Some(id)),
            evictions: Vec::new(),
            answers: Vec::new(),
        };
        let mut consulted: Vec<Arc<Plugin>> = Vec::new();
        for plugin in self.subscribers(Event::CreateContainer) {
            let request = p::CreateContainerRequest {
                pod: Some(pod.clone()),
                container: Some(show(&now)),
            };
            match self
                .ask::<_, p::CreateContainerResponse>(&plugin, "CreateContainer", &request)
                .await?
            {
                Reply::Answer(r) => {
                    let adjustment = super::convert::adjustment(r.adjust.as_ref());
                    done.merged
                        .merge(&plugin.id(), &adjustment)
                        .map_err(|e| merge(&e))?;
                    done.updates
                        .merge(&plugin.id(), &super::convert::updates(&r.update))
                        .map_err(|e| merge(&e))?;
                    done.evictions
                        .extend(r.evict.into_iter().map(Eviction::from));
                    velarx_nri_core::apply(&mut now, &adjustment);
                    done.answers.push((plugin.id(), adjustment));
                    consulted.push(plugin);
                }
                Reply::Unimplemented => {
                    warn!("NRI plugin {}: no CreateContainer: skipped", plugin.id());
                }
                Reply::Gone => {}
            }
        }
        if !self
            .subscribers(Event::ValidateContainerAdjustment)
            .is_empty()
        {
            let request = p::ValidateContainerAdjustmentRequest {
                pod: Some(pod.clone()),
                container: Some(show(spec)),
                adjust: Some(super::convert::adjustment_to(&done.merged.adjustment())),
                update: done
                    .updates
                    .updates()
                    .iter()
                    .map(super::convert::update_to)
                    .collect(),
                owners: Some(super::convert::owners_to(id, &done.merged.owners())),
                plugins: super::adaptation::consulted(&consulted),
            };
            self.validate(&request).await?;
        }
        Ok(done)
    }

    /// The creation of a container failed after the plugins were asked: they
    /// are told it stopped and was removed, and forget it.
    pub async fn abort_container(&self, pod: &PodSandbox, container: &Container) {
        for event in [Event::StopContainer, Event::RemoveContainer] {
            let n = Notice::container(event, pod.clone(), container.clone());
            let _ = self.notify(n, false).await;
        }
    }

    /// Tell the plugins the container stopped, and give back what they ask
    /// for the other containers in answer.  A plugin that fails is only
    /// logged.
    pub async fn stop_container(&self, pod: &PodSandbox, container: &Container) -> Updates {
        let mut updates = Updates::new(None);
        let request = p::StopContainerRequest {
            pod: Some(pod.clone()),
            container: Some(container.clone()),
        };
        for plugin in self.subscribers(Event::StopContainer) {
            match self
                .ask::<_, p::StopContainerResponse>(&plugin, "StopContainer", &request)
                .await
            {
                Ok(Reply::Answer(r)) => {
                    let asked = super::convert::updates(&r.update);
                    if let Err(e) = updates.merge(&plugin.id(), &asked) {
                        warn!("NRI plugin {}: {e}", plugin.id());
                    }
                }
                Ok(Reply::Unimplemented) => {
                    let n = Notice::container(Event::StopContainer, pod.clone(), container.clone());
                    if let Err(e) = self.state_change(&plugin, &n).await {
                        warn!("{e}");
                    }
                }
                Ok(Reply::Gone) => {}
                Err(e) => warn!("{e}"),
            }
        }
        updates
    }
}

impl Nri {
    /// The pod and the container as the plugins see them now; `None` when
    /// no plugin is connected, or the container is gone or not the CRI's.
    pub async fn view_container<E: Engine>(
        &self,
        engine: &E,
        id: &str,
    ) -> Option<(PodSandbox, Container)> {
        if !self.adaptation.has_plugins() {
            return None;
        }
        let record = match found(engine.container_inspect(id).await) {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                warn!("NRI: cannot read the container {id}: {e}");
                return None;
            }
        };
        let container = match view::container_of(engine, &record).await {
            Ok(Some(c)) => c,
            Ok(None) => return None,
            Err(e) => {
                warn!("NRI: the container {id}: {e}");
                return None;
            }
        };
        let pod = self.view_pod(engine, &record.pod_id).await?;
        Some((pod, container))
    }

    /// An event of a container whose failure is only logged.
    async fn tell_container(&self, event: Event, pod: &PodSandbox, container: &Container) {
        let _ = self
            .adaptation
            .notify(
                Notice::container(event, pod.clone(), container.clone()),
                false,
            )
            .await;
    }

    /// The container was created: its plugins see it as it is.
    pub async fn container_created<E: Engine>(&self, engine: &E, id: &str) {
        if let Some((pod, c)) = self.view_container(engine, id).await {
            self.tell_container(Event::PostCreateContainer, &pod, &c)
                .await;
        }
    }

    /// The container is about to start.  The view is what `container_started`
    /// takes back.
    pub async fn container_starting<E: Engine>(&self, engine: &E, id: &str) {
        if let Some((pod, c)) = self.view_container(engine, id).await {
            self.tell_container(Event::StartContainer, &pod, &c).await;
        }
    }

    /// The container started.
    pub async fn container_started<E: Engine>(&self, engine: &E, id: &str) {
        if let Some((pod, c)) = self.view_container(engine, id).await {
            self.tell_container(Event::PostStartContainer, &pod, &c)
                .await;
        }
    }

    /// The container stopped (the engine says so): the plugins are told once,
    /// and what they ask of the others in answer is done.  Whoever comes
    /// second finds it done.
    pub async fn container_stopped<E: Engine>(&self, engine: &E, id: &str) {
        let told = self.told(id);
        let mut told = told.lock().await;
        if *told != End::Untold {
            return;
        }
        *told = End::Stopped;
        if let Some((pod, c)) = self.view_container(engine, id).await {
            self.stopped_view(engine, &pod, &c).await;
        }
    }

    async fn stopped_view<E: Engine>(&self, engine: &E, pod: &PodSandbox, c: &Container) {
        let updates = self.adaptation.stop_container(pod, c).await;
        if !updates.updates().is_empty() {
            debug!("NRI: the stop of {} changes other containers", c.id);
            apply_updates(engine, &updates).await;
        }
    }

    /// The container is removed, as read before the engine removed it: the
    /// plugins are told it stopped, if they were not, and then that it is
    /// gone, once.  `known` is what was [known](Nri::known) of it before the
    /// engine was asked to remove it: another call may have told them since.
    pub async fn container_removed<E: Engine>(
        &self,
        engine: &E,
        id: &str,
        known: Option<Told>,
        view: Option<(PodSandbox, Container)>,
    ) {
        let told = known.unwrap_or_else(|| self.told(id));
        {
            let mut told = told.lock().await;
            if *told == End::Removed {
                return;
            }
            if let Some((pod, c)) = &view {
                if *told == End::Untold {
                    self.stopped_view(engine, pod, c).await;
                }
                self.tell_container(Event::RemoveContainer, pod, c).await;
            }
            *told = End::Removed;
        }
        self.forget_container(id);
    }

    /// The containers of the pod stop with it: the plugins are told of each
    /// that they were not told of, before they are told of the pod.
    pub async fn containers_of_pod_stopped<E: Engine>(&self, engine: &E, pod: &str) {
        if !self.adaptation.has_plugins() {
            return;
        }
        let Ok(all) = engine.pod_containers(pod).await else {
            return;
        };
        for c in all.iter().filter(|c| c.pod_id == pod) {
            self.container_stopped(engine, &c.id).await;
        }
    }
}
