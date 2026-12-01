// SPDX-License-Identifier: Apache-2.0
//! The lifecycle of a pod as the plugins are told of it.  A pod is made,
//! started and then shown to the plugins; until they are done it is not
//! listed, has no status and takes no container.  A pod that cannot be made
//! known to them is stopped, removed and forgotten, so that the kubelet's
//! retry finds nothing in the way.  Nothing is read for the plugins when
//! there is none.

use tracing::warn;
use velarx_nri_proto::{Event, PodSandbox};

use super::state::Nri;
use super::{view, Failure, Notice};
use crate::engine::{found, Engine};

impl Nri {
    /// The pod as the plugins see it, from the engine; `None` for a pod
    /// that is gone or is not the CRI's, and when no plugin is connected.
    pub async fn view_pod<E: Engine>(&self, engine: &E, id: &str) -> Option<PodSandbox> {
        if !self.adaptation.has_plugins() {
            return None;
        }
        let record = match found(engine.pod_inspect(id).await) {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                warn!("NRI: cannot read the pod {id}: {e}");
                return None;
            }
        };
        match view::pod(&record) {
            Ok(pod) => pod,
            Err(e) => {
                warn!("NRI: the pod {id}: {e}");
                None
            }
        }
    }

    /// Tell the plugins the pod runs.  When one of them fails the call, the
    /// others are told it stopped and was removed, and the failure is
    /// returned: the caller removes the pod.
    pub async fn pod_runs<E: Engine>(&self, engine: &E, id: &str) -> Result<(), Failure> {
        let Some(pod) = self.view_pod(engine, id).await else {
            return Ok(());
        };
        let told = self
            .adaptation
            .notify(Notice::pod(Event::RunPodSandbox, pod.clone()), true)
            .await;
        if let Err(failure) = told {
            self.first_stop_of_pod(id);
            self.tell_pod(Event::StopPodSandbox, &pod).await;
            self.tell_pod(Event::RemovePodSandbox, &pod).await;
            self.forget_pod(id);
            return Err(failure);
        }
        Ok(())
    }

    /// Tell the plugins the pod stopped, once, after the engine stopped it and
    /// its containers.
    pub async fn pod_stopped<E: Engine>(&self, engine: &E, id: &str) {
        // (its containers stopped with it, before it did)
        self.containers_of_pod_stopped(engine, id).await;
        if !self.first_stop_of_pod(id) {
            return;
        }
        if let Some(pod) = self.view_pod(engine, id).await {
            self.tell_pod(Event::StopPodSandbox, &pod).await;
        }
    }

    /// Tell the plugins the pod is removed, with the pod as it was read
    /// before the engine removed it: that it stopped, if they were not told,
    /// and then that it is gone.
    pub async fn pod_removed(&self, id: &str, pod: Option<PodSandbox>) {
        let first = self.first_stop_of_pod(id);
        if let Some(pod) = pod {
            if first {
                self.tell_pod(Event::StopPodSandbox, &pod).await;
            }
            self.tell_pod(Event::RemovePodSandbox, &pod).await;
        }
        self.forget_pod(id);
    }

    /// An event of a pod whose failure is only logged.
    async fn tell_pod(&self, event: Event, pod: &PodSandbox) {
        let _ = self
            .adaptation
            .notify(Notice::pod(event, pod.clone()), false)
            .await;
    }
}
