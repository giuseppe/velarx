// SPDX-License-Identifier: Apache-2.0
//! What the CRI keeps of NRI, in memory only (the engine has no state of
//! it and a restart seeds it again from the engine): the pods whose
//! `RunPodSandbox` the plugins are still in, and the pods and containers that
//! plugins were told are stopped, so that each is told once.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use velarx_base::sync::Locked;

use super::Adaptation;
use crate::engine::Engine;
use crate::meta;
use crate::service::run_state;
use velarx_proto::workload::RunState;

#[derive(Default)]
struct State {
    pending: HashSet<String>,
    stopped_pods: HashSet<String>,
    /// What the plugins were told of the end of a container, by container:
    /// the lock keeps the stop and the removal of one container in order.
    containers: HashMap<String, Told>,
}

/// What the plugins were told of the end of a container.
#[derive(Clone, Copy, Default, PartialEq)]
pub enum End {
    #[default]
    Untold,
    Stopped,
    Removed,
}

/// What the plugins were told of a container: held while they are told.
pub type Told = Arc<tokio::sync::Mutex<End>>;

/// NRI as the CRI uses it: the plugins and what the CRI knows of what they
/// were told.
pub struct Nri {
    pub adaptation: Adaptation,
    state: Mutex<State>,
}

/// A pod whose plugins are told it runs: it is not shown until this is
/// dropped.
pub struct Pending {
    nri: Arc<Nri>,
    id: String,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.nri.state().pending.remove(&self.id);
    }
}

impl Nri {
    pub fn new(adaptation: Adaptation) -> Nri {
        Nri {
            adaptation,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.locked()
    }

    /// The pod `id` is not shown until the guard is dropped.
    pub fn begin(self: &Arc<Self>, id: &str) -> Pending {
        self.state().pending.insert(id.to_string());
        Pending {
            nri: self.clone(),
            id: id.to_string(),
        }
    }

    /// Whether the plugins are still told the pod runs.
    pub fn is_pending(&self, id: &str) -> bool {
        self.state().pending.contains(id)
    }

    /// True once for a pod: plugins are told it stopped by whoever gets it.
    pub fn first_stop_of_pod(&self, id: &str) -> bool {
        self.state().stopped_pods.insert(id.to_string())
    }

    /// What the plugins were told of the container `id`; held by whoever
    /// tells them that it stopped or was removed, so that they hear it once
    /// and in order.
    pub fn told(&self, id: &str) -> Told {
        self.state()
            .containers
            .entry(id.to_string())
            .or_default()
            .clone()
    }

    /// [`Nri::told`] of a container that something is known of: from its
    /// creation, when plugins saw it, until they were told it is removed.
    pub fn known(&self, id: &str) -> Option<Told> {
        self.state().containers.get(id).cloned()
    }

    pub fn forget_pod(&self, id: &str) {
        self.state().stopped_pods.remove(id);
    }

    pub fn forget_container(&self, id: &str) {
        self.state().containers.remove(id);
    }

    /// What the plugins must not be told again after a restart of the
    /// frontend: the pods that do not run and the containers that ended.
    pub async fn seed<E: Engine>(&self, engine: &E) -> Result<(), crate::engine::EngineError> {
        let mut state = Vec::new();
        for p in engine.pod_list().await? {
            if meta::is_kind(&p.spec.labels, "sandbox")
                && !crate::service::convert::sandbox_ready(&p)
            {
                state.push((true, p.id));
            }
        }
        for c in engine.container_list().await? {
            if meta::is_kind(&c.labels, "container") && run_state(&c) == RunState::Exited {
                state.push((false, c.id));
            }
        }
        let mut s = self.state();
        for (pod, id) in state {
            if pod {
                s.stopped_pods.insert(id);
            } else {
                s.containers
                    .insert(id, Arc::new(tokio::sync::Mutex::new(End::Stopped)));
            }
        }
        Ok(())
    }
}
