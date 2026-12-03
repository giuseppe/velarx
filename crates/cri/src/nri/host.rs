// SPDX-License-Identifier: Apache-2.0
//! The CRI as the adaptation's host: the state a plugin is synchronized
//! with, and what plugins ask of the containers outside of a call.

use std::sync::Arc;
use tracing::warn;
use velarx_nri_core::policy::{self, Facts};
use velarx_nri_core::{Resources, Update, Updates};
use velarx_proto::engine::UpdateSpec;

use super::adaptation::{Eviction, Host, Snapshot};
use super::view;
use crate::engine::{found, Engine};
use crate::meta;
use velarx_ttrpc::BoxFuture;

/// The engine as the state NRI shows, and the hands that change it.
pub struct EngineHost<E: Engine> {
    pub engine: Arc<E>,
}

impl<E: Engine> Host for EngineHost<E> {
    fn snapshot(&self) -> BoxFuture<'_, Result<Snapshot, String>> {
        Box::pin(async move { snapshot(self.engine.as_ref()).await })
    }

    fn update(
        &self,
        plugin: &str,
        updates: Updates,
        evictions: Vec<Eviction>,
    ) -> BoxFuture<'_, Vec<Update>> {
        let plugin = format!("NRI plugin {plugin}");
        Box::pin(async move {
            evict(self.engine.as_ref(), &plugin, &evictions).await;
            apply_updates(self.engine.as_ref(), &updates).await
        })
    }
}

/// Whether `id` is the whole id of a container of the CRI: not the infra
/// container of a pod, not a container of another frontend of the engine,
/// not a name or a prefix the engine would resolve.  Those are the only
/// containers a plugin may update or evict.
async fn of_the_cri<E: Engine>(engine: &E, id: &str) -> bool {
    engine
        .container_inspect(id)
        .await
        .is_ok_and(|r| r.id == id && meta::is_kind(&r.labels, "container"))
}

/// Stop the containers that `who` (a plugin, or the plugins) evicted.
pub async fn evict<E: Engine>(engine: &E, who: &str, evictions: &[Eviction]) {
    for e in evictions {
        let done = if of_the_cri(engine, &e.container).await {
            engine
                .container_stop(&e.container, 0)
                .await
                .map_err(|e| e.to_string())
        } else {
            Err("it is not a container of the CRI".to_string())
        };
        match done {
            Ok(()) => warn!("{who} evicted {}: {}", e.container, e.reason),
            Err(err) => warn!("{who}: cannot evict {}: {err}", e.container),
        }
    }
}

/// The pods and containers of the CRI there are.
pub async fn snapshot<E: Engine>(engine: &E) -> Result<Snapshot, String> {
    let mut out = Snapshot::default();
    for listed in engine.pod_list().await.map_err(|e| e.to_string())? {
        if !meta::is_kind(&listed.spec.labels, "sandbox") {
            continue;
        }
        // (the list leaves the addresses and the namespaces out)
        let Some(full) = found(engine.pod_inspect(&listed.id).await).map_err(|e| e.to_string())?
        else {
            continue;
        };
        if let Some(pod) = view::pod(&full).map_err(|e| e.to_string())? {
            out.pods.push(pod);
        }
    }
    for c in engine.container_list().await.map_err(|e| e.to_string())? {
        if let Some(c) = view::container_of(engine, &c)
            .await
            .map_err(|e| e.to_string())?
        {
            out.containers.push(c);
        }
    }
    Ok(out)
}

/// What the engine can change of a running container.  What it cannot is
/// an error that names it: nothing is ignored.
pub fn update_spec(r: &Resources) -> Result<UpdateSpec, String> {
    let m = &r.memory;
    let unsupported = [
        ("memory.kernel", m.kernel.is_some()),
        ("memory.kernel_tcp", m.kernel_tcp.is_some()),
        ("memory.swappiness", m.swappiness.is_some()),
        ("memory.disable_oom_killer", m.disable_oom_killer.is_some()),
        ("memory.use_hierarchy", m.use_hierarchy.is_some()),
        ("cpu.realtime_runtime", r.cpu.realtime_runtime.is_some()),
        ("cpu.realtime_period", r.cpu.realtime_period.is_some()),
        ("hugepage_limits", !r.hugepage_limits.is_empty()),
        ("blockio_class", r.blockio_class.is_some()),
        ("rdt_class", r.rdt_class.is_some()),
        ("devices", !r.devices.is_empty()),
    ];
    if let Some((what, _)) = unsupported.iter().find(|(_, set)| *set) {
        return Err(format!(
            "velarx cannot change {what} of a running container"
        ));
    }
    Ok(UpdateSpec {
        memory: m.limit,
        memory_reservation: m.reservation,
        memory_swap: m.swap,
        cpu_quota: r.cpu.quota,
        cpu_period: r.cpu.period,
        cpu_shares: r.cpu.shares,
        cpuset_cpus: Some(r.cpu.cpus.clone()).filter(|c| !c.is_empty()),
        cpuset_mems: Some(r.cpu.mems.clone()).filter(|c| !c.is_empty()),
        pids_limit: r.pids,
        unified: r.unified.clone(),
        ..Default::default()
    })
}

/// Change the resources of the containers as `updates` say, after the
/// rules of the engine for them; the updates that could not be done
/// (and do not ignore failures) are returned.
pub async fn apply_updates<E: Engine>(engine: &E, updates: &Updates) -> Vec<Update> {
    let facts = Facts {
        hugetlb: engine
            .version()
            .await
            .is_ok_and(|v| v.cgroup_controllers.iter().any(|c| c == "hugetlb")),
        ..Facts::default()
    };
    let refused = policy::check_update(&facts, updates).err();
    let mut failed = Vec::new();
    for u in updates.updates() {
        let done = match (&refused, update_spec(&u.resources)) {
            (Some(r), _) => Err(r.to_string()),
            (None, Err(e)) => Err(e),
            (None, Ok(_)) if !of_the_cri(engine, &u.container).await => {
                Err("it is not a container of the CRI".to_string())
            }
            (None, Ok(spec)) => engine
                .container_amend(&u.container, spec)
                .await
                .map_err(|e| e.to_string()),
        };
        if let Err(why) = done {
            if !u.ignore_failure {
                warn!("NRI: the update of {} failed: {why}", u.container);
                failed.push(u);
            }
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unified_files_of_a_plugin_reach_the_update_and_hugepages_do_not() {
        let mut r = Resources::default();
        r.unified.insert("memory.high".into(), "max".into());
        r.unified.insert("cpu.weight".into(), "100".into());
        let spec = update_spec(&r).unwrap();
        assert_eq!(spec.unified, r.unified);
        r.hugepage_limits.push(Default::default());
        let e = update_spec(&r).unwrap_err();
        assert!(e.contains("hugepage_limits"), "{e}");
    }
}
