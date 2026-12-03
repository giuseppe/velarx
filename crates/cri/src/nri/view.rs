// SPDX-License-Identifier: Apache-2.0
//! The pods and containers of the engine as NRI shows them to plugins.
//! What the CRI has and the engine has not (the kubelet's name, namespace
//! and uid of a pod, its annotations) is in the label of the object
//! ([`crate::meta`]); the pods and containers that are not the CRI's are not
//! shown.

use std::collections::HashMap;
use velarx_nri_proto as p;
use velarx_proto::workload::{ContainerRecord, PodRecord, RunState};

use crate::meta::{self, ContainerMeta, MetaError, SandboxMeta};
use crate::service::run_state;

fn map<K, V>(m: impl IntoIterator<Item = (K, V)>) -> HashMap<K, V>
where
    K: std::hash::Hash + Eq,
{
    m.into_iter().collect()
}

/// The pod, as NRI has it; `None` for a pod that is not the CRI's.
pub fn pod(r: &PodRecord) -> Result<Option<p::PodSandbox>, MetaError> {
    if !meta::is_kind(&r.spec.labels, "sandbox") {
        return Ok(None);
    }
    let (sm, labels): (SandboxMeta, _) = meta::decode(&r.spec.labels)?;
    let namespaces = (!r.netns_path.is_empty())
        .then(|| p::LinuxNamespace {
            r#type: "network".into(),
            path: r.netns_path.clone(),
        })
        .into_iter()
        .collect();
    Ok(Some(p::PodSandbox {
        id: r.id.clone(),
        name: sm.name,
        uid: sm.uid,
        namespace: sm.namespace,
        labels: map(labels),
        annotations: map(sm.annotations),
        runtime_handler: sm.runtime_handler,
        linux: Some(p::LinuxPodSandbox {
            cgroups_path: r.cgroup_path.clone(),
            namespaces,
            ..Default::default()
        }),
        pid: u32::try_from(r.infra_pid).unwrap_or(0),
        ips: r.ips.clone(),
    }))
}

/// The state of the container: the CRI's, which says a container that was
/// never started is created.
fn state(c: &ContainerRecord) -> p::ContainerState {
    match run_state(c) {
        RunState::Created | RunState::Initialized => p::ContainerState::ContainerCreated,
        RunState::Running | RunState::Stopping => p::ContainerState::ContainerRunning,
        RunState::Paused => p::ContainerState::ContainerPaused,
        RunState::Exited => p::ContainerState::ContainerStopped,
        RunState::Unknown => p::ContainerState::ContainerUnknown,
    }
}

/// The container, as NRI has it, with the annotations of its configuration
/// (`config.json`), which is what the plugins are shown at every event, as
/// CRI-O shows them: those of the request, the engine's and what the plugins
/// added.  A container whose configuration cannot be read has those of its
/// record.
pub async fn container_of<E: crate::engine::Engine>(
    engine: &E,
    r: &ContainerRecord,
) -> Result<Option<p::Container>, MetaError> {
    let Some(mut c) = container(r)? else {
        return Ok(None);
    };
    if let Ok(spec) = engine.container_runtime_spec(&r.id).await {
        if let Some(annotations) = spec.get("annotations").and_then(|a| a.as_object()) {
            c.annotations = annotations
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .collect();
        }
    }
    Ok(Some(c))
}

/// The container, as NRI has it; `None` for one that is not the CRI's.
pub fn container(r: &ContainerRecord) -> Result<Option<p::Container>, MetaError> {
    if !meta::is_kind(&r.labels, "container") {
        return Ok(None);
    }
    let (cm, labels): (ContainerMeta, _) = meta::decode(&r.labels)?;
    let args = r.process.entrypoint.iter().chain(&r.process.command);
    Ok(Some(p::Container {
        id: r.id.clone(),
        pod_sandbox_id: r.pod_id.clone(),
        name: cm.name,
        state: state(r) as i32,
        labels: map(labels),
        annotations: map(r.annotations.clone()),
        args: args.cloned().collect(),
        env: r.process.env.clone(),
        mounts: r
            .mounts
            .iter()
            .map(|m| p::Mount {
                destination: m.destination.clone(),
                r#type: if m.source.is_empty() { "tmpfs" } else { "bind" }.into(),
                source: m.source.clone(),
                options: m.options.clone(),
            })
            .collect(),
        linux: Some(p::LinuxContainer {
            cgroups_path: r.cgroup_path.clone(),
            ..Default::default()
        }),
        pid: u32::try_from(r.pid).unwrap_or(0),
        created_at: r.created_ns,
        started_at: r.started_ns,
        finished_at: r.finished_ns,
        exit_code: r.exit_code,
        image: Some(p::Image {
            name: r.image.clone(),
            digest: r.image_digest.clone(),
            config_digest: r.image_id.clone(),
        }),
        ..Default::default()
    }))
}

/// The resources of a request of the CRI as the plugins know them: what the
/// kubelet leaves at zero is not set.
pub fn resources(r: &velarx_proto::workload::Resources) -> velarx_nri_core::Resources {
    use velarx_nri_core::{Cpu, Hugepage, Memory};
    let positive = |v: i64| (v > 0).then_some(v);
    velarx_nri_core::Resources {
        memory: Memory {
            limit: positive(r.memory_limit),
            swap: positive(r.memory_swap),
            ..Default::default()
        },
        cpu: Cpu {
            shares: u64::try_from(r.cpu_shares).ok().filter(|v| *v > 0),
            quota: (r.cpu_quota != 0).then_some(r.cpu_quota),
            period: u64::try_from(r.cpu_period).ok().filter(|v| *v > 0),
            cpus: r.cpuset_cpus.clone(),
            mems: r.cpuset_mems.clone(),
            ..Default::default()
        },
        hugepage_limits: r
            .hugepage_limits
            .iter()
            .map(|h| Hugepage {
                page_size: h.page_size.clone(),
                limit: h.limit,
            })
            .collect(),
        unified: r.unified.clone(),
        ..Default::default()
    }
}

/// The container the plugins are shown before it exists: what the CRI says
/// of it (its name, its labels and annotations) and the configuration the
/// engine would make of it, which is `spec` (the plugins before have
/// adjusted it already).
pub fn draft(
    id: &str,
    pod: &str,
    request: &velarx_proto::request::CreateContainerRequest,
    spec: &velarx_nri_core::Spec,
) -> Result<p::Container, MetaError> {
    let (cm, labels): (ContainerMeta, _) = meta::decode(&request.labels)?;
    let base = p::Container {
        id: id.to_string(),
        pod_sandbox_id: pod.to_string(),
        name: cm.name,
        state: p::ContainerState::ContainerCreated as i32,
        labels: map(labels),
        image: Some(p::Image {
            name: cm.image,
            ..Default::default()
        }),
        ..Default::default()
    };
    Ok(with_spec(base, spec))
}

/// `base` with what the configuration says of the container: what a plugin
/// may see and change of it.
pub fn with_spec(base: p::Container, spec: &velarx_nri_core::Spec) -> p::Container {
    use super::convert as c;
    use velarx_nri_core::Seccomp;
    let linux = p::LinuxContainer {
        namespaces: spec.namespaces.iter().map(c::namespace_to).collect(),
        devices: spec.devices.iter().map(c::device_to).collect(),
        resources: Some(c::resources_to(&spec.resources)),
        oom_score_adj: spec.oom_score_adj.map(|value| p::OptionalInt { value }),
        cgroups_path: spec.cgroups_path.clone(),
        io_priority: spec.io_priority.as_ref().map(c::to_io_priority),
        seccomp_policy: match &spec.seccomp {
            Seccomp::Policy(policy) => Some(c::to_seccomp(policy)),
            _ => None,
        },
        sysctl: map(spec.sysctl.clone()),
        net_devices: spec
            .net_devices
            .iter()
            .map(|(host, name)| (host.clone(), p::LinuxNetDevice { name: name.clone() }))
            .collect(),
        scheduler: spec.scheduler.as_ref().map(c::to_scheduler),
        rdt: spec.rdt.as_ref().map(c::rdt_to),
        ..Default::default()
    };
    p::Container {
        annotations: map(spec.annotations.clone()),
        args: spec.args.clone(),
        env: spec.env.clone(),
        mounts: spec.mounts.iter().map(c::mount_to).collect(),
        hooks: c::hooks_to(&spec.hooks),
        rlimits: spec.rlimits.iter().map(c::rlimit_to).collect(),
        linux: Some(linux),
        ..base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(kind: &str, meta_json: &str) -> std::collections::BTreeMap<String, String> {
        [
            (meta::KIND.to_string(), kind.to_string()),
            (meta::META.to_string(), meta_json.to_string()),
            ("app".to_string(), "web".to_string()),
        ]
        .into()
    }

    #[test]
    fn a_pod_is_what_the_kubelet_named() {
        let mut r = PodRecord {
            id: "pod1".into(),
            infra_pid: 42,
            ips: vec!["10.0.0.2".into()],
            netns_path: "/proc/42/ns/net".into(),
            ..Default::default()
        };
        r.spec.labels = labels(
            "sandbox",
            r#"{"name":"n","uid":"u","namespace":"ns","attempt":0,"annotations":{"a":"b"},"log_directory":"","runtime_handler":"h"}"#,
        );
        let pod = pod(&r).unwrap().unwrap();
        assert_eq!(
            (
                pod.id.as_str(),
                pod.name.as_str(),
                pod.uid.as_str(),
                pod.namespace.as_str()
            ),
            ("pod1", "n", "u", "ns")
        );
        assert_eq!(pod.labels["app"], "web");
        assert!(!pod.labels.contains_key(meta::KIND));
        assert_eq!(pod.annotations["a"], "b");
        assert_eq!(pod.runtime_handler, "h");
        assert_eq!(pod.pid, 42);
        assert_eq!(pod.ips, ["10.0.0.2"]);
        assert_eq!(pod.linux.unwrap().namespaces[0].path, "/proc/42/ns/net");
    }

    #[test]
    fn what_is_not_the_cris_is_not_shown() {
        assert_eq!(pod(&PodRecord::default()).unwrap(), None);
        assert_eq!(container(&ContainerRecord::default()).unwrap(), None);
    }

    #[test]
    fn a_container_that_never_started_is_created() {
        let mut r = ContainerRecord {
            id: "c1".into(),
            pod_id: "pod1".into(),
            state: RunState::Exited,
            ..Default::default()
        };
        r.labels = labels(
            "container",
            r#"{"name":"web","attempt":1,"annotations":{},"log_path":"","image":"","stop_signal":0}"#,
        );
        let c = container(&r).unwrap().unwrap();
        assert_eq!(c.name, "web");
        assert_eq!(c.pod_sandbox_id, "pod1");
        assert_eq!(c.state, p::ContainerState::ContainerCreated as i32);
        r.started_ns = 5;
        let c = container(&r).unwrap().unwrap();
        assert_eq!(c.state, p::ContainerState::ContainerStopped as i32);
    }

    /// The annotations plugins see of a container are those of its record,
    /// which have what the plugins added to it.
    #[test]
    fn the_annotations_of_a_container_are_its_records() {
        let r = ContainerRecord {
            labels: labels(
                "container",
                r#"{"name":"web","attempt":1,"annotations":{"cri":"1"},"log_path":"","image":"","stop_signal":0}"#,
            ),
            annotations: [("cri", "1"), ("plugin", "2")]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into(),
            ..Default::default()
        };
        let c = container(&r).unwrap().unwrap();
        assert_eq!(c.annotations["plugin"], "2");
        assert_eq!(c.annotations["cri"], "1");
    }

    #[test]
    fn a_container_with_no_metadata_is_an_error() {
        let r = ContainerRecord {
            labels: [(meta::KIND.to_string(), "container".to_string())].into(),
            ..Default::default()
        };
        assert!(container(&r).is_err());
    }
}
