// SPDX-License-Identifier: Apache-2.0
//! The annotations of CRI-O for the CPUs of low latency pods (its
//! high-performance hooks, `exec_cpu_affinity`) and its workloads (the
//! workload partitioning of OpenShift), made into what the engine does.

use std::collections::BTreeMap;
use velarx_proto::engine::Workload;
use velarx_proto::request::{CpuTuning, IrqBalancing, ResourceLimits, WorkloadResources};
use velarx_wire::parse::fnmatch;

pub const CPU_LOAD_BALANCING: &str = "cpu-load-balancing.crio.io";
pub const CPU_QUOTA: &str = "cpu-quota.crio.io";
pub const IRQ_LOAD_BALANCING: &str = "irq-load-balancing.crio.io";
pub const CPU_C_STATES: &str = "cpu-c-states.crio.io";
pub const CPU_FREQ_GOVERNOR: &str = "cpu-freq-governor.crio.io";
pub const CPU_SHARED: &str = "cpu-shared.crio.io";

/// The name of the pod's own share of a workload (CRI-O's infra
/// container): its infra container and the monitors.
pub const POD: &str = "POD";

/// The CFS period of a workload's `cpulimit` that gives none.
const DEFAULT_PERIOD: u64 = 100_000;

/// The workload of a pod: the first (by name) whose activation annotation
/// it has.
pub fn workload_of<'a>(
    workloads: &'a [Workload],
    pod: &BTreeMap<String, String>,
) -> Option<&'a Workload> {
    workloads
        .iter()
        .find(|w| pod.contains_key(&w.activation_annotation))
}

/// The resources of the container `name` of a pod of the workload `w`:
/// those of the workload, with what the annotation `PREFIX/NAME` of the pod
/// gives in their place.
pub fn workload_resources(
    w: &Workload,
    pod: &BTreeMap<String, String>,
    name: &str,
) -> Result<WorkloadResources, String> {
    let key = format!("{}/{name}", w.annotation_prefix);
    let Some(value) = pod.get(&key).filter(|_| !w.annotation_prefix.is_empty()) else {
        return Ok(w.resources.clone());
    };
    let given: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(value).map_err(|e| format!("the annotation {key}: {e}"))?;
    let mut merged = match serde_json::to_value(&w.resources) {
        Ok(serde_json::Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    merged.extend(given);
    let r: WorkloadResources = serde_json::from_value(serde_json::Value::Object(merged))
        .map_err(|e| format!("the annotation {key}: {e}"))?;
    if !r.cpuset.is_empty()
        && velarx_limit_core::cpuset_mask(
            r.cpuset.as_bytes(),
            &mut [0; velarx_limit_core::MASK_BYTES],
        )
        .is_none()
    {
        return Err(format!(
            "the annotation {key}: {:?} is not a list of CPUs",
            r.cpuset
        ));
    }
    Ok(r)
}

/// The CPU limits of `r` in those of a container (CRI-O's `MutateSpec`): a
/// `cpulimit` in millicores is a quota of the period.
pub fn apply_workload(r: &WorkloadResources, limits: &mut ResourceLimits) {
    if !r.cpuset.is_empty() {
        limits.cpuset_cpus = Some(r.cpuset.clone());
    }
    if r.cpushares != 0 {
        limits.cpu_shares = Some(r.cpushares);
    }
    if r.cpuquota != 0 {
        limits.cpu_quota = Some(r.cpuquota);
    }
    if r.cpuperiod != 0 {
        limits.cpu_period = Some(r.cpuperiod);
    }
    if r.cpulimit > 0 {
        let period = *limits.cpu_period.get_or_insert(DEFAULT_PERIOD);
        limits.cpu_quota = Some((r.cpulimit * period as i64 / 1000).max(1000));
    }
}

/// The value of the annotation `key` of the pod for its container `name`:
/// `key/name`, else `key` (unless `own` only), when `allowed` lists it.
fn annotation<'a>(
    pod: &'a BTreeMap<String, String>,
    key: &str,
    name: &str,
    own: bool,
    allowed: &[String],
) -> Option<&'a str> {
    if !allowed.iter().any(|p| fnmatch(p, key)) {
        return None;
    }
    pod.get(&format!("{key}/{name}"))
        .or_else(|| pod.get(key).filter(|_| !own))
        .map(String::as_str)
}

/// `disable`, and CRI-O's older `true`.
fn disabled(v: Option<&str>) -> bool {
    matches!(v, Some("disable" | "true"))
}

/// The resume latency of `cpu-c-states.crio.io`: `enable` (all states),
/// `disable` (none deeper than polling), `max_latency:MICROSECONDS`.
fn resume_latency(v: &str) -> Result<String, String> {
    match v {
        "enable" => Ok("0".into()),
        "disable" => Ok("n/a".into()),
        _ => v
            .strip_prefix("max_latency:")
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.to_string())
            .ok_or_else(|| {
                format!(
                    "the annotation {CPU_C_STATES} = {v:?}: enable, disable or max_latency:MICROSECONDS"
                )
            }),
    }
}

/// The tuning of the CPUs of the container `name` of a pod with the
/// annotations `pod` (as CRI-O's high-performance hooks read them), allowed
/// by the patterns `allowed`; `exec_first` is its handler's
/// `exec_cpu_affinity = "first"`.  As CRI-O's, it is for a container of a
/// guaranteed pod (not in a `burstable` or `besteffort` cgroup) with whole
/// CPUs of its own; any other is left alone.
pub fn tuning_of(
    pod: &BTreeMap<String, String>,
    cgroup_parent: &str,
    name: &str,
    limits: Option<&ResourceLimits>,
    allowed: &[String],
    exec_first: bool,
) -> Result<Option<CpuTuning>, String> {
    let whole = limits.is_some_and(|l| {
        l.cpu_shares.is_some_and(|s| s > 0 && s % 1024 == 0)
            && l.cpuset_cpus
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty())
    });
    let parent = cgroup_parent.to_ascii_lowercase();
    if !whole || parent.contains("burstable") || parent.contains("besteffort") {
        return Ok(None);
    }
    let get = |key, own| annotation(pod, key, name, own, allowed);
    let t = CpuTuning {
        no_load_balancing: disabled(get(CPU_LOAD_BALANCING, false)),
        no_cfs_quota: disabled(get(CPU_QUOTA, false)),
        irq: match get(IRQ_LOAD_BALANCING, false) {
            Some("disable" | "true") => IrqBalancing::Off,
            Some("housekeeping") => IrqBalancing::Housekeeping,
            _ => IrqBalancing::Balanced,
        },
        c_states: allowed
            .iter()
            .any(|p| fnmatch(p, CPU_C_STATES))
            .then(|| pod.get(CPU_C_STATES))
            .flatten()
            .map(|v| resume_latency(v))
            .transpose()?,
        freq_governor: allowed
            .iter()
            .any(|p| fnmatch(p, CPU_FREQ_GOVERNOR))
            .then(|| pod.get(CPU_FREQ_GOVERNOR))
            .flatten()
            .filter(|g| !g.is_empty())
            .cloned(),
        shared_cpus: get(CPU_SHARED, true) == Some("enable"),
        exec_first_cpu: exec_first,
    };
    Ok((t != CpuTuning::default()).then_some(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn guaranteed(cpus: &str) -> ResourceLimits {
        ResourceLimits {
            cpu_shares: Some(2048),
            cpuset_cpus: Some(cpus.into()),
            ..Default::default()
        }
    }

    fn all() -> Vec<String> {
        [
            CPU_LOAD_BALANCING,
            CPU_QUOTA,
            IRQ_LOAD_BALANCING,
            CPU_C_STATES,
            CPU_FREQ_GOVERNOR,
            CPU_SHARED,
        ]
        .map(String::from)
        .to_vec()
    }

    #[test]
    fn the_annotations_of_a_guaranteed_pod_tune_its_cpus() {
        let p = pod(&[
            (CPU_LOAD_BALANCING, "disable"),
            (CPU_QUOTA, "true"),
            (IRQ_LOAD_BALANCING, "housekeeping"),
            (CPU_C_STATES, "max_latency:10"),
            (CPU_FREQ_GOVERNOR, "performance"),
            ("cpu-shared.crio.io/app", "enable"),
        ]);
        let l = guaranteed("2-3");
        let t = tuning_of(&p, "/kubepods/pod1", "app", Some(&l), &all(), true)
            .unwrap()
            .unwrap();
        assert_eq!(
            t,
            CpuTuning {
                no_load_balancing: true,
                no_cfs_quota: true,
                irq: IrqBalancing::Housekeeping,
                c_states: Some("10".into()),
                freq_governor: Some("performance".into()),
                shared_cpus: true,
                exec_first_cpu: true,
            }
        );
        // (the shared CPUs are of the container named only)
        let t = tuning_of(&p, "/kubepods/pod1", "other", Some(&l), &all(), false)
            .unwrap()
            .unwrap();
        assert!(!t.shared_cpus);
    }

    #[test]
    fn the_annotation_of_a_container_wins_over_that_of_its_pod() {
        let p = pod(&[
            (IRQ_LOAD_BALANCING, "disable"),
            ("irq-load-balancing.crio.io/app", "enable"),
            ("cpu-quota.crio.io/app", "disable"),
        ]);
        let l = guaranteed("2");
        let t = tuning_of(&p, "", "app", Some(&l), &all(), false)
            .unwrap()
            .unwrap();
        assert_eq!(t.irq, IrqBalancing::Balanced);
        assert!(t.no_cfs_quota);
        let t = tuning_of(&p, "", "db", Some(&l), &all(), false)
            .unwrap()
            .unwrap();
        assert_eq!((t.irq, t.no_cfs_quota), (IrqBalancing::Off, false));
    }

    #[test]
    fn only_a_guaranteed_container_with_whole_cpus_and_allowed_annotations_is_tuned() {
        let p = pod(&[(CPU_LOAD_BALANCING, "disable")]);
        let l = guaranteed("2");
        let tuned = |parent: &str, l: Option<&ResourceLimits>, allowed: &[String]| {
            tuning_of(&p, parent, "app", l, allowed, false).unwrap()
        };
        assert!(tuned("kubepods.slice", Some(&l), &all()).is_some());
        assert!(tuned("kubepods-burstable-pod1.slice", Some(&l), &all()).is_none());
        assert!(tuned("/kubepods/besteffort/pod1", Some(&l), &all()).is_none());
        assert!(tuned("", None, &all()).is_none());
        let half = ResourceLimits {
            cpu_shares: Some(512),
            ..l.clone()
        };
        assert!(tuned("", Some(&half), &all()).is_none());
        let no_cpuset = ResourceLimits {
            cpuset_cpus: None,
            ..l.clone()
        };
        assert!(tuned("", Some(&no_cpuset), &all()).is_none());
        assert!(tuned("", Some(&l), &[]).is_none());
        assert!(tuned("", Some(&l), &["*.crio.io".into()]).is_some());
    }

    #[test]
    fn the_c_states_are_enable_disable_or_a_latency() {
        let l = guaranteed("2");
        let c = |v: &str| {
            tuning_of(&pod(&[(CPU_C_STATES, v)]), "", "a", Some(&l), &all(), false)
                .map(|t| t.and_then(|t| t.c_states))
        };
        assert_eq!(c("enable").unwrap().as_deref(), Some("0"));
        assert_eq!(c("disable").unwrap().as_deref(), Some("n/a"));
        assert_eq!(c("max_latency:20").unwrap().as_deref(), Some("20"));
        for bad in ["max_latency:0", "max_latency:x", "off"] {
            assert!(c(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_workload_gives_its_resources_or_those_of_the_annotation() {
        let w = Workload {
            name: "management".into(),
            activation_annotation: "target.workload.openshift.io/management".into(),
            annotation_prefix: "resources.workload.openshift.io".into(),
            allowed_annotations: vec![],
            resources: WorkloadResources {
                cpushares: 2,
                cpuset: "0-1".into(),
                ..Default::default()
            },
        };
        let ws = [w.clone()];
        let p = pod(&[
            (
                "target.workload.openshift.io/management",
                "{\"effect\": \"PreferredDuringScheduling\"}",
            ),
            (
                "resources.workload.openshift.io/app",
                "{\"cpushares\": 400, \"cpulimit\": 1500}",
            ),
        ]);
        assert_eq!(
            workload_of(&ws, &p).map(|w| w.name.as_str()),
            Some("management")
        );
        assert!(workload_of(&ws, &pod(&[])).is_none());
        let r = workload_resources(&w, &p, "app").unwrap();
        assert_eq!(
            (r.cpushares, r.cpulimit, r.cpuset.as_str()),
            (400, 1500, "0-1")
        );
        let mut l = ResourceLimits::default();
        apply_workload(&r, &mut l);
        assert_eq!(
            (
                l.cpu_shares,
                l.cpu_quota,
                l.cpu_period,
                l.cpuset_cpus.as_deref()
            ),
            (Some(400), Some(150_000), Some(100_000), Some("0-1"))
        );
        assert_eq!(workload_resources(&w, &p, POD).unwrap(), w.resources);
        let bad = pod(&[("resources.workload.openshift.io/app", "{\"cpuset\": \"x\"}")]);
        assert!(workload_resources(&w, &bad, "app").is_err());
        let bad = pod(&[("resources.workload.openshift.io/app", "nope")]);
        assert!(workload_resources(&w, &bad, "app").is_err());
        // (a small limit is a quota of 1000 microseconds at least)
        let mut l = ResourceLimits::default();
        apply_workload(
            &WorkloadResources {
                cpulimit: 1,
                ..Default::default()
            },
            &mut l,
        );
        assert_eq!(l.cpu_quota, Some(1000));
    }
}
