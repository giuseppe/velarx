// SPDX-License-Identifier: Apache-2.0
//! The metrics of pods and their containers in the names of cAdvisor:
//! `GET /libpod/metrics/descriptors`, `GET /libpod/pods/metrics` (the pods
//! that run) and `GET /libpod/pods/{name}/metrics`.  The samples are those of
//! `services::metrics`, with the values of the labels in the order of the
//! descriptor.

use super::error::{ApiError, ApiResult};
use super::events::now_nanos;
use super::{lifecycle, pods};
use crate::api::AppState;
use std::path::{Path, PathBuf};
use velarx_core::services::metrics::{self, Filesystem, Identity, Reading};
use velarx_core::services::Pod;
use velarx_db::ContainerRecord;
use velarx_wire::wire::{ContainerMetrics, Descriptor, PodMetrics};

pub fn descriptors() -> Vec<Descriptor> {
    metrics::descriptors()
}

/// The samples of a container that runs; None when it does not.
async fn container_of(
    state: &AppState,
    rec: &ContainerRecord,
    pid: i32,
    started_ns: i64,
) -> Option<ContainerMetrics> {
    // (`--cgroups=disabled`: the cgroup it is in is not its own)
    if !velarx_core::services::has_own_cgroup(rec) {
        return None;
    }
    let manager = state.container_service.cgroup_manager.as_ref()?;
    let dir = manager.cgroup_dir_of_pid(pid).ok()?;
    let stats = velarx_core::services::stats_at(&dir).ok()?;
    let upper = state.container_service.writable_paths(&rec.id).ok()?.upper;
    let (used, _) = super::archive::upper_usage(state, &rec.id).await;
    let filesystem: Option<Filesystem> = {
        let upper = upper.clone();
        tokio::task::spawn_blocking(move || metrics::filesystem_of(&upper, used.max(0) as u64))
            .await
            .ok()
            .flatten()
    };
    let name = rec.name.clone().unwrap_or_default();
    let image = match lifecycle::config_of(rec) {
        Ok(cfg) => cfg.image,
        Err(e) => {
            // (the container is left out of the metrics, not given an empty image)
            tracing::warn!("No metrics for container {}: {}", rec.id, e.message);
            return None;
        }
    };
    let id = rec.id.clone();
    let samples = tokio::task::spawn_blocking(move || {
        let reading = Reading {
            who: Identity {
                id: &id,
                name: &name,
                image: &image,
            },
            stats: &stats,
            dir: &dir,
            started_ns,
            now_ns: now_nanos(),
            filesystem,
        };
        (metrics::container_samples(&reading), name)
    })
    .await
    .ok()?;
    Some(ContainerMetrics {
        id: rec.id.clone(),
        name: samples.1,
        samples: samples.0,
    })
}

/// The cgroup of the pod, when the pod has one of its own (a pod with
/// limits): the pod's directory above the cgroup of its infra container
/// (`<pod>/<infra>` in the server's tree) or its slice (the scope
/// of the infra container is in it), or its cgroup parent when that is the
/// cgroup of the pod.
fn infra_pod_dir(state: &AppState, pod: &Pod, infra_pid: i32) -> Option<PathBuf> {
    if pod.spec.cgroup_parent_is_pod {
        return sandbox_dir(state, pod);
    }
    let manager = state.container_service.cgroup_manager.as_ref()?;
    let dir = manager.cgroup_dir_of_pid(infra_pid).ok()?;
    let slice = format!("-velarx_pod_{}.slice", pod.id);
    let pod_dir = dir.ancestors().skip(1).take(2).find(|d| {
        d.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == pod.id || n.ends_with(&slice))
    })?;
    Some(pod_dir.to_path_buf())
}

/// The usage of the cgroup of a pod at `dir`.
fn usage_at(dir: &Path) -> Option<velarx_proto::pod::PodUsage> {
    let s = velarx_core::services::stats_at(dir).ok()?;
    Some(velarx_proto::pod::PodUsage {
        cpu_usage_ns: s.cpu_usage_usec.saturating_mul(1000),
        memory_usage: s.memory_usage,
        memory_working_set: s.memory_usage.saturating_sub(s.memory_inactive_file),
        memory_rss: s.memory_anon,
        memory_limit: s.memory_limit.unwrap_or(0),
        swap_usage: s.memory_swap_usage,
        swap_limit: s.memory_swap_limit.unwrap_or(0),
        pressure: s.pressure,
    })
}

/// Whether the cgroup of `pod` counts what its members use: not with
/// `--share-parent=false`, whose members are outside it (theirs are summed).
fn counted(pod: &Pod) -> bool {
    !pod.spec.no_share_parent
}

/// The cgroup of the pod `pod` that has no infra container.
fn sandbox_dir(state: &AppState, pod: &Pod) -> Option<PathBuf> {
    let manager = state.container_service.cgroup_manager.as_ref()?;
    let path = state.pod_service.cgroup_path(pod).ok()?;
    // (a pod cgroup that is gone has no counters: the members' are used)
    manager
        .cgroup_dir_of(&path)
        .filter(|d| !path.is_empty() && d.exists())
}

/// The metrics of a pod: its network (the namespace of its infra container)
/// and its containers that run, the infra container left out.
pub(crate) async fn pod_metrics_of(state: &AppState, pod: &Pod) -> PodMetrics {
    let mut out = PodMetrics {
        id: pod.id.clone(),
        name: pod.name.clone(),
        time_ns: now_nanos(),
        samples: Vec::new(),
        containers: Vec::new(),
        usage: None,
    };
    // (the cgroup of the pod, and the processes of the members measured)
    let mut pod_dir = None;
    let mut measured = Vec::new();
    for (rec, asked) in pods::records_observed(state, pod).await {
        let st = lifecycle::status_from(state, &rec, asked).await;
        if !st.alive() || st.pid <= 0 {
            continue;
        }
        if Some(&rec.id) == pod.infra_container_id.as_ref() {
            let dev = PathBuf::from(format!("/proc/{}/net/dev", st.pid));
            let text = match tokio::fs::read_to_string(&dev).await {
                Ok(text) => Some(text),
                // (the infra container ended meanwhile)
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) =>
                {
                    None
                }
                Err(e) => {
                    tracing::warn!("Cannot read {}: {e}", dev.display());
                    None
                }
            };
            if let Some(text) = text {
                out.samples = network_of(&rec, &text);
            }
            pod_dir = counted(pod)
                .then(|| infra_pod_dir(state, pod, st.pid))
                .flatten();
            continue;
        }
        if let Some(c) = container_of(state, &rec, st.pid, st.started_ns).await {
            out.containers.push(c);
            measured.push(st.pid);
        }
    }
    if pod.sandbox.is_some() {
        // (the network is that of the sandbox, the cgroup of the pod is
        // above those of its containers)
        if let Some(text) = sandbox_net_dev(state, pod).await {
            let of = Identity {
                id: &pod.id,
                name: &pod.name,
                image: "",
            };
            out.samples = metrics::network_samples(&of, &text);
        }
        // (the cgroup of the pod is there as long as the pod is, with the
        // counters of the members that ended)
        pod_dir = counted(pod).then(|| sandbox_dir(state, pod)).flatten();
    }
    // (a member with a cgroup parent of its own is outside it: the members'
    // are summed then)
    out.usage = pod_dir
        .filter(|dir| {
            let manager = state.container_service.cgroup_manager.as_ref();
            let of = |pid: &i32| manager.and_then(|m| m.cgroup_dir_of_pid(*pid).ok());
            all_below(dir, measured.iter().map(of))
        })
        .and_then(|dir| usage_at(&dir));
    out
}

/// Whether every one of `members` (none: not known) is in `dir`, or below.
fn all_below(dir: &Path, mut members: impl Iterator<Item = Option<PathBuf>>) -> bool {
    members.all(|m| m.is_some_and(|m| m.starts_with(dir)))
}

/// The metrics of the interfaces of `text`, a `/proc/net/dev`, as those of
/// the container `rec`, whose network namespace it is.
fn network_of(rec: &velarx_db::ContainerRecord, text: &str) -> Vec<velarx_wire::wire::Sample> {
    let name = rec.name.clone().unwrap_or_default();
    match lifecycle::config_of(rec) {
        Ok(cfg) => metrics::network_samples(
            &Identity {
                id: &rec.id,
                name: &name,
                image: &cfg.image,
            },
            text,
        ),
        Err(e) => {
            tracing::warn!("No network metrics for the pod: {}", e.message);
            Vec::new()
        }
    }
}

/// The `/proc/net/dev` of the network namespace of the sandbox of `pod`:
/// for one on the network of the host, that of a member that runs (the one
/// it was started in, which may not be this process's, nor one it may
/// enter); none without one.
async fn sandbox_net_dev(state: &AppState, pod: &Pod) -> Option<String> {
    let sandbox = state.container_service.sandbox(&pod.id)?;
    let Some(ns) = sandbox.netns() else {
        return member_net_dev(state, pod).await;
    };
    let ns = ns.fd().try_clone_to_owned().ok()?;
    let text = tokio::task::spawn_blocking(move || {
        velarx_netkernel::bridge::in_netns(std::os::fd::AsFd::as_fd(&ns), || {
            std::fs::read_to_string("/proc/thread-self/net/dev")
        })
    })
    .await
    .ok()?;
    match text {
        Ok(text) => Some(text),
        Err(e) => {
            tracing::warn!("Cannot read the counters of the network of the pod: {e}");
            None
        }
    }
}

/// The `/proc/net/dev` of a member of `pod` that runs, read through its
/// process, which is still it after the read.
async fn member_net_dev(state: &AppState, pod: &Pod) -> Option<String> {
    for id in &pod.container_ids {
        let Ok(rec) = lifecycle::resolve(state, id).await else {
            continue;
        };
        let st = lifecycle::status(state, &rec).await;
        if !st.has_process() {
            continue;
        }
        let Ok(text) = tokio::fs::read_to_string(format!("/proc/{}/net/dev", st.pid)).await else {
            continue;
        };
        let again = lifecycle::status(state, &rec).await;
        if again.has_process() && again.pid == st.pid {
            return Some(text);
        }
    }
    None
}

/// The pods that run, or the pod `name`.
pub(crate) async fn pods_metrics(
    state: &AppState,
    name: Option<&str>,
) -> ApiResult<Vec<PodMetrics>> {
    let list = match name {
        Some(n) => vec![pods::get(state, n).await?],
        None => state
            .pod_service
            .list()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?,
    };
    let mut out = Vec::new();
    for pod in &list {
        out.push(pod_metrics_of(state, pod).await);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The counters of the cgroup of a pod are its members' only when every
    /// member measured is in it: one with a cgroup parent of its own, or
    /// whose cgroup is not known, is not counted there.
    #[test]
    fn a_pod_counts_its_members_only_when_all_are_in_its_cgroup() {
        let pod = Path::new("/sys/fs/cgroup/pod");
        let inside = || Some(PathBuf::from("/sys/fs/cgroup/pod/a/container"));
        assert!(all_below(pod, [inside(), inside()].into_iter()));
        assert!(all_below(pod, std::iter::empty()));
        let own = Some(PathBuf::from("/sys/fs/cgroup/elsewhere/b"));
        assert!(!all_below(pod, [inside(), own].into_iter()));
        assert!(!all_below(pod, [inside(), None].into_iter()));
        // (a path that only starts with the same letters is not below)
        let next = Some(PathBuf::from("/sys/fs/cgroup/pod2/c"));
        assert!(!all_below(pod, [next].into_iter()));
    }

    /// The usage of a pod is read from its cgroup directory, with no process
    /// of it to find the directory by.
    #[test]
    fn the_usage_of_a_pod_is_read_from_its_cgroup() {
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in [
            ("memory.current", "4096\n"),
            ("memory.max", "max\n"),
            ("cpu.stat", "usage_usec 9\nuser_usec 5\n"),
        ] {
            std::fs::write(dir.path().join(file), text).unwrap();
        }
        let usage = usage_at(dir.path()).unwrap();
        assert_eq!(usage.cpu_usage_ns, 9000);
        assert_eq!(usage.memory_usage, 4096);
    }
}
