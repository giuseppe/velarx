// SPDX-License-Identifier: Apache-2.0
//! Pods (libpod only): PodSpecGenerator, ListPodsReport, InspectPodData and
//! the `{Errs, Id}` reports of the operations.

use super::call::{id_matches, label_matches, Filters};
use super::error::{ApiError, ApiResult, Kind};
use super::events::Event;
use super::lifecycle;
use crate::api::AppState;
use futures::StreamExt;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use velarx_core::services::StartCheck;
use velarx_core::services::{Pod, PodError, PodResources, PodSpec, PodState};
use velarx_proto::pod::PodAction;

use velarx_proto::workload::EventKind;
use velarx_proto::workload::{PodMember, PodRecord, PodStatus, RunState};
use velarx_wire::request::NetworkMode;
use velarx_wire::wire::TopResult;

/// The pod of a container: (pod id, pod name, is the infra container).
pub(super) type PodOf = (String, String, bool);

/// The pod of every container that is in one, from a single listing.
pub(super) async fn pod_index(state: &AppState) -> HashMap<String, PodOf> {
    let mut index = HashMap::new();
    let pods = state.pod_service.list().await.unwrap_or_else(|e| {
        tracing::warn!("Cannot list the pods: {e}");
        Vec::new()
    });
    for p in pods {
        if let Some(infra) = &p.infra_container_id {
            index.insert(infra.clone(), (p.id.clone(), p.name.clone(), true));
        }
        for c in &p.container_ids {
            index.insert(c.clone(), (p.id.clone(), p.name.clone(), false));
        }
    }
    index
}

/// The pod of a container, for the container list and inspect.
pub(super) async fn pod_of_container(state: &AppState, container_id: &str) -> Option<PodOf> {
    pod_index(state).await.remove(container_id)
}

/// The containers of a pod, the infra container first, with their records.
pub(super) async fn records(state: &AppState, p: &Pod) -> Vec<velarx_db::ContainerRecord> {
    records_observed(state, p)
        .await
        .into_iter()
        .map(|(rec, _)| rec)
        .collect()
}

/// [`records`], each with the state the runtime gave when it was found (see
/// `lifecycle::status_from`).
pub(super) async fn records_observed(
    state: &AppState,
    p: &Pod,
) -> Vec<(
    velarx_db::ContainerRecord,
    Option<velarx_runtime::container::ContainerStatus>,
)> {
    let ids: Vec<String> = member_ids(p).cloned().collect();
    futures::stream::iter(ids)
        .map(|id| async move { state.container_service.inspect_observed(&id).await.ok() })
        .buffered(AT_ONCE)
        .filter_map(std::future::ready)
        .collect()
        .await
}

/// How many members are looked at together.
const AT_ONCE: usize = 16;

/// The IDs of the containers of a pod, the infra container first.
fn member_ids(p: &Pod) -> impl Iterator<Item = &String> {
    p.infra_container_id.iter().chain(p.container_ids.iter())
}

/// The members of the pods `wanted` (the values of the `pod` filter of the
/// container list) names, each as `pod inspect` finds one (a name before a
/// prefix of one ID); a value no pod has selects none.  As
/// `list_observed_in` gives them: one that cannot be read is there, with no
/// state.
pub(super) async fn members_selected(
    state: &AppState,
    wanted: &[String],
    all: bool,
) -> ApiResult<
    Vec<(
        velarx_db::ContainerRecord,
        Option<velarx_runtime::container::ContainerStatus>,
    )>,
> {
    if wanted.iter().any(String::is_empty) {
        return Err(ApiError::internal("name or ID cannot be empty"));
    }
    let pods = state
        .pod_service
        .find_all(wanted)
        .await
        .map_err(pod_error)?;
    let ids: HashSet<&str> = pods
        .iter()
        .flat_map(member_ids)
        .map(String::as_str)
        .collect();
    Ok(state.container_service.list_observed_in(&ids, all).await?)
}

async fn member_of(
    state: &AppState,
    rec: velarx_db::ContainerRecord,
    asked: Option<velarx_runtime::container::ContainerStatus>,
    restart_count: u32,
) -> PodMember {
    let status = lifecycle::status_from(state, &rec, asked).await;
    PodMember {
        init: velarx_core::services::init_kind(&rec).is_some(),
        id: rec.id,
        name: rec.name.unwrap_or_default(),
        state: status.state,
        restart_count: i64::from(restart_count),
    }
}

/// The members of each of `pods`, the infra container first: one listing of
/// the containers (see `list_observed_in`: one that cannot be read is there,
/// with no state) and one query of their exts.
async fn pod_members(state: &AppState, pods: &[Pod]) -> ApiResult<Vec<Vec<PodMember>>> {
    let ids: HashSet<&str> = pods
        .iter()
        .flat_map(member_ids)
        .map(String::as_str)
        .collect();
    let listed = state.container_service.list_observed_in(&ids, true).await?;
    let refs: Vec<&velarx_db::ContainerRecord> = listed.iter().map(|(rec, _)| rec).collect();
    let exts = state
        .container_service
        .container_exts(&refs)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("Cannot read the restart counts of the pod members: {e}");
            HashMap::new()
        });
    let observed: HashMap<&str, _> = listed.iter().map(|f| (f.0.id.as_str(), f)).collect();
    let mut found = Vec::new();
    for (i, p) in pods.iter().enumerate() {
        for id in member_ids(p) {
            if let Some((rec, asked)) = observed.get(id.as_str()) {
                let restart_count = exts.get(&rec.id).map_or(0, |e| e.restart_count);
                found.push((i, rec.clone(), asked.clone(), restart_count));
            }
        }
    }
    let mut out: Vec<Vec<PodMember>> = pods.iter().map(|_| Vec::new()).collect();
    let mut done = futures::stream::iter(found)
        .map(|(i, rec, asked, restart_count)| async move {
            (i, member_of(state, rec, asked, restart_count).await)
        })
        .buffered(AT_ONCE);
    while let Some((i, m)) = done.next().await {
        out[i].push(m);
    }
    Ok(out)
}

async fn members(state: &AppState, p: &Pod) -> ApiResult<Vec<PodMember>> {
    Ok(pod_members(state, std::slice::from_ref(p))
        .await?
        .pop()
        .unwrap_or_default())
}

/// Whether the pod has a sandbox without an infra container, and it is up.
fn sandbox_up(state: &AppState, p: &Pod) -> bool {
    p.sandbox.is_some() && state.pod_service.sandbox_ready(p)
}

/// Whether a stop of the pod `p`, whose members say `status`, has something
/// to do: a member that runs, or a sandbox to stop (whose namespaces may be
/// gone, its network still to release; one whose teardown did not end, also
/// of a pod that is stopped, is torn down again).
fn stop_has_work(p: &Pod, status: PodStatus) -> bool {
    let open = p.sandbox.is_some() && (p.state != PodState::Stopped || p.closing);
    open || matches!(
        status,
        PodStatus::Running | PodStatus::Degraded | PodStatus::Paused
    )
}

/// Whether the pod has a sandbox without an infra container which is not up
/// (`up`): stopped, or with namespaces that cannot be opened again.
fn sandbox_down(p: &Pod, up: bool) -> bool {
    p.sandbox.is_some() && !up
}

/// podman's pod states, from the states of the containers.  `sandbox`: the
/// sandbox of the pod is up without an infra container, and counts as that
/// container, running, would.
fn pod_status(p: &Pod, members: &[PodMember], sandbox: bool) -> PodStatus {
    // (an init container runs to its end at the start: it does not count)
    let members: Vec<&PodMember> = members.iter().filter(|m| !m.init).collect();
    let mut running = members
        .iter()
        .filter(|m| m.state == RunState::Running)
        .count();
    // (a sandbox that is up is a running part as an infra container is,
    // a paused one when `pod pause` paused the pod)
    running += usize::from(sandbox && !p.paused);
    let paused = sandbox && p.paused;
    if (paused || members.iter().any(|m| m.state == RunState::Paused)) && running == 0 {
        return PodStatus::Paused;
    }
    let count = members.len() + usize::from(sandbox);
    // (members that outlive the namespaces of their sandbox are not a
    // running pod)
    if count > 0 && running == count && !sandbox_down(p, sandbox) {
        return PodStatus::Running;
    }
    if running > 0 {
        return PodStatus::Degraded;
    }
    if p.started_at.is_none() && p.state == PodState::Created {
        PodStatus::Created
    } else {
        PodStatus::Exited
    }
}

/// The networks a pod is on: those its spec names, or the default bridge of
/// a rootful pod with an infra container; none for a pod on pasta (rootless,
/// the default) or without an infra container, as podman's.
fn networks(spec: &PodSpec) -> Vec<String> {
    networks_of(spec, velarx_base::conf::rootless().unwrap_or(true))
}

fn networks_of(spec: &PodSpec, rootless: bool) -> Vec<String> {
    if spec.networks.is_empty() {
        if spec.no_infra || rootless {
            Vec::new()
        } else {
            vec![velarx_netdetach::def::DEFAULT_NETWORK.to_string()]
        }
    } else {
        spec.networks
            .iter()
            .filter(|n| !matches!(n.as_str(), "host" | "none") && !n.contains(':'))
            .cloned()
            .collect()
    }
}

/// The record of the pod `p` whose containers are `members`.
fn record(p: &Pod, members: Vec<PodMember>, sandbox: bool) -> PodRecord {
    PodRecord {
        id: p.id.clone(),
        name: p.name.clone(),
        created_ns: super::convert::record_time_ns(&p.created_at),
        status: pod_status(p, &members, sandbox),
        sandbox_down: sandbox_down(p, sandbox),
        infra_id: p.infra_container_id.clone().unwrap_or_default(),
        members,
        networks: networks(&p.spec),
        host_network: p.spec.networks.iter().any(|n| n == "host"),
        spec: p.spec.clone(),
        devices: device_nodes(&p.spec.devices),
        ..PodRecord::default()
    }
}

/// The devices of a pod (`--device` as typed) as the nodes of the host are.
fn device_nodes(devices: &[String]) -> Vec<velarx_proto::workload::DeviceNode> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    devices
        .iter()
        .map(|d| {
            // (the devices of a pod are checked when it is created)
            let device = velarx_wire::request::DeviceMapping::parse(d)
                .unwrap_or_else(|_| velarx_wire::request::DeviceMapping::cdi(d));
            let mut node = velarx_proto::workload::DeviceNode {
                path: device.path_in_container,
                ..Default::default()
            };
            if let Ok(meta) = std::fs::metadata(&device.path_on_host) {
                let rdev = meta.rdev();
                node.kind = if meta.file_type().is_block_device() {
                    "b"
                } else {
                    "c"
                }
                .into();
                node.major = u64::from(rustix::fs::major(rdev));
                node.minor = u64::from(rustix::fs::minor(rdev));
                node.file_mode = u64::from(meta.mode() & 0o7777);
            }
            node
        })
        .collect()
}

pub(super) fn pod_error(e: PodError) -> ApiError {
    match e {
        // podman's words, which its clients show
        PodError::NotFound(ref name) => {
            ApiError::not_found(format!("no pod with name or ID {name} found: no such pod"))
                .with_cause("no such pod")
        }
        PodError::Running | PodError::InvalidState(_) => {
            ApiError::invalid_state(e.to_string()).with_cause("pod state improper")
        }
        PodError::ImageNotFound(_) => ApiError::no_such(Kind::Image, e.to_string()),
        PodError::AlreadyExists(_) => {
            ApiError::conflict(e.to_string()).with_cause("pod already exists")
        }
        PodError::Container(_) => ApiError::invalid_state(e.to_string()),
        PodError::Adopting(_) => ApiError::new(503, e.to_string())
            .with_condition(velarx_proto::engine::Condition::Unavailable),
        e => e.into(),
    }
}

/// The volumes and bind mounts of the containers `spec.volumes_from` names,
/// as `--volume` values of the pod after its own (a later container replaces
/// an earlier one; the pod's own volumes win at a destination).
pub(crate) async fn resolve_volumes_from(state: &AppState, spec: &mut PodSpec) -> ApiResult<()> {
    let clean = |d: &str| format!("/{}", d.trim_matches('/'));
    let taken: std::collections::HashSet<String> = spec
        .volumes
        .iter()
        .map(|v| {
            let mut parts = v.split(':');
            let first = parts.next().unwrap_or_default();
            clean(parts.next().unwrap_or(first))
        })
        .collect();
    let mut found: Vec<velarx_wire::request::VolumeFrom> = Vec::new();
    for entry in &spec.volumes_from {
        let (name, options) = entry.split_once(':').unwrap_or((entry, ""));
        let info = super::containers::inspect_of(state, name, false)
            .await
            .map_err(|mut e| {
                if e.status == crate::api::status::StatusCode::NOT_FOUND {
                    e.message = format!(
                        "looking up container {name:?} for volumes-from: {}",
                        e.message
                    );
                }
                e
            })?;
        for f in velarx_wire::request::volumes_from_args(&info.mounts, options)
            .map_err(ApiError::bad_request)?
        {
            if taken.contains(&f.dest) {
                continue;
            }
            found.retain(|o| o.dest != f.dest);
            found.push(f);
        }
    }
    // (the volumes of a pod are text: a path the text cannot say is refused)
    for f in found {
        spec.volumes.push(f.text().map_err(ApiError::bad_request)?);
    }
    Ok(())
}

/// Create the pod `spec` describes: its id (a name of its own if it has
/// none).
pub(crate) async fn create_spec(state: &AppState, mut spec: PodSpec) -> ApiResult<String> {
    resolve_volumes_from(state, &mut spec).await?;
    if spec.name.is_empty() {
        spec.name = velarx_core::services::generated_pod_name();
    }
    let (name, labels) = (spec.name.clone(), spec.labels.clone());
    let id = state.pod_service.create(spec).await.map_err(pod_error)?;
    state
        .podman
        .events
        .emit(Event::new(EventKind::Pod, "create", &id, &name).labels(&labels));
    Ok(id)
}

/// podman's GeneratePodFilterFunc: a filter it does not know, and a
/// status that is not one, are errors (a 400 for a list) even when there
/// is no pod to filter.
fn check_filters(filters: &Filters) -> ApiResult<()> {
    for (key, values) in &filters.0 {
        let bad = |msg: String| ApiError::bad_request(msg);
        match key.as_str() {
            "ctr-ids" | "ctr-names" | "ctr-number" | "id" | "name" | "label" | "label!"
            | "until" | "network" => {}
            "ctr-status" => {
                if let Some(v) = values.iter().find(|v| {
                    ![
                        "created", "running", "paused", "stopped", "exited", "unknown",
                    ]
                    .contains(&v.as_str())
                }) {
                    return Err(bad(format!("{v} is not a valid status")));
                }
            }
            "status" => {
                if let Some(v) = values.iter().find(|v| {
                    ![
                        "stopped", "running", "paused", "exited", "dead", "created", "degraded",
                    ]
                    .contains(&v.as_str())
                }) {
                    return Err(bad(format!("{v} is not a valid pod status")));
                }
            }
            _ => return Err(bad(format!("{key} is an invalid filter"))),
        }
    }
    Ok(())
}

/// podman's match of a filter value: a regular expression found anywhere in
/// the text (a value that is none matches nothing).
fn regex_matches(value: &str, text: &str) -> bool {
    regex_lite::Regex::new(value).is_ok_and(|r| r.is_match(text))
}

fn filter_match(filters: &Filters, p: &PodRecord) -> bool {
    let status = velarx_shape::pod::status_word(p.status);
    let members = &p.members;
    for (key, values) in &filters.0 {
        if values.is_empty() {
            continue;
        }
        let ok = match key.as_str() {
            "name" => values.iter().any(|v| regex_matches(v, &p.name)),
            "id" => values.iter().any(|v| id_matches(&p.id, v)),
            "status" => values.iter().any(|v| v.eq_ignore_ascii_case(status)),
            "label" => values.iter().all(|v| label_matches(&p.spec.labels, v)),
            "label!" => !values.iter().any(|v| label_matches(&p.spec.labels, v)),
            "until" => values
                .iter()
                .any(|v| super::events::parse_since(v).is_some_and(|t| p.created_ns < t)),
            "ctr-ids" => members
                .iter()
                .any(|m| values.iter().any(|v| id_matches(&m.id, v))),
            "ctr-names" => members
                .iter()
                .any(|m| values.iter().any(|v| regex_matches(v, &m.name))),
            "ctr-number" => values
                .iter()
                .any(|v| v.parse::<usize>().is_ok_and(|n| n == members.len())),
            "ctr-status" => members.iter().any(|m| {
                values.iter().any(|v| {
                    let want = if v == "stopped" { "exited" } else { v.as_str() };
                    velarx_shape::container::state_word(m.state) == want
                })
            }),
            "network" => values.iter().any(|v| {
                p.spec
                    .networks
                    .iter()
                    .any(|n| NetworkMode::network_name(n) == v)
            }),
            _ => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// The pods `filters` (podman's of `pod ps`) selects.
pub(crate) async fn list_of(state: &AppState, filters: &Filters) -> ApiResult<Vec<PodRecord>> {
    check_filters(filters)?;
    let pods = state.pod_service.list().await.map_err(pod_error)?;
    let ms = pod_members(state, &pods).await?;
    // (the sandboxes that may be up, looked at together; one the engine
    // that starts is holding again is not up until it did, and the others
    // are listed meanwhile: its inspect says to try again.  Those pending
    // are taken once, before: one held again since is up, and said so)
    let pending: std::collections::HashSet<&str> = (pods.iter())
        .filter(|p| state.pod_service.sandbox_adopting(&p.id))
        .map(|p| p.id.as_str())
        .collect();
    let asked: Vec<String> = (pods.iter())
        .filter(|p| {
            p.sandbox.is_some()
                && !p.closing
                && matches!(p.state, PodState::Running | PodState::Paused)
        })
        .map(|p| p.id.clone())
        .collect();
    let ups = state.container_service.sandboxes_up(asked.clone()).await;
    let up: std::collections::HashSet<&str> = (asked.iter().zip(ups))
        .filter_map(|(p, up)| up.then_some(p.as_str()))
        .collect();
    let mut out = Vec::new();
    for (p, ms) in pods.iter().zip(ms) {
        // (one the engine that starts has yet to hold again is not up, its
        // published ports not looked at, though its namespaces may be: what
        // `sandbox_down` says of it)
        let (intact, pending) = (up.contains(p.id.as_str()), pending.contains(p.id.as_str()));
        let mut r = record(p, ms, intact && !pending);
        r.sandbox_pending = pending;
        r.sandbox_down = sandbox_down(p, intact);
        if filter_match(filters, &r) {
            out.push(r);
        }
    }
    Ok(out)
}

pub(super) async fn get(state: &AppState, key: &str) -> ApiResult<Pod> {
    state.pod_service.get(key).await.map_err(pod_error)
}

/// A pod, with what its infra container says of its network.
pub(crate) async fn inspect_of(state: &Arc<AppState>, name: &str) -> ApiResult<PodRecord> {
    let mut p = get(state, name).await?;
    if p.sandbox.is_some() {
        (state.pod_service)
            .sandbox_adopted([p.id.as_str()])
            .await
            .map_err(pod_error)?;
        // (as the adoption left it: a sandbox it could not hold is stopped)
        p = get(state, &p.id).await?;
    }
    let mut pod = record(&p, members(state, &p).await?, sandbox_up(state, &p));
    pod.cgroup_path = state.pod_service.cgroup_path(&p).map_err(pod_error)?;
    if p.sandbox.is_some() {
        sandbox_inspect(state, &p, &mut pod).await;
        return Ok(pod);
    }
    if pod.infra_id.is_empty() {
        return Ok(pod);
    }
    if let Ok(infra) = super::containers::inspect_of(state, &pod.infra_id, false).await {
        for i in &infra.network.interfaces {
            for ip in [&i.ip, &i.ip6] {
                if !ip.is_empty() {
                    pod.ips.push(ip.clone());
                }
            }
        }
        pod.infra_pid = infra.pid;
        pod.oci_runtime = infra.oci_runtime;
        pod.netns_path = infra.network.sandbox_key;
        pod.host_ipc = infra.host.ipc_mode == "host";
        pod.host_pid = infra.host.pid_mode == "host";
    }
    Ok(pod)
}

/// What the sandbox of `p`, which has no process, says of the pod and of its
/// network.
async fn sandbox_inspect(state: &Arc<AppState>, p: &Pod, pod: &mut PodRecord) {
    match state.network_service.interfaces(&p.id).await {
        Ok(interfaces) => {
            for i in interfaces {
                let ips = [i.ip.map(IpAddr::V4), i.ip6.map(IpAddr::V6)];
                pod.ips
                    .extend(ips.into_iter().flatten().map(|ip| ip.to_string()));
            }
        }
        Err(e) => tracing::warn!("Cannot read the network of the pod {}: {e}", p.name),
    }
    pod.oci_runtime = p
        .spec
        .runtime
        .clone()
        .unwrap_or_else(velarx_runtime::container::runtime_name);
    pod.host_ipc = p.spec.host_ipc;
    pod.host_pid = p.spec.host_pid;
    pod.netns_path = netns_published(pod.sandbox_down, || {
        state.container_service.sandbox_netns_path(&p.id)
    });
}

/// The path of the network namespace of a sandbox that is up, `path`
/// finds; none for one that is not (one whose stop did not end keeps the
/// descriptors of its namespaces to try again: nothing joins them).
fn netns_published(down: bool, path: impl FnOnce() -> Option<std::path::PathBuf>) -> String {
    match down {
        true => String::new(),
        false => path().map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
    }
}

/// The pod is there.
pub(crate) async fn exists_of(state: &AppState, name: &str) -> ApiResult<()> {
    get(state, name).await.map(|_| ())
}

/// Replace the limits of the cgroup of the pod `name` with `resources`:
/// the pod's id.
pub(crate) async fn update_of(
    state: &AppState,
    name: &str,
    resources: PodResources,
) -> ApiResult<String> {
    let p = get(state, name).await?;
    state
        .pod_service
        .update_resources(&p.id, resources)
        .await
        .map_err(pod_error)
}

/// Apply `f` to the containers of the pod; the errors are the report's.
async fn each<'a, F, Fut>(
    recs: impl Iterator<Item = &'a velarx_db::ContainerRecord>,
    mut f: F,
) -> Vec<String>
where
    F: FnMut(&'a velarx_db::ContainerRecord) -> Fut,
    Fut: std::future::Future<Output = ApiResult<()>>,
{
    let mut errs = Vec::new();
    for rec in recs {
        if let Err(e) = f(rec).await {
            errs.push(e.message);
        }
    }
    errs
}

/// Pause the running containers of a pod, all or none: when one cannot
/// be paused (no cgroup freezer for a rootless container), the ones
/// paused before it are unpaused, and the pod stays as it was.
async fn pause_all(state: &Arc<AppState>, recs: &[velarx_db::ContainerRecord]) -> Vec<String> {
    let mut paused: Vec<&velarx_db::ContainerRecord> = Vec::new();
    for rec in recs {
        if !lifecycle::status(state, rec).await.alive() {
            continue;
        }
        if let Err(e) = lifecycle::pause(state, rec).await {
            for done in paused.iter().rev() {
                if let Err(u) = lifecycle::unpause(state, done).await {
                    tracing::warn!(
                        "Cannot unpause {} after a failed pod pause: {}",
                        done.id,
                        u.message
                    );
                }
            }
            return vec![e.message];
        }
        paused.push(rec);
    }
    Vec::new()
}

/// The check of the start of a pod: the digests of the command that starts
/// it (none: the engine starts it, the CRI), whatever the record says.
fn pod_check(verify: &Option<Vec<velarx_types::digest::Digest>>) -> StartCheck {
    match verify {
        Some(digests) => StartCheck::Pod {
            digests: digests.clone(),
        },
        None => StartCheck::Engine,
    }
}

/// Refuse by name, before the first container starts, the digests `check`
/// has when they do not fit the images of the members of the pod `recs`
/// that start (see [`velarx_core::services::pod_digests_refusal`]; `option`:
/// they were given by `--verify-image`).  The infra container is not one of
/// them: its image is made by velarx, there is no digest to type for it.
async fn check_members(
    state: &Arc<AppState>,
    pod: &Pod,
    recs: &[velarx_db::ContainerRecord],
    check: &StartCheck,
    option: bool,
) -> ApiResult<()> {
    let members: Vec<_> = recs
        .iter()
        .filter(|r| Some(&r.id) != pod.infra_container_id.as_ref())
        .cloned()
        .collect();
    state
        .container_service
        .check_pod_digests(&members, check.typed(), option)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))
}

/// [`start_all`], the sandbox of a pod without an infra container first.
async fn open_and_start(
    state: &Arc<AppState>,
    pod: &Pod,
    recs: &[velarx_db::ContainerRecord],
    check: &StartCheck,
) -> Vec<String> {
    if let Err(e) = state.pod_service.open_sandbox(&pod.id).await {
        return vec![e.to_string()];
    }
    let mut errs = start_all(state, pod, recs, check).await;
    // (no member holds the namespaces and this process is about to end)
    if !state.container_service.outlives_the_call()
        && state.container_service.sandbox_ends_with_us(&pod.id)
    {
        errs.extend(close(state, pod).await);
    }
    errs
}

/// Stop the sandbox of a pod without an infra container once none of its
/// members runs: what failed.
async fn close_when_empty(
    state: &Arc<AppState>,
    pod: &Pod,
    recs: &[velarx_db::ContainerRecord],
) -> Option<String> {
    pod.sandbox.as_ref()?;
    if !ended_within(state, recs, Duration::from_secs(10)).await {
        return Some("a container of the pod does not end: its sandbox stays".to_string());
    }
    close(state, pod).await
}

/// Whether the containers of `recs` have all ended, waiting `patience` for
/// those just signalled.
async fn ended_within(
    state: &Arc<AppState>,
    recs: &[velarx_db::ContainerRecord],
    patience: Duration,
) -> bool {
    let ended = async {
        for rec in recs {
            // (a wait that failed proves nothing: the record says)
            if lifecycle::status(state, rec).await.alive()
                && state.container_service.wait(&rec.id).await.is_err()
                && lifecycle::status(state, rec).await.alive()
            {
                return false;
            }
        }
        true
    };
    tokio::time::timeout(patience, ended).await.unwrap_or(false)
}

/// Stop the sandbox of a pod without an infra container: what failed.
async fn close(state: &Arc<AppState>, pod: &Pod) -> Option<String> {
    let closed = state.pod_service.close_sandbox(&pod.id).await;
    closed.err().map(|e| e.to_string())
}

/// Start the containers of a pod: the infra container, the init containers
/// one after the other to their end (a `once` one is removed when it
/// succeeded; one that fails fails the start), then the others.
///
/// `check`: the digests the command typed (or the engine's own for a start
/// that has none) which the members are started with; the infra container
/// goes by the engine's: its image is made by velarx, there is no digest to
/// type for it.
async fn start_all(
    state: &Arc<AppState>,
    pod: &Pod,
    recs: &[velarx_db::ContainerRecord],
    check: &StartCheck,
) -> Vec<String> {
    use velarx_core::services::{init_kind, InitKind};
    let mut errs = Vec::new();
    let (infra, rest): (Vec<_>, Vec<_>) = recs
        .iter()
        .partition(|r| Some(&r.id) == pod.infra_container_id.as_ref());
    for rec in infra {
        if let Err(e) = lifecycle::start(state, rec, &StartCheck::Engine).await {
            return vec![e.message];
        }
    }
    let (inits, others): (Vec<_>, Vec<_>) = rest.into_iter().partition(|r| init_kind(r).is_some());
    for rec in inits {
        if let Err(e) = lifecycle::start(state, rec, check).await {
            return vec![e.message];
        }
        let code = match crate::api::ops::wait::wait(
            state,
            &rec.id,
            &[velarx_proto::wait::WaitCondition::Exited],
            0,
            || {},
        )
        .await
        {
            Ok(met) => met.code,
            Err(e) => return vec![e.message],
        };
        if code != 0 {
            return vec![format!("init container {} exited with code {code}", rec.id)];
        }
        if init_kind(rec) == Some(InitKind::Once) {
            if let Err(e) = lifecycle::remove(state, rec, true, false).await {
                return vec![e.message];
            }
            if let Err(e) = state.pod_service.forget_container(&pod.id, &rec.id).await {
                return vec![e.to_string()];
            }
        }
    }
    errs.extend(
        each(others.into_iter(), |rec| async move {
            lifecycle::start(state, rec, check).await.map(|_| ())
        })
        .await,
    );
    errs
}

async fn stop_all(
    state: &Arc<AppState>,
    recs: &[velarx_db::ContainerRecord],
    timeout: Option<u64>,
) -> Vec<String> {
    // the infra container last
    each(recs.iter().rev(), |rec| async move {
        // podman's `pod stop` leaves its `--rm` members stopped
        let keep = lifecycle::config_of(rec)?.auto_remove;
        if keep {
            state.container_service.keep(&rec.id).await?;
        }
        lifecycle::stop(state, rec, timeout, None).await.map(|_| ())
    })
    .await
}

/// Apply `op` to the containers of the pod `name`: its id and the errors
/// of its containers, none when the pod is already as asked.  `timeout` is
/// that of a stop (none: each container's own), `signal` that of a kill
/// (none: `SIGKILL`).
pub(crate) async fn run_named(
    state: &Arc<AppState>,
    name: &str,
    op: PodAction,
    timeout: Option<u64>,
    signal: Option<&str>,
    verify: Option<Vec<velarx_types::digest::Digest>>,
) -> ApiResult<Option<(String, Vec<String>)>> {
    let signal = match signal.filter(|s| !s.is_empty() && op == PodAction::Kill) {
        None => 9,
        Some(s) => lifecycle::parse_signal(s)
            .ok_or_else(|| ApiError::bad_request(format!("invalid signal `{s}`")))?,
    };
    if let Some(d) = verify.iter().flatten().next() {
        if !matches!(op, PodAction::Start | PodAction::Restart) {
            return Err(ApiError::bad_request(format!(
                "--verify-image {}: the digests are of a start or a restart of the pod",
                d
            )));
        }
    }
    run_of(state, name, op, timeout, signal, verify).await
}

/// Apply `op` to the containers of the pod `name` (`timeout`: of a stop,
/// `signal`: of a kill): the pod's ID and the errors of its containers;
/// none when the pod is already as asked.
async fn run_of(
    state: &Arc<AppState>,
    name: &str,
    op: PodAction,
    timeout: Option<u64>,
    sig: i32,
    verify: Option<Vec<velarx_types::digest::Digest>>,
) -> ApiResult<Option<(String, Vec<String>)>> {
    let state = state.clone();
    // (one operation on a pod at a time: what a start or a stop finds is
    // what the one before it left)
    // (a pod removed meanwhile has no lock: the pod of that name, if one was
    // made again, is another one)
    let gone = |e| match e {
        PodError::NotFound(_) => pod_error(PodError::NotFound(name.to_string())),
        e => pod_error(e),
    };
    let id = get(&state, name).await?.id;
    let _op = state.pod_service.lock_operation(&id).await.map_err(gone)?;
    // (before its members stop: what keeps the namespaces may be them alone)
    state.pod_service.adopt_sandbox(&id).await;
    let p = state.pod_service.get(&id).await.map_err(gone)?;
    let recs = records(&state, &p).await;
    let m = members(&state, &p).await?;
    let status = pod_status(&p, &m, sandbox_up(&state, &p));
    let svc = &state.pod_service;
    let (id, name) = (p.id.as_str(), p.name.as_str());
    // (`ended`: the state of the pod if none of its containers runs once the
    // operation is done; otherwise the pod takes what its containers are)
    // (podman's: a pod without an infra container needs a member to start)
    if matches!(op, PodAction::Start | PodAction::Restart) && recs.is_empty() && p.sandbox.is_none()
    {
        return Err(ApiError::internal(format!(
            "no containers in pod {id} have no dependencies, cannot start pod: no such container"
        )));
    }
    // (the namespaces of a sandbox no member holds end with a command that
    // runs in its own process: there is nothing to start them for)
    let alone = !state.container_service.outlives_the_call();
    if alone
        && p.sandbox.is_some()
        && recs.is_empty()
        && matches!(op, PodAction::Start | PodAction::Restart)
    {
        return Err(ApiError::internal(format!(
            "pod {name} has no container and no infra container: its sandbox is kept by the engine service, which this command has to ask (--socket, --remote)"
        )));
    }
    // (it reserves the host ports a sandbox publishes: another process could
    // bind them while it is up)
    if alone
        && p.sandbox.is_some()
        && matches!(op, PodAction::Start | PodAction::Restart)
        && !(op == PodAction::Start && sandbox_up(&state, &p))
        && state.container_service.sandbox_needs_engine(&p.id).await
    {
        return Err(ApiError::internal(format!(
            "pod {name} publishes host ports, which the engine service reserves: this command has to ask it (--socket, --remote)"
        )));
    }
    let (action, errs, ended) = match op {
        PodAction::Start => {
            if status == PodStatus::Running && (p.sandbox.is_none() || sandbox_up(&state, &p)) {
                if let Some(d) = verify.iter().flatten().next() {
                    return Err(ApiError::bad_request(format!(
                        "pod {name}: --verify-image {}: it runs, on the file systems the monitors of its containers mounted when they started: nothing would be checked now; stop it, then start it with --verify-image",
                        d
                    )));
                }
                // (members that outlived a kill: the start keeps the sandbox,
                // unless the stop after that kill came first: then it starts
                // it as one that is stopped)
                let kept = !p.close_on_exit
                    || (state.pod_service.keep_sandbox(&p.id).await).map_err(pod_error)?;
                if kept {
                    return Ok(None);
                }
            }
            let check = pod_check(&verify);
            // (those that run are not started: their digests are not asked)
            let mut waiting = Vec::new();
            for rec in &recs {
                if !lifecycle::status(&state, rec).await.alive() {
                    waiting.push(rec.clone());
                }
            }
            check_members(&state, &p, &waiting, &check, true).await?;
            state.pod_service.ensure_slice(&p).map_err(pod_error)?;
            (
                "start",
                open_and_start(&state, &p, &recs, &check).await,
                PodState::Exited,
            )
        }
        PodAction::Stop => {
            if !stop_has_work(&p, status) {
                return Ok(None);
            }
            let mut errs = stop_all(&state, &recs, timeout).await;
            errs.extend(close_when_empty(&state, &p, &recs).await);
            ("stop", errs, PodState::Stopped)
        }
        PodAction::Restart => {
            let check = pod_check(&verify);
            check_members(&state, &p, &recs, &check, true).await?;
            // (its `--rm` members are kept by the stop, and throw-away
            // again once started)
            let mut errs = stop_all(&state, &recs, timeout).await;
            // (a sandbox that did not stop is not started again, nor its
            // members: the stop is what fails)
            if let Some(closed) = close_when_empty(&state, &p, &recs).await {
                errs.push(closed);
            } else {
                state.pod_service.ensure_slice(&p).map_err(pod_error)?;
                errs.extend(open_and_start(&state, &p, &recs, &check).await);
            }
            ("restart", errs, PodState::Exited)
        }
        PodAction::Kill => {
            let st = &state;
            let mut errs = each(recs.iter().rev(), |rec| async move {
                if lifecycle::status(st, rec).await.alive() {
                    lifecycle::kill(st, rec, sig).await
                } else {
                    Ok(())
                }
            })
            .await;
            // (a sandbox is its members' while one runs; a kill that ends
            // them all ends it too, as it ends an infra container.  A member
            // may handle SIGTERM or SIGINT, and end later or go on: the
            // sandbox is stopped once they ended)
            let ends =
                p.sandbox.is_some() && matches!(sig, libc::SIGKILL | libc::SIGTERM | libc::SIGINT);
            if ends {
                // (a member that was made and not started has its namespaces:
                // it is made again, in those of the sandbox that starts next)
                errs.extend(
                    each(recs.iter(), |rec| async move {
                        match lifecycle::status(st, rec).await.state {
                            RunState::Initialized => {
                                lifecycle::stop(st, rec, Some(0), None).await.map(|_| ())
                            }
                            _ => Ok(()),
                        }
                    })
                    .await,
                );
                if sig == libc::SIGKILL {
                    errs.extend(close_when_empty(&state, &p, &recs).await);
                } else if let Err(e) = state.pod_service.close_after_members(&p.id).await {
                    errs.push(e.to_string());
                }
            }
            ("kill", errs, PodState::Exited)
        }
        PodAction::Pause => ("pause", pause_all(&state, &recs).await, PodState::Stopped),
        PodAction::Unpause => {
            let st = &state;
            // what is not paused is left alone: a second unpause is fine
            let errs = each(recs.iter(), |rec| async move {
                if lifecycle::status_after_commit(st, rec).await.state == RunState::Paused {
                    lifecycle::unpause(st, rec).await
                } else {
                    Ok(())
                }
            })
            .await;
            ("unpause", errs, PodState::Exited)
        }
    };
    // (also after a failure: the containers that did change are recorded)
    svc.settle(id, ended).await.map_err(pod_error)?;
    // (a sandbox has no process to pause: it is paused as the pod is)
    if p.sandbox.is_some() && matches!(op, PodAction::Pause | PodAction::Unpause) {
        let paused = matches!(op, PodAction::Pause) && errs.is_empty();
        svc.mark_paused(id, paused).await.map_err(pod_error)?;
    }
    if matches!(op, PodAction::Stop) {
        svc.stop_slice(id).await.map_err(pod_error)?;
    }
    if errs.is_empty() {
        state
            .podman
            .events
            .emit(Event::new(EventKind::Pod, action, id, name).labels(&p.spec.labels));
    }
    Ok(Some((id.to_string(), errs)))
}

/// go-multierror's text of the errors `errs`.
fn multierror(errs: &[String]) -> String {
    let s = if errs.len() == 1 { "" } else { "s" };
    let mut out = format!("{} error{s} occurred:", errs.len());
    for e in errs {
        out.push_str("\n\t* ");
        out.push_str(e);
    }
    out.push_str("\n\n");
    out
}

/// Remove the pod `id` with its containers (forced: the running ones are
/// stopped): podman's warnings of the stops that needed the kill.
pub(super) async fn remove_pod_by_id(state: &Arc<AppState>, id: &str) -> ApiResult<Vec<String>> {
    let p = get(state, id).await?;
    remove_pod(state, &p, true, None)
        .await
        .map(|(_, warnings)| warnings)
}

/// Remove a pod and its containers, with their anonymous volumes that no
/// other container uses, as podman does; with force the running ones stop,
/// with `timeout` seconds to obey their stop signal (none: their own).  The
/// ids of the containers removed, and podman's warnings of the stops that
/// needed the kill.
pub(super) async fn remove_pod(
    state: &Arc<AppState>,
    p: &Pod,
    force: bool,
    timeout: Option<u64>,
) -> ApiResult<(Vec<String>, Vec<String>)> {
    remove_pod_of(state, p, force, timeout, false).await
}

/// [`remove_pod`]; with `prune`, refused for a pod that is up under its
/// lock (it was listed before it started).
async fn remove_pod_of(
    state: &Arc<AppState>,
    p: &Pod,
    force: bool,
    timeout: Option<u64>,
    prune: bool,
) -> ApiResult<(Vec<String>, Vec<String>)> {
    let _op = state
        .pod_service
        .lock_operation(&p.id)
        .await
        .map_err(pod_error)?;
    state.pod_service.adopt_sandbox(&p.id).await;
    // (what the operation before this one left)
    let p = &get(state, &p.id).await?;
    if prune && up_for_prune(state, p).await? {
        return Err(ApiError::internal(format!("pod {} is up", p.id)));
    }
    let recs = records(state, p).await;
    // (podman's words: the pod's error, then the errors of the containers
    // as go-multierror writes them: one for each running one, and one for
    // the infra container that cannot stop while they run)
    let mut busy = Vec::new();
    for rec in &recs {
        // the infra container goes with the pod, running or not
        if Some(&rec.id) == p.infra_container_id.as_ref() {
            continue;
        }
        if force {
            continue;
        }
        let st = lifecycle::status(state, rec).await;
        if st.alive() {
            busy.push(lifecycle::not_removed_alive(&rec.id, st.state));
        }
    }
    if let (false, Some(infra)) = (busy.is_empty(), &p.infra_container_id) {
        busy.push(format!(
            "a container that depends on container {infra} could not be stopped: container state improper"
        ));
    }
    if !busy.is_empty() {
        return Err(ApiError::internal(format!(
            "not all containers could be removed from pod {}: removing pod containers. {}",
            p.id,
            multierror(&busy)
        ))
        .with_cause("removing pod containers"));
    }
    // From here no container joins the pod (a create of one meanwhile is
    // refused): its members are removed until none is left, the infra
    // container last.
    state
        .pod_service
        .begin_removal(&p.id)
        .await
        .map_err(pod_error)?;
    let removing = async {
        let mut removed = Vec::new();
        let mut warnings = Vec::new();
        let mut pod = p.clone();
        // the running containers stop together, as podman's removal stops
        // them (each by its own stop signal and timeout, unless `timeout`
        // is given); the removals that follow find them stopped
        if force {
            let running: Vec<_> = records(state, &pod)
                .await
                .into_iter()
                .filter(|r| Some(&r.id) != pod.infra_container_id.as_ref())
                .collect();
            let stops = futures::future::join_all(running.iter().map(|rec| async move {
                if lifecycle::status(state, rec).await.state == RunState::Running {
                    // (a failure is the removal's to tell)
                    let stopped = lifecycle::stop_reporting(state, rec, timeout, None).await;
                    stopped.ok().and_then(|s| lifecycle::kill_warning(rec, &s))
                } else {
                    None
                }
            }))
            .await;
            warnings.extend(stops.into_iter().flatten());
        }
        loop {
            let members: Vec<_> = records(state, &pod)
                .await
                .into_iter()
                .filter(|r| Some(&r.id) != pod.infra_container_id.as_ref())
                .collect();
            if members.is_empty() {
                break;
            }
            for rec in members.iter().rev() {
                warnings
                    .extend(lifecycle::remove_with_timeout(state, rec, true, true, timeout).await?);
                removed.push(rec.id.clone());
            }
            pod = get(state, &p.id).await?;
        }
        if let Some(infra) = &pod.infra_container_id {
            // (a container that requires the infra container and is no
            // member of the pod goes first)
            for dep in state
                .container_service
                .dependents(infra)
                .await
                .unwrap_or_default()
            {
                if let Ok(rec) = state.container_service.inspect(&dep).await {
                    warnings.extend(
                        lifecycle::remove_with_timeout(state, &rec, true, false, timeout).await?,
                    );
                    removed.push(rec.id.clone());
                }
            }
        }
        for rec in records(state, &pod).await {
            warnings
                .extend(lifecycle::remove_with_timeout(state, &rec, true, true, timeout).await?);
            removed.push(rec.id.clone());
        }
        state
            .pod_service
            .remove(&p.id, true)
            .await
            .map_err(pod_error)?;
        Ok::<_, ApiError>((removed, warnings))
    }
    .await;
    let removed = match removing {
        Ok(removed) => removed,
        Err(e) => {
            // (the pod is what it was: it takes containers again)
            let _ = state.pod_service.cancel_removal(&p.id).await;
            return Err(e);
        }
    };
    state
        .podman
        .events
        .emit(Event::new(EventKind::Pod, "remove", &p.id, &p.name).labels(&p.spec.labels));
    Ok(removed)
}

/// Remove the pod `name` and its containers: its id, the ids of the
/// containers removed and the warnings of the stops that needed the kill.
pub(crate) async fn remove_named(
    state: &Arc<AppState>,
    name: &str,
    force: bool,
    timeout: Option<u64>,
) -> ApiResult<(String, Vec<String>, Vec<String>)> {
    let p = get(state, name).await?;
    let (removed, warnings) = remove_pod(state, &p, force, timeout).await?;
    Ok((p.id, removed, warnings))
}

/// Whether prune leaves the pod `p`: it runs, or may.
async fn up_for_prune(state: &Arc<AppState>, p: &Pod) -> ApiResult<bool> {
    // (one the engine that starts has yet to hold again may be up)
    if state.pod_service.sandbox_adopting(&p.id) {
        return Ok(true);
    }
    let m = members(state, p).await?;
    Ok(matches!(
        pod_status(p, &m, sandbox_up(state, p)),
        PodStatus::Running | PodStatus::Degraded | PodStatus::Paused
    ))
}

/// Remove the pods that do not run: their ids.
pub(crate) async fn prune_of(state: &Arc<AppState>) -> ApiResult<Vec<String>> {
    let mut out = Vec::new();
    for p in state.pod_service.list().await.map_err(pod_error)? {
        if up_for_prune(state, &p).await? {
            continue;
        }
        // (and again under its lock: it may have started since)
        if remove_pod_of(state, &p, false, Some(0), true).await.is_ok() {
            out.push(p.id);
        }
    }
    Ok(out)
}

/// The processes of the running containers of a pod, the infra container
/// first, as podman lists them, of `ps_args`: podman's descriptors or the
/// arguments of ps.
pub(crate) async fn processes_of(
    state: &AppState,
    pod: &str,
    ps_args: &[String],
) -> ApiResult<TopResult> {
    let p = get(state, pod).await?;
    let descriptors = velarx_core::services::top_descriptor_list(&ps_args.join(" "));
    let mut titles: Vec<String> = Vec::new();
    let mut processes: Vec<Vec<String>> = Vec::new();
    let mut ms = members(state, &p).await?;
    ms.sort_by_key(|m| Some(&m.id) != p.infra_container_id.as_ref());
    for m in ms {
        if m.state != RunState::Running {
            continue;
        }
        let t = match &descriptors {
            Some(d) => state.container_service.top_descriptors(&m.id, d).await,
            None => state.container_service.top(&m.id, ps_args).await,
        };
        let t = match t {
            Ok(t) => t,
            Err(velarx_core::services::ContainerError::InvalidArgument(e)) => {
                return Err(ApiError::internal(e))
            }
            Err(_) => continue,
        };
        if titles.is_empty() {
            titles = t.titles;
        }
        processes.extend(t.processes);
    }
    Ok(TopResult { titles, processes })
}

/// podman's report of the processes of a pod.
#[cfg(test)]
mod tests {
    #[test]
    fn multierror_is_go_multierrors_text() {
        assert_eq!(
            super::multierror(&["a".into()]),
            "1 error occurred:\n\t* a\n\n"
        );
        assert_eq!(
            super::multierror(&["a".into(), "b".into()]),
            "2 errors occurred:\n\t* a\n\t* b\n\n"
        );
    }

    #[test]
    fn an_id_filter_is_a_prefix_or_a_regular_expression() {
        let id = "d1a3a0d0bb4e44b055401d99dd40e6f6e85769eba1d074ad44e2bc9913e5f809";
        assert!(id_matches(id, "d1"));
        assert!(id_matches(id, "D1A3"));
        // (hexadecimal: a prefix, not a place in the ID)
        assert!(!id_matches(id, "a3a0"));
        assert!(id_matches(id, "^d1"));
        assert!(id_matches(id, "^[^0]"));
        assert!(!id_matches(id, "^[^d]"));
        assert!(id_matches(id, "a3a0.*bb"));
        assert!(!id_matches(id, "["));
    }

    use super::*;

    #[test]
    fn pod_filters_that_are_not_are_refused_and_podman_options_it_lacks_too() {
        let f = |j: &str| Filters::parse(j).unwrap();
        assert!(check_filters(&f(r#"{"ctr-names":["a"],"label!":["a"],"network":["n"]}"#)).is_ok());
        for bad in [
            r#"{"bogus":["1"]}"#,
            r#"{"status":["nope"]}"#,
            r#"{"ctr-status":["nope"]}"#,
        ] {
            assert!(check_filters(&f(bad)).is_err(), "{bad}");
        }
    }

    fn pod(state: PodState, started: bool) -> Pod {
        Pod {
            id: "p".into(),
            name: "n".into(),
            state,
            infra_container_id: Some("i".into()),
            sandbox: None,
            container_ids: vec![],
            spec: PodSpec::default(),
            created_at: "2026-01-01T00:00:00Z".into(),
            started_at: started.then(|| "2026-01-01T00:00:01Z".into()),
            exit_code: None,
            removing: false,
            closing: false,
            paused: false,
            close_on_exit: false,
        }
    }

    fn m(state: RunState) -> PodMember {
        PodMember {
            id: "i".into(),
            name: "n".into(),
            state,
            restart_count: 0,
            init: false,
        }
    }

    /// Members that run do not make a pod whose sandbox is not up running.
    #[test]
    fn a_pod_whose_sandbox_is_down_is_not_running() {
        let mut p = pod(PodState::Running, true);
        p.sandbox = Some(Default::default());
        let members = [m(RunState::Running)];
        assert_eq!(pod_status(&p, &members, true), PodStatus::Running);
        assert!(!sandbox_down(&p, true));
        assert_eq!(pod_status(&p, &members, false), PodStatus::Degraded);
        assert!(sandbox_down(&p, false));
        p.sandbox = None;
        assert_eq!(pod_status(&p, &members, false), PodStatus::Running);
        assert!(!sandbox_down(&p, false));
    }

    /// The namespace of a sandbox that is not up is not published, though
    /// its descriptors are there.
    #[test]
    fn the_netns_of_a_sandbox_that_is_down_is_not_published() {
        let at = || Some(std::path::PathBuf::from("/proc/1/fd/3"));
        assert_eq!(netns_published(false, at), "/proc/1/fd/3");
        assert_eq!(netns_published(true, at), "");
        assert_eq!(netns_published(false, || None), "");
    }

    /// A stop of a stopped pod whose sandbox teardown did not end tears it
    /// down again; of one that ended, nothing.
    #[test]
    fn a_stop_after_a_teardown_that_failed_tears_down_again() {
        let mut p = pod(PodState::Stopped, true);
        p.sandbox = Some(Default::default());
        assert!(!stop_has_work(&p, PodStatus::Exited));
        p.closing = true;
        assert!(stop_has_work(&p, PodStatus::Exited));
        p.sandbox = None;
        assert!(!stop_has_work(&p, PodStatus::Exited));
        assert!(stop_has_work(&p, PodStatus::Running));
    }

    /// The sandbox runs as an infra container would: a pod whose only
    /// workload is paused has a part that runs.
    #[test]
    fn a_paused_member_leaves_the_sandbox_running() {
        let mut p = pod(PodState::Running, true);
        p.sandbox = Some(Default::default());
        let members = [m(RunState::Paused)];
        assert_eq!(pod_status(&p, &members, true), PodStatus::Degraded);
        assert_eq!(pod_status(&p, &members, false), PodStatus::Paused);
        // (`pod pause` paused the pod: its sandbox too)
        p.paused = true;
        assert_eq!(pod_status(&p, &members, true), PodStatus::Paused);
        assert_eq!(
            pod_status(&p, &[m(RunState::Running)], true),
            PodStatus::Degraded
        );
    }

    #[test]
    fn status_from_the_containers() {
        use RunState::{Created, Exited, Paused, Running};
        let created = pod(PodState::Created, false);
        assert_eq!(
            pod_status(&created, &[m(Created)], false),
            PodStatus::Created
        );
        let started = pod(PodState::Running, true);
        assert_eq!(
            pod_status(&started, &[m(Running)], false),
            PodStatus::Running
        );
        assert_eq!(
            pod_status(&started, &[m(Running), m(Exited)], false),
            PodStatus::Degraded
        );
        assert_eq!(pod_status(&started, &[m(Exited)], false), PodStatus::Exited);
        assert_eq!(pod_status(&started, &[m(Paused)], false), PodStatus::Paused);
    }

    #[test]
    fn the_filters_read_the_record() {
        let f = |j: &str| Filters::parse(j).unwrap();
        let mut p = pod(PodState::Running, true);
        p.spec.labels.insert("app".into(), "web".into());
        let r = record(&p, vec![m(RunState::Running), m(RunState::Exited)], false);
        assert_eq!(r.status, PodStatus::Degraded);
        assert_eq!(r.created_ns, 1_767_225_600_000_000_000);
        assert_eq!(
            networks_of(&p.spec, false),
            [velarx_netdetach::def::DEFAULT_NETWORK]
        );
        assert!(networks_of(&p.spec, true).is_empty());
        let mut bare = p.spec.clone();
        bare.no_infra = true;
        assert!(networks_of(&bare, false).is_empty());
        assert_eq!(r.networks, networks(&p.spec));
        for (filter, matches) in [
            (r#"{"status":["degraded"]}"#, true),
            (r#"{"status":["running"]}"#, false),
            (r#"{"label":["app=web"]}"#, true),
            (r#"{"label":["app=web","tier=db"]}"#, false),
            (r#"{"label!":["app"]}"#, false),
            (r#"{"ctr-status":["stopped"]}"#, true),
            (r#"{"ctr-number":["2"]}"#, true),
            (r#"{"until":["2025-12-31T00:00:00Z"]}"#, false),
        ] {
            assert_eq!(filter_match(&f(filter), &r), matches, "{filter}");
        }
    }

    /// A start of a pod whose sandbox is up, after a kill whose members
    /// outlived it, keeps the sandbox: the mark to stop it when they end
    /// goes, under its lock.
    #[tokio::test]
    async fn a_start_of_a_running_pod_keeps_its_sandbox_after_a_kill() {
        use std::os::fd::{AsFd, AsRawFd};
        use velarx_core::services::PodState;
        let dir = tempfile::tempdir().unwrap();
        let state = crate::api::podman::test_store::state_in(dir.path()).await;
        let id = "6d".repeat(32);
        crate::api::podman::test_store::pod(&state, &id, "kept", &[]);
        let store = velarx_runtime::pods::store::PodStore {
            dir: state.container_service.root_dir.join("pods"),
        };
        store
            .modify(&id, |p| {
                p.state = PodState::Running;
                p.sandbox = Some(Box::default());
                p.close_on_exit = true;
            })
            .unwrap();
        // (its namespaces, held by this process)
        let ipc = velarx_nsid::open_file("/proc/self/ns/ipc").unwrap();
        let ns = velarx_nsid::id_of(ipc.as_fd()).unwrap();
        let records = velarx_netkernel::netns::Records::new(&state.config.paths().database());
        records
            .record_pod(&id, &[(velarx_nsid::Kind::Ipc, ns)])
            .unwrap();
        records
            .add_pod_holder(
                &id,
                std::process::id() as i32,
                &[(velarx_nsid::Kind::Ipc, ipc.as_raw_fd())],
                "monitor",
            )
            .unwrap();
        let p = store.read(&id).unwrap().unwrap();
        assert!(state.pod_service.sandbox_ready(&p), "the sandbox is up");
        run_of(&state, "kept", PodAction::Start, None, 0, None)
            .await
            .unwrap();
        let after = store.read(&id).unwrap().unwrap();
        assert!(!after.close_on_exit, "the mark stays");
        // (a stop after the kill came first: not up, the start does not
        // keep what is not there)
        store.modify(&id, |p| p.closing = true).unwrap();
        let pods = &state.pod_service;
        assert!(!pods.keep_sandbox(&id).await.unwrap(), "kept a closing one");
    }

    /// Each pod of the list has its own members, and only them: a container
    /// of no pod is in none, and a pod of no container lists none.
    #[tokio::test]
    async fn each_pod_of_the_list_has_its_own_members() {
        use crate::api::podman::test_store;
        let dir = tempfile::tempdir().unwrap();
        let state = test_store::state_in(dir.path()).await;
        test_store::image(&state, "img-a").await;
        for id in ["c1", "c2", "c3", "c4"] {
            let config = serde_json::to_string(&velarx_runtime::container::ContainerConfig {
                id: id.into(),
                ..Default::default()
            })
            .unwrap();
            test_store::container(&state, id, "img-a", &config).await;
        }
        test_store::pod(&state, "aa01", "one", &["c1", "c2"]);
        test_store::pod(&state, "bb02", "two", &["c3"]);
        test_store::pod(&state, "cc03", "three", &[]);
        let mut listed: Vec<(String, Vec<String>)> = list_of(&state, &Filters::default())
            .await
            .unwrap()
            .into_iter()
            .map(|p| (p.name, p.members.into_iter().map(|m| m.id).collect()))
            .collect();
        listed.sort();
        let want = |name: &str, ids: &[&str]| {
            (
                name.to_string(),
                ids.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            listed,
            [
                want("one", &["c1", "c2"]),
                want("three", &[]),
                want("two", &["c3"])
            ]
        );
    }
}
