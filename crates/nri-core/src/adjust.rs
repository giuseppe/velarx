// SPDX-License-Identifier: Apache-2.0
//! The application of an adjustment to the container the engine generated:
//! the order of `Generator.Adjust` of nri's `pkg/runtime-tools/generate`
//! (v0.12.5, with the fixes of its main branch).  Written for the merged
//! adjustment of `Merged`, whose keys are distinct; an adjustment
//! with a key twice is applied edit by edit, in order.
//!
//! The order is annotations, environment, arguments, hooks, devices, the
//! path of the cgroups, the score of the OOM killer, I/O priority,
//! scheduler, seccomp, namespaces, sysctls, net devices, memory policy,
//! resources, RDT, mounts and resource limits.  CDI devices are not here:
//! the engine resolves their names (`Adjustment::cdi_devices`) on the spec it
//! generated, before it makes a [`Spec`] of it, so that a plugin that
//! removes or replaces a device sees the CDI devices as it would after the
//! injection.
//!
//! Each field the adjustment does not mention is left as it is.

use crate::model::{
    Adjustment, Device, DeviceRule, Edit, KeyValue, Mount, Namespace, Rdt, Rlimit, Seccomp, Spec,
};
use crate::path::{clean, sort_mounts};
use std::collections::HashSet;

/// Apply `adj` to `spec`.
pub fn apply(spec: &mut Spec, adj: &Adjustment) {
    annotations(spec, &adj.annotations);
    env(spec, &adj.env);
    if let Some(a) = &adj.args {
        if !a.args.is_empty() {
            spec.args = a.args.clone();
        }
    }
    spec.hooks.append(&adj.hooks);
    devices(spec, &adj.devices);
    if !adj.cgroups_path.is_empty() {
        spec.cgroups_path = adj.cgroups_path.clone();
    }
    if adj.oom_score_adj.is_some() {
        spec.oom_score_adj = adj.oom_score_adj;
    }
    if adj.io_priority.is_some() {
        spec.io_priority = adj.io_priority;
    }
    if adj.scheduler.is_some() {
        spec.scheduler = adj.scheduler.clone();
    }
    if let Some(p) = &adj.seccomp_policy {
        spec.seccomp = Seccomp::Policy(p.clone());
    }
    namespaces(spec, &adj.namespaces);
    sysctl(spec, &adj.sysctl);
    net_devices(spec, adj);
    if adj.memory_policy.is_some() {
        spec.memory_policy = adj.memory_policy.clone();
    }
    spec.resources.apply(&adj.resources);
    if let Some(r) = &adj.rdt {
        if r.remove {
            spec.rdt = None;
        }
        if r.clos_id.is_some() || r.schemata.is_some() || r.enable_monitoring.is_some() {
            let rdt = spec.rdt.get_or_insert_with(Rdt::default);
            if r.clos_id.is_some() {
                rdt.clos_id = r.clos_id.clone();
            }
            if r.schemata.is_some() {
                rdt.schemata = r.schemata.clone();
            }
            if r.enable_monitoring.is_some() {
                rdt.enable_monitoring = r.enable_monitoring;
            }
        }
    }
    mounts(spec, &adj.mounts);
    for l in &adj.rlimits {
        rlimit(&mut spec.rlimits, l);
    }
}

fn annotations(spec: &mut Spec, edits: &[Edit<KeyValue>]) {
    for e in edits {
        match e {
            Edit::Set(kv) => {
                spec.annotations.insert(kv.key.clone(), kv.value.clone());
            }
            Edit::Remove(k) => {
                spec.annotations.remove(k);
            }
        }
    }
}

fn sysctl(spec: &mut Spec, edits: &[Edit<KeyValue>]) {
    for e in edits {
        match e {
            Edit::Set(kv) => {
                spec.sysctl.insert(kv.key.clone(), kv.value.clone());
            }
            Edit::Remove(k) => {
                spec.sysctl.remove(k);
            }
        }
    }
}

fn net_devices(spec: &mut Spec, adj: &Adjustment) {
    for e in &adj.net_devices {
        match e {
            Edit::Set(d) => {
                spec.net_devices.insert(d.host.clone(), d.name.clone());
            }
            Edit::Remove(host) => {
                spec.net_devices.remove(host);
            }
        }
    }
}

/// The name of a variable of `NAME=value`.
fn env_name(entry: &str) -> &str {
    entry.split_once('=').map_or(entry, |(k, _)| k)
}

/// The variables that are set replace those that are there, at their place;
/// those that are not there are appended, in the order of the edits; those
/// that are removed go.  A variable is once in the environment: a
/// duplicate of one that the edits name is dropped.
fn env(spec: &mut Spec, edits: &[Edit<KeyValue>]) {
    if edits.is_empty() {
        return;
    }
    let mut pending: Vec<&KeyValue> = Vec::new();
    let mut gone: Vec<&str> = Vec::new();
    for e in edits {
        match e {
            Edit::Set(kv) => {
                pending.retain(|p| p.key != kv.key);
                pending.push(kv);
                gone.retain(|g| *g != kv.key);
            }
            Edit::Remove(k) => {
                pending.retain(|p| p.key != *k);
                gone.push(k);
            }
        }
    }
    let mut out = Vec::with_capacity(spec.env.len() + pending.len());
    let mut done: Vec<&str> = Vec::new();
    for entry in spec.env.drain(..) {
        let name = env_name(&entry);
        if gone.contains(&name) {
            continue;
        }
        match pending.iter().find(|p| p.key == name) {
            Some(kv) => {
                if !done.contains(&kv.key.as_str()) {
                    done.push(&kv.key);
                    out.push(format!("{}={}", kv.key, kv.value));
                }
            }
            None => out.push(entry),
        }
    }
    for kv in pending {
        if !done.contains(&kv.key.as_str()) {
            out.push(format!("{}={}", kv.key, kv.value));
        }
    }
    spec.env = out;
}

/// The access of the cgroup rule of a device node that is added: read and
/// write, and `m` (mknod) for a block device, as nri's generator makes it.
fn access(d: &Device) -> String {
    let mut a = String::from("rw");
    if d.kind == "b" {
        a.push('m');
    }
    a
}

/// The edits that count: the last one of each key (the earlier ones are
/// replaced by it), found with one pass, so that a long list of edits is
/// not a long list of passes over the container's own.
fn last_of<'a, T>(
    edits: &'a [Edit<T>],
    key: impl Fn(&'a Edit<T>) -> &'a str,
) -> (HashSet<&'a str>, Vec<bool>) {
    let mut seen = HashSet::new();
    let mut last = vec![false; edits.len()];
    for (i, e) in edits.iter().enumerate().rev() {
        last[i] = seen.insert(key(e));
    }
    (seen, last)
}

fn devices(spec: &mut Spec, edits: &[Edit<Device>]) {
    let (keys, last) = last_of(edits, |e| match e {
        Edit::Set(d) => &d.path,
        Edit::Remove(p) => p,
    });
    spec.devices.retain(|d| !keys.contains(d.path.as_str()));
    for (e, last) in edits.iter().zip(last) {
        if let Edit::Set(d) = e {
            if last {
                spec.devices.push(d.clone());
            }
            spec.resources.devices.push(DeviceRule {
                allow: true,
                kind: d.kind.clone(),
                major: Some(d.major),
                minor: Some(d.minor),
                access: access(d),
            });
        }
    }
}

fn namespaces(spec: &mut Spec, edits: &[Edit<Namespace>]) {
    for e in edits {
        match e {
            Edit::Set(n) => match spec.namespaces.iter_mut().find(|m| m.kind == n.kind) {
                Some(mine) => mine.path = n.path.clone(),
                None => spec.namespaces.push(n.clone()),
            },
            Edit::Remove(kind) => spec.namespaces.retain(|n| n.kind != *kind),
        }
    }
}

/// One entry for a type (`nofile` is `RLIMIT_NOFILE`): a limit of a type
/// that is there replaces it.
fn rlimit(list: &mut Vec<Rlimit>, l: &Rlimit) {
    match list.iter_mut().find(|m| m.key() == l.key()) {
        Some(mine) => *mine = l.clone(),
        None => list.push(l.clone()),
    }
}

/// Mounts that are set replace the mounts of their destination; then, if
/// one was added, all the mounts are sorted by depth ([`sort_mounts`]), so
/// that a mount is made before those under it (removing one leaves the
/// order as it was).
fn mounts(spec: &mut Spec, edits: &[Edit<Mount>]) {
    if edits.is_empty() {
        return;
    }
    // (the destination as it is cleaned: `/data//` is `/data`, in the
    // spec and for the mount it replaces)
    let cleaned: Vec<String> = edits
        .iter()
        .map(|e| match e {
            Edit::Set(m) => clean(&m.destination),
            Edit::Remove(d) => clean(d),
        })
        .collect();
    let mut seen = HashSet::new();
    let last: Vec<bool> = cleaned.iter().rev().map(|d| seen.insert(d)).collect();
    spec.mounts
        .retain(|m| !seen.contains(&clean(&m.destination)));
    let kept = spec.mounts.len();
    for ((e, dest), last) in edits.iter().zip(&cleaned).zip(last.into_iter().rev()) {
        if let (Edit::Set(m), true) = (e, last) {
            spec.mounts.push(Mount {
                destination: dest.clone(),
                ..m.clone()
            });
        }
    }
    if spec.mounts.len() > kept {
        sort_mounts(&mut spec.mounts, |m| &m.destination);
    }
}
