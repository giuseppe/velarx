// SPDX-License-Identifier: Apache-2.0
//! What the CRI frontend and the engine say to each other about NRI plugins
//! (the plugin interface of containerd and CRI-O; the frontend talks to the
//! plugins, the engine applies and polices what they asked for).
//!
//! The frontend asks `ContainerPreview` for the `config.json` the engine
//! would make, shows it to the plugins ([`spec_of_oci`] reads it as the
//! [`Spec`] they know), merges their answers, and sends them back in
//! `CreateContainerRequest::nri` ([`NriAdjust`]) with the `draft` of the
//! preview.  The engine makes the container again; when it comes to the
//! same draft, it merges the answers (to know who owns what), checks them
//! against its policy, applies them ([`write_oci`] puts the changes into the
//! `config.json`) and goes on with the hooks of the engine.
//!
//! Nothing here fails: a document that is not what is expected is read as
//! the parts it has, and a part that cannot be written is left out.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use velarx_nri_core::{
    Cpu, Device, DeviceRule, Hook, Hooks, Hugepage, IoPriority, Memory, MemoryPolicy, Mount,
    Namespace, Rdt, Resources, Rlimit, Scheduler, Seccomp, SeccompPolicy, Spec,
};

/// The answers of the plugins to the creation of a container, as the
/// frontend got them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NriAdjust {
    /// The `draft` of the preview the plugins were shown: the engine
    /// refuses the adjustment of a container that it now makes differently.
    pub draft: String,
    /// The answers, the plugins in the order they were called.
    pub answers: Vec<NriAnswer>,
}

/// What one plugin answered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NriAnswer {
    /// The name of the plugin (`10-logger`).
    pub plugin: String,
    pub adjustment: velarx_nri_core::Adjustment,
}

#[cfg(feature = "proxy")]
impl zlink::introspect::Type for NriAdjust {
    const TYPE: &'static zlink::idl::Type<'static> = &zlink::idl::Type::ForeignObject;
}

/// The condition of the error of a create whose draft is not that of the
/// preview the plugins saw.  The frontend makes the preview again.
pub const DRAFT_CHANGED: &str = "nri-draft-changed";

fn at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, k| v.get(k))
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn int(v: Option<&Value>) -> Option<i64> {
    v.and_then(Value::as_i64)
}

fn uint(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64)
}

fn entries(v: Option<&Value>) -> impl Iterator<Item = &Value> {
    v.and_then(Value::as_array).into_iter().flatten()
}

fn string_map(v: Option<&Value>) -> BTreeMap<String, String> {
    v.and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

const IO_CLASSES: [&str; 4] = [
    "IOPRIO_CLASS_NONE",
    "IOPRIO_CLASS_RT",
    "IOPRIO_CLASS_BE",
    "IOPRIO_CLASS_IDLE",
];
const SCHED_POLICIES: [&str; 8] = [
    "SCHED_NONE",
    "SCHED_OTHER",
    "SCHED_FIFO",
    "SCHED_RR",
    "SCHED_BATCH",
    "SCHED_ISO",
    "SCHED_IDLE",
    "SCHED_DEADLINE",
];
const SCHED_FLAGS: [&str; 7] = [
    "SCHED_FLAG_RESET_ON_FORK",
    "SCHED_FLAG_RECLAIM",
    "SCHED_FLAG_DL_OVERRUN",
    "SCHED_FLAG_KEEP_POLICY",
    "SCHED_FLAG_KEEP_PARAMS",
    "SCHED_FLAG_UTIL_CLAMP_MIN",
    "SCHED_FLAG_UTIL_CLAMP_MAX",
];
const MPOL_MODES: [&str; 7] = [
    "MPOL_DEFAULT",
    "MPOL_PREFERRED",
    "MPOL_BIND",
    "MPOL_INTERLEAVE",
    "MPOL_LOCAL",
    "MPOL_PREFERRED_MANY",
    "MPOL_WEIGHTED_INTERLEAVE",
];
const MPOL_FLAGS: [&str; 3] = [
    "MPOL_F_STATIC_NODES",
    "MPOL_F_RELATIVE_NODES",
    "MPOL_F_NUMA_BALANCING",
];

/// The number of a name of an enum of the proto (0, the first, for a name
/// that is none of them).
fn number(names: &[&str], name: &str) -> i32 {
    names
        .iter()
        .position(|n| *n == name)
        .and_then(|i| i32::try_from(i).ok())
        .unwrap_or(0)
}

/// The name of a number of an enum of the proto (empty for a number that
/// is none of them).
fn name(names: &[&'static str], number: i32) -> &'static str {
    usize::try_from(number)
        .ok()
        .and_then(|i| names.get(i))
        .copied()
        .unwrap_or("")
}

fn mount_of(v: &Value) -> Mount {
    Mount {
        destination: text(v.get("destination")),
        kind: text(v.get("type")),
        source: text(v.get("source")),
        options: strings(v.get("options")),
    }
}

fn mount_json(m: &Mount) -> Value {
    let mut o = Map::new();
    o.insert("destination".into(), m.destination.clone().into());
    if !m.kind.is_empty() {
        o.insert("type".into(), m.kind.clone().into());
    }
    if !m.source.is_empty() {
        o.insert("source".into(), m.source.clone().into());
    }
    if !m.options.is_empty() {
        o.insert("options".into(), json!(m.options));
    }
    o.into()
}

fn device_of(v: &Value) -> Device {
    Device {
        path: text(v.get("path")),
        kind: text(v.get("type")),
        major: int(v.get("major")).unwrap_or(0),
        minor: int(v.get("minor")).unwrap_or(0),
        file_mode: uint(v.get("fileMode")).and_then(|n| u32::try_from(n).ok()),
        uid: uint(v.get("uid")).and_then(|n| u32::try_from(n).ok()),
        gid: uint(v.get("gid")).and_then(|n| u32::try_from(n).ok()),
    }
}

fn device_json(d: &Device) -> Value {
    let mut o = Map::new();
    o.insert("path".into(), d.path.clone().into());
    o.insert("type".into(), d.kind.clone().into());
    o.insert("major".into(), d.major.into());
    o.insert("minor".into(), d.minor.into());
    for (k, v) in [("fileMode", d.file_mode), ("uid", d.uid), ("gid", d.gid)] {
        if let Some(v) = v {
            o.insert(k.into(), v.into());
        }
    }
    o.into()
}

fn rule_of(v: &Value) -> DeviceRule {
    DeviceRule {
        allow: v.get("allow").and_then(Value::as_bool).unwrap_or(false),
        kind: text(v.get("type")),
        major: int(v.get("major")),
        minor: int(v.get("minor")),
        access: text(v.get("access")),
    }
}

fn rule_json(r: &DeviceRule) -> Value {
    let mut o = Map::new();
    o.insert("allow".into(), r.allow.into());
    if !r.kind.is_empty() {
        o.insert("type".into(), r.kind.clone().into());
    }
    for (k, v) in [("major", r.major), ("minor", r.minor)] {
        if let Some(v) = v {
            o.insert(k.into(), v.into());
        }
    }
    if !r.access.is_empty() {
        o.insert("access".into(), r.access.clone().into());
    }
    o.into()
}

fn rlimit_of(v: &Value) -> Rlimit {
    Rlimit {
        kind: text(v.get("type")),
        hard: uint(v.get("hard")).unwrap_or(0),
        soft: uint(v.get("soft")).unwrap_or(0),
    }
}

fn rlimit_json(r: &Rlimit) -> Value {
    json!({"type": r.kind, "hard": r.hard, "soft": r.soft})
}

fn namespace_of(v: &Value) -> Namespace {
    Namespace {
        kind: text(v.get("type")),
        path: text(v.get("path")),
    }
}

fn namespace_json(n: &Namespace) -> Value {
    let mut o = Map::new();
    o.insert("type".into(), n.kind.clone().into());
    if !n.path.is_empty() {
        o.insert("path".into(), n.path.clone().into());
    }
    o.into()
}

fn hook_of(v: &Value) -> Hook {
    Hook {
        path: text(v.get("path")),
        args: strings(v.get("args")),
        env: strings(v.get("env")),
        timeout: int(v.get("timeout")),
    }
}

fn hook_json(h: &Hook) -> Value {
    let mut o = Map::new();
    o.insert("path".into(), h.path.clone().into());
    if !h.args.is_empty() {
        o.insert("args".into(), json!(h.args));
    }
    if !h.env.is_empty() {
        o.insert("env".into(), json!(h.env));
    }
    if let Some(t) = h.timeout {
        o.insert("timeout".into(), t.into());
    }
    o.into()
}

const HOOK_LISTS: [&str; 6] = [
    "prestart",
    "createRuntime",
    "createContainer",
    "startContainer",
    "poststart",
    "poststop",
];

fn hooks_of(v: Option<&Value>) -> Hooks {
    let list = |k: &str| entries(v.and_then(|h| h.get(k))).map(hook_of).collect();
    Hooks {
        prestart: list(HOOK_LISTS[0]),
        create_runtime: list(HOOK_LISTS[1]),
        create_container: list(HOOK_LISTS[2]),
        start_container: list(HOOK_LISTS[3]),
        poststart: list(HOOK_LISTS[4]),
        poststop: list(HOOK_LISTS[5]),
    }
}

fn seccomp_json(p: &SeccompPolicy) -> Value {
    let mut o = Map::new();
    o.insert("defaultAction".into(), p.default_action.clone().into());
    if let Some(e) = p.default_errno {
        o.insert("defaultErrnoRet".into(), e.into());
    }
    for (k, v) in [("architectures", &p.architectures), ("flags", &p.flags)] {
        if !v.is_empty() {
            o.insert(k.into(), json!(v));
        }
    }
    for (k, v) in [
        ("listenerPath", &p.listener_path),
        ("listenerMetadata", &p.listener_metadata),
    ] {
        if !v.is_empty() {
            o.insert(k.into(), v.clone().into());
        }
    }
    let calls: Vec<Value> = p
        .syscalls
        .iter()
        .map(|s| {
            let mut c = Map::new();
            c.insert("names".into(), json!(s.names));
            c.insert("action".into(), s.action.clone().into());
            if let Some(e) = s.errno_ret {
                c.insert("errnoRet".into(), e.into());
            }
            if !s.args.is_empty() {
                let args: Vec<Value> = s
                    .args
                    .iter()
                    .map(|a| {
                        json!({"index": a.index, "value": a.value, "valueTwo": a.value_two, "op": a.op})
                    })
                    .collect();
                c.insert("args".into(), args.into());
            }
            c.into()
        })
        .collect();
    o.insert("syscalls".into(), calls.into());
    o.into()
}

fn resources_of(v: Option<&Value>) -> Resources {
    let g = |p: &[&str]| v.and_then(|v| at(v, p));
    Resources {
        memory: Memory {
            limit: int(g(&["memory", "limit"])),
            reservation: int(g(&["memory", "reservation"])),
            swap: int(g(&["memory", "swap"])),
            kernel: int(g(&["memory", "kernel"])),
            kernel_tcp: int(g(&["memory", "kernelTCP"])),
            swappiness: uint(g(&["memory", "swappiness"])),
            disable_oom_killer: g(&["memory", "disableOOMKiller"]).and_then(Value::as_bool),
            use_hierarchy: g(&["memory", "useHierarchy"]).and_then(Value::as_bool),
        },
        cpu: Cpu {
            shares: uint(g(&["cpu", "shares"])),
            quota: int(g(&["cpu", "quota"])),
            period: uint(g(&["cpu", "period"])),
            realtime_runtime: int(g(&["cpu", "realtimeRuntime"])),
            realtime_period: uint(g(&["cpu", "realtimePeriod"])),
            cpus: text(g(&["cpu", "cpus"])),
            mems: text(g(&["cpu", "mems"])),
        },
        hugepage_limits: entries(g(&["hugepageLimits"]))
            .map(|h| Hugepage {
                page_size: text(h.get("pageSize")),
                limit: uint(h.get("limit")).unwrap_or(0),
            })
            .collect(),
        blockio_class: None,
        rdt_class: None,
        unified: string_map(g(&["unified"])),
        devices: entries(g(&["devices"])).map(rule_of).collect(),
        pids: int(g(&["pids", "limit"])),
    }
}

/// The parts of a `config.json` that a plugin sees and can change.
pub fn spec_of_oci(oci: &Value) -> Spec {
    let linux = |p: &[&str]| at(oci, &[&["linux"][..], p].concat());
    let process = |p: &[&str]| at(oci, &[&["process"][..], p].concat());
    let rdt = linux(&["intelRdt"]).map(|r| Rdt {
        clos_id: r.get("closID").and_then(Value::as_str).map(str::to_string),
        schemata: r.get("schemata").map(|_| strings(r.get("schemata"))),
        enable_monitoring: r.get("enableMonitoring").and_then(Value::as_bool),
        l3_cache_schema: r
            .get("l3CacheSchema")
            .and_then(Value::as_str)
            .map(str::to_string),
        mem_bw_schema: r
            .get("memBwSchema")
            .and_then(Value::as_str)
            .map(str::to_string),
    });
    Spec {
        annotations: string_map(oci.get("annotations")),
        env: strings(process(&["env"])),
        args: strings(process(&["args"])),
        mounts: entries(oci.get("mounts")).map(mount_of).collect(),
        hooks: hooks_of(oci.get("hooks")),
        rlimits: entries(process(&["rlimits"])).map(rlimit_of).collect(),
        devices: entries(linux(&["devices"])).map(device_of).collect(),
        resources: resources_of(linux(&["resources"])),
        cgroups_path: text(linux(&["cgroupsPath"])),
        oom_score_adj: int(process(&["oomScoreAdj"])),
        io_priority: process(&["ioPriority"]).map(|p| IoPriority {
            class: number(&IO_CLASSES, &text(p.get("class"))),
            priority: int(p.get("priority"))
                .and_then(|n| i32::try_from(n).ok())
                .unwrap_or(0),
        }),
        scheduler: process(&["scheduler"]).map(|s| Scheduler {
            policy: number(&SCHED_POLICIES, &text(s.get("policy"))),
            nice: int(s.get("nice"))
                .and_then(|n| i32::try_from(n).ok())
                .unwrap_or(0),
            priority: int(s.get("priority"))
                .and_then(|n| i32::try_from(n).ok())
                .unwrap_or(0),
            flags: strings(s.get("flags"))
                .iter()
                .map(|f| number(&SCHED_FLAGS, f))
                .collect(),
            runtime: uint(s.get("runtime")).unwrap_or(0),
            deadline: uint(s.get("deadline")).unwrap_or(0),
            period: uint(s.get("period")).unwrap_or(0),
        }),
        seccomp: if linux(&["seccomp"]).is_some() {
            Seccomp::Engine
        } else {
            Seccomp::None
        },
        namespaces: entries(linux(&["namespaces"])).map(namespace_of).collect(),
        sysctl: string_map(linux(&["sysctl"])),
        net_devices: linux(&["netDevices"])
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .map(|(host, d)| (host.clone(), text(d.get("name"))))
                    .collect()
            })
            .unwrap_or_default(),
        rdt,
        additional_gids: process(&["user", "additionalGids"])
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|g| u32::try_from(g).ok())
                    .collect()
            })
            .unwrap_or_default(),
        memory_policy: linux(&["memoryPolicy"]).map(|m| MemoryPolicy {
            mode: number(&MPOL_MODES, &text(m.get("mode"))),
            nodes: text(m.get("nodes")),
            flags: strings(m.get("flags"))
                .iter()
                .map(|f| number(&MPOL_FLAGS, f))
                .collect(),
        }),
    }
}

/// `value` at `path` of `oci`, the objects on the way made (or made again,
/// where something else is); `None` removes it.
fn put(oci: &mut Value, path: &[&str], value: Option<Value>) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let mut at = oci;
    for k in parents {
        if !at.is_object() {
            *at = Value::Object(Map::new());
        }
        if value.is_none() && at.get(k).is_none() {
            return;
        }
        at = at
            .as_object_mut()
            .expect("an object")
            .entry(k.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if !at.is_object() {
        *at = Value::Object(Map::new());
    }
    let o = at.as_object_mut().expect("an object");
    match value {
        Some(v) => {
            o.insert(last.to_string(), v);
        }
        None => {
            o.remove(*last);
        }
    }
}

/// `put` of what `after` is when it differs from `before`; a value that is
/// empty is removed.
fn changed<T: PartialEq>(
    oci: &mut Value,
    path: &[&str],
    before: &T,
    after: &T,
    json: impl Fn(&T) -> Option<Value>,
) {
    if before != after {
        put(oci, path, json(after));
    }
}

fn some_json<T: Serialize>(v: &Option<T>) -> Option<Value> {
    v.as_ref().and_then(|v| serde_json::to_value(v).ok())
}

fn nonempty<T>(v: &[T], f: impl Fn(&T) -> Value) -> Option<Value> {
    (!v.is_empty()).then(|| Value::Array(v.iter().map(f).collect()))
}

fn strs(v: &[String]) -> Option<Value> {
    nonempty(v, |s| Value::String(s.clone()))
}

fn string_map_json(m: &BTreeMap<String, String>) -> Option<Value> {
    (!m.is_empty()).then(|| json!(m))
}

/// The array `at` of `oci`, written again from `after` when it differs from
/// `before`; an entry that did not change keeps the fields the model does
/// not have.
fn entries_changed<T: PartialEq>(
    oci: &mut Value,
    path: &[&str],
    before: &[T],
    after: &[T],
    read: impl Fn(&Value) -> T,
    json: impl Fn(&T) -> Value,
) {
    if before == after {
        return;
    }
    let old: Vec<Value> = at(oci, path)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let list: Vec<Value> = after
        .iter()
        .map(|a| {
            old.iter()
                .find(|o| read(o) == *a)
                .cloned()
                .unwrap_or_else(|| json(a))
        })
        .collect();
    put(oci, path, (!list.is_empty()).then_some(Value::Array(list)));
}

fn opt<T: Serialize>(v: &Option<T>) -> Option<Value> {
    some_json(v)
}

fn text_json(s: &str) -> Option<Value> {
    (!s.is_empty()).then(|| Value::String(s.to_string()))
}

fn write_resources(oci: &mut Value, before: &Resources, after: &Resources) {
    let base = ["linux", "resources"];
    let p =
        |rest: &[&'static str]| -> Vec<&'static str> { base.iter().chain(rest).copied().collect() };
    let (b, a) = (&before.memory, &after.memory);
    changed(oci, &p(&["memory", "limit"]), &b.limit, &a.limit, opt);
    changed(
        oci,
        &p(&["memory", "reservation"]),
        &b.reservation,
        &a.reservation,
        opt,
    );
    changed(oci, &p(&["memory", "swap"]), &b.swap, &a.swap, opt);
    changed(oci, &p(&["memory", "kernel"]), &b.kernel, &a.kernel, opt);
    changed(
        oci,
        &p(&["memory", "kernelTCP"]),
        &b.kernel_tcp,
        &a.kernel_tcp,
        opt,
    );
    changed(
        oci,
        &p(&["memory", "swappiness"]),
        &b.swappiness,
        &a.swappiness,
        opt,
    );
    changed(
        oci,
        &p(&["memory", "disableOOMKiller"]),
        &b.disable_oom_killer,
        &a.disable_oom_killer,
        opt,
    );
    changed(
        oci,
        &p(&["memory", "useHierarchy"]),
        &b.use_hierarchy,
        &a.use_hierarchy,
        opt,
    );
    let (b, a) = (&before.cpu, &after.cpu);
    changed(oci, &p(&["cpu", "shares"]), &b.shares, &a.shares, opt);
    changed(oci, &p(&["cpu", "quota"]), &b.quota, &a.quota, opt);
    changed(oci, &p(&["cpu", "period"]), &b.period, &a.period, opt);
    changed(
        oci,
        &p(&["cpu", "realtimeRuntime"]),
        &b.realtime_runtime,
        &a.realtime_runtime,
        opt,
    );
    changed(
        oci,
        &p(&["cpu", "realtimePeriod"]),
        &b.realtime_period,
        &a.realtime_period,
        opt,
    );
    changed(oci, &p(&["cpu", "cpus"]), &b.cpus, &a.cpus, |s| {
        text_json(s)
    });
    changed(oci, &p(&["cpu", "mems"]), &b.mems, &a.mems, |s| {
        text_json(s)
    });
    changed(
        oci,
        &p(&["hugepageLimits"]),
        &before.hugepage_limits,
        &after.hugepage_limits,
        |h| nonempty(h, |h| json!({"pageSize": h.page_size, "limit": h.limit})),
    );
    changed(
        oci,
        &p(&["unified"]),
        &before.unified,
        &after.unified,
        string_map_json,
    );
    entries_changed(
        oci,
        &p(&["devices"]),
        &before.devices,
        &after.devices,
        rule_of,
        rule_json,
    );
    changed(oci, &p(&["pids"]), &before.pids, &after.pids, |n| {
        n.map(|n| json!({"limit": n}))
    });
}

/// Write into `oci` what `after` has that `before` does not (`before` is
/// what [`spec_of_oci`] read from it): only the fields that differ are
/// touched, and an entry of a list that is the same keeps the fields the
/// model does not have.  A seccomp policy of a plugin replaces the filter;
/// `Seccomp::Engine` leaves it, and `Seccomp::None` removes it.
pub fn write_oci(oci: &mut Value, before: &Spec, after: &Spec) {
    changed(
        oci,
        &["annotations"],
        &before.annotations,
        &after.annotations,
        string_map_json,
    );
    changed(oci, &["process", "env"], &before.env, &after.env, |v| {
        strs(v)
    });
    changed(oci, &["process", "args"], &before.args, &after.args, |v| {
        strs(v)
    });
    entries_changed(
        oci,
        &["mounts"],
        &before.mounts,
        &after.mounts,
        mount_of,
        mount_json,
    );
    for (i, key) in HOOK_LISTS.iter().enumerate() {
        let (b, a) = (before.hooks.lists()[i], after.hooks.lists()[i]);
        entries_changed(oci, &["hooks", key], b, a, hook_of, hook_json);
    }
    entries_changed(
        oci,
        &["process", "rlimits"],
        &before.rlimits,
        &after.rlimits,
        rlimit_of,
        rlimit_json,
    );
    entries_changed(
        oci,
        &["linux", "devices"],
        &before.devices,
        &after.devices,
        device_of,
        device_json,
    );
    write_resources(oci, &before.resources, &after.resources);
    changed(
        oci,
        &["linux", "cgroupsPath"],
        &before.cgroups_path,
        &after.cgroups_path,
        |s| text_json(s),
    );
    changed(
        oci,
        &["process", "oomScoreAdj"],
        &before.oom_score_adj,
        &after.oom_score_adj,
        opt,
    );
    changed(
        oci,
        &["process", "ioPriority"],
        &before.io_priority,
        &after.io_priority,
        |p| p.map(|p| json!({"class": name(&IO_CLASSES, p.class), "priority": p.priority})),
    );
    changed(
        oci,
        &["process", "scheduler"],
        &before.scheduler,
        &after.scheduler,
        |s| {
            s.as_ref().map(|s| {
                let mut o = Map::new();
                o.insert("policy".into(), name(&SCHED_POLICIES, s.policy).into());
                o.insert("nice".into(), s.nice.into());
                o.insert("priority".into(), s.priority.into());
                if !s.flags.is_empty() {
                    let flags: Vec<&str> = s.flags.iter().map(|f| name(&SCHED_FLAGS, *f)).collect();
                    o.insert("flags".into(), json!(flags));
                }
                for (k, v) in [
                    ("runtime", s.runtime),
                    ("deadline", s.deadline),
                    ("period", s.period),
                ] {
                    if v != 0 {
                        o.insert(k.into(), v.into());
                    }
                }
                o.into()
            })
        },
    );
    changed(
        oci,
        &["linux", "seccomp"],
        &before.seccomp,
        &after.seccomp,
        |s| match s {
            Seccomp::Policy(p) => Some(seccomp_json(p)),
            _ => None,
        },
    );
    write_rest(oci, before, after);
}

fn write_rest(oci: &mut Value, before: &Spec, after: &Spec) {
    entries_changed(
        oci,
        &["linux", "namespaces"],
        &before.namespaces,
        &after.namespaces,
        namespace_of,
        namespace_json,
    );
    changed(
        oci,
        &["linux", "sysctl"],
        &before.sysctl,
        &after.sysctl,
        string_map_json,
    );
    changed(
        oci,
        &["linux", "netDevices"],
        &before.net_devices,
        &after.net_devices,
        |m| {
            (!m.is_empty()).then(|| {
                Value::Object(
                    m.iter()
                        .map(|(host, n)| (host.clone(), json!({"name": n})))
                        .collect(),
                )
            })
        },
    );
    changed(oci, &["linux", "intelRdt"], &before.rdt, &after.rdt, |r| {
        r.as_ref().map(|r| {
            let mut o = Map::new();
            if let Some(c) = &r.clos_id {
                o.insert("closID".into(), c.clone().into());
            }
            if let Some(s) = &r.l3_cache_schema {
                o.insert("l3CacheSchema".into(), json!(s));
            }
            if let Some(s) = &r.mem_bw_schema {
                o.insert("memBwSchema".into(), json!(s));
            }
            if let Some(s) = &r.schemata {
                o.insert("schemata".into(), json!(s));
            }
            if let Some(m) = r.enable_monitoring {
                o.insert("enableMonitoring".into(), m.into());
            }
            o.into()
        })
    });
    changed(
        oci,
        &["linux", "memoryPolicy"],
        &before.memory_policy,
        &after.memory_policy,
        |m| {
            m.as_ref().map(|m| {
                let flags: Vec<&str> = m.flags.iter().map(|f| name(&MPOL_FLAGS, *f)).collect();
                let mut o = Map::new();
                o.insert("mode".into(), name(&MPOL_MODES, m.mode).into());
                if !m.nodes.is_empty() {
                    o.insert("nodes".into(), m.nodes.clone().into());
                }
                if !flags.is_empty() {
                    o.insert("flags".into(), json!(flags));
                }
                o.into()
            })
        },
    );
}

/// The fuzz target of what is read from a `config.json` and written back,
/// for `fuzz/` and the replay of its corpus (the unit test below).
pub mod fuzzing {
    use super::{spec_of_oci, write_oci};
    use velarx_nri_core::fuzzing::Gen;

    /// The names of the targets, as `fuzz/fuzz_targets/NAME.rs` and the
    /// directories of `fuzz/corpus/` name them.
    pub const TARGETS: &[&str] = &["nri_oci"];

    /// Run the target `name` on `data`; false for a name that is no target.
    pub fn run(name: &str, data: &[u8]) -> bool {
        match name {
            "nri_oci" => oci(data),
            _ => return false,
        }
        true
    }

    /// The input is a length of two bytes, a document of that length, and
    /// the bytes that make an adjustment: the document is read, the
    /// adjustment applied to what was read and written back.  Nothing
    /// panics, and writing what was read changes nothing.
    pub fn oci(data: &[u8]) {
        let Some((len, rest)) = data.split_first_chunk::<2>() else {
            return;
        };
        let len = usize::from(u16::from_be_bytes(*len)).min(rest.len());
        let (document, bytes) = rest.split_at(len);
        let Ok(mut oci) = serde_json::from_slice::<serde_json::Value>(document) else {
            return;
        };
        let before = spec_of_oci(&oci);
        let mut same = oci.clone();
        write_oci(&mut same, &before, &before);
        assert_eq!(same, oci, "writing what was read changed the document");
        let mut after = before.clone();
        velarx_nri_core::apply(&mut after, &Gen::new(bytes).adjustment());
        write_oci(&mut oci, &before, &after);
        // (what was written is read again, whatever it is)
        let _ = spec_of_oci(&oci);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_nri_core::{apply, Adjustment, Args, Edit, KeyValue, Syscall, SyscallArg};

    fn sample() -> Value {
        json!({
            "ociVersion": "1.0.2",
            "annotations": {"a": "1"},
            "process": {
                "args": ["sh"],
                "env": ["PATH=/bin", "A=1"],
                "cwd": "/",
                "oomScoreAdj": 5,
                "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 10, "soft": 5}],
                "ioPriority": {"class": "IOPRIO_CLASS_BE", "priority": 4},
                "scheduler": {"policy": "SCHED_FIFO", "nice": 1, "priority": 2,
                    "flags": ["SCHED_FLAG_RESET_ON_FORK"], "runtime": 3},
            },
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc", "uidMappings": [{"hostID": 1}]},
                {"destination": "/data", "type": "bind", "source": "/d", "options": ["ro"]},
            ],
            "hooks": {"prestart": [{"path": "/h", "args": ["h"], "timeout": 3}]},
            "linux": {
                "cgroupsPath": "/a/b",
                "devices": [{"path": "/dev/x", "type": "c", "major": 1, "minor": 2, "fileMode": 438, "uid": 0}],
                "resources": {
                    "memory": {"limit": 100, "swap": 200, "disableOOMKiller": true},
                    "cpu": {"shares": 2, "cpus": "0-1", "mems": "0"},
                    "hugepageLimits": [{"pageSize": "2MB", "limit": 4}],
                    "unified": {"memory.high": "5"},
                    "devices": [{"allow": false, "access": "rwm"}, {"allow": true, "type": "c", "major": 1, "minor": 3, "access": "rw"}],
                    "pids": {"limit": 9},
                },
                "seccomp": {"defaultAction": "SCMP_ACT_ERRNO"},
                "namespaces": [{"type": "pid"}, {"type": "network", "path": "/proc/1/ns/net"}],
                "sysctl": {"net.ipv4.ip_forward": "1"},
                "netDevices": {"eth9": {"name": "eth1"}},
                "intelRdt": {"closID": "c", "schemata": ["L3:0=1"], "enableMonitoring": true},
                "memoryPolicy": {"mode": "MPOL_BIND", "nodes": "0-1", "flags": ["MPOL_F_STATIC_NODES"]},
            },
        })
    }

    #[test]
    fn every_part_is_read() {
        let s = spec_of_oci(&sample());
        assert_eq!(s.annotations["a"], "1");
        assert_eq!(
            (s.args, s.env),
            (
                vec!["sh".to_string()],
                vec!["PATH=/bin".to_string(), "A=1".into()]
            )
        );
        assert_eq!(s.oom_score_adj, Some(5));
        assert_eq!(s.rlimits[0].kind, "RLIMIT_NOFILE");
        assert_eq!(
            s.io_priority,
            Some(IoPriority {
                class: 2,
                priority: 4
            })
        );
        let sched = s.scheduler.unwrap();
        assert_eq!((sched.policy, sched.flags, sched.runtime), (2, vec![0], 3));
        assert_eq!(s.mounts.len(), 2);
        assert_eq!(s.mounts[1].options, ["ro"]);
        assert_eq!(s.hooks.prestart[0].timeout, Some(3));
        assert_eq!(s.cgroups_path, "/a/b");
        assert_eq!(s.devices[0].file_mode, Some(438));
        assert_eq!(s.devices[0].gid, None);
        let r = s.resources;
        assert_eq!(
            (r.memory.limit, r.memory.swap, r.memory.disable_oom_killer),
            (Some(100), Some(200), Some(true))
        );
        assert_eq!(
            (r.cpu.shares, r.cpu.cpus.as_str(), r.cpu.mems.as_str()),
            (Some(2), "0-1", "0")
        );
        assert_eq!(r.hugepage_limits[0].page_size, "2MB");
        assert_eq!(r.unified["memory.high"], "5");
        assert_eq!(r.devices.len(), 2);
        assert_eq!(r.devices[0].major, None);
        assert_eq!(r.pids, Some(9));
        assert_eq!(s.seccomp, Seccomp::Engine);
        assert_eq!(s.namespaces[1].path, "/proc/1/ns/net");
        assert_eq!(s.sysctl["net.ipv4.ip_forward"], "1");
        assert_eq!(s.net_devices["eth9"], "eth1");
        let rdt = s.rdt.unwrap();
        assert_eq!(
            (rdt.clos_id.as_deref(), rdt.enable_monitoring),
            (Some("c"), Some(true))
        );
        let m = s.memory_policy.unwrap();
        assert_eq!((m.mode, m.nodes.as_str(), m.flags), (2, "0-1", vec![0]));
    }

    #[test]
    fn what_is_not_a_change_changes_nothing() {
        let mut oci = sample();
        let spec = spec_of_oci(&oci);
        write_oci(&mut oci, &spec, &spec);
        assert_eq!(oci, sample());
        // (and the same for the document of nothing)
        let mut empty = json!({});
        let nothing = spec_of_oci(&empty);
        write_oci(&mut empty, &nothing, &nothing);
        assert_eq!(empty, json!({}));
    }

    #[test]
    fn a_change_is_written_and_read_back() {
        let mut oci = sample();
        let before = spec_of_oci(&oci);
        let mut adj = Adjustment {
            annotations: vec![Edit::Set(KeyValue::new("b", "2")), Edit::Remove("a".into())],
            env: vec![Edit::Set(KeyValue::new("B", "2"))],
            args: Some(Args {
                replace: true,
                args: vec!["x".into(), "y".into()],
            }),
            mounts: vec![Edit::Set(Mount {
                destination: "/new".into(),
                kind: "bind".into(),
                source: "/n".into(),
                options: vec![],
            })],
            devices: vec![Edit::Set(Device {
                path: "/dev/y".into(),
                kind: "b".into(),
                major: 7,
                minor: 8,
                ..Device::default()
            })],
            rlimits: vec![Rlimit {
                kind: "RLIMIT_NPROC".into(),
                hard: 3,
                soft: 2,
            }],
            oom_score_adj: Some(-5),
            ..Adjustment::default()
        };
        adj.resources.memory.limit = Some(7);
        adj.resources.cpu.cpus = "2".into();
        adj.resources.pids = Some(-1);
        adj.hooks.poststop.push(Hook {
            path: "/p".into(),
            ..Hook::default()
        });
        adj.seccomp_policy = Some(SeccompPolicy {
            default_action: "SCMP_ACT_ALLOW".into(),
            syscalls: vec![Syscall {
                names: vec!["x".into()],
                action: "SCMP_ACT_ERRNO".into(),
                errno_ret: Some(1),
                args: vec![SyscallArg {
                    index: 1,
                    value: 2,
                    value_two: 3,
                    op: "SCMP_CMP_EQ".into(),
                }],
            }],
            ..SeccompPolicy::default()
        });
        let mut after = before.clone();
        apply(&mut after, &adj);
        write_oci(&mut oci, &before, &after);
        let read = spec_of_oci(&oci);
        assert_eq!(read.annotations.get("b").map(String::as_str), Some("2"));
        assert!(!read.annotations.contains_key("a"));
        assert_eq!(read.env.last().unwrap(), "B=2");
        assert_eq!(read.args, ["x", "y"]);
        assert!(read.mounts.iter().any(|m| m.destination == "/new"));
        assert_eq!(read.devices.len(), 2);
        assert_eq!(read.rlimits.len(), 2);
        assert_eq!(read.oom_score_adj, Some(-5));
        assert_eq!(read.resources.memory.limit, Some(7));
        assert_eq!(read.resources.cpu.cpus, "2");
        assert_eq!(read.resources.pids, None);
        assert_eq!(read.hooks.poststop[0].path, "/p");
        assert!(
            matches!(&oci["linux"]["seccomp"], Value::Object(o) if o["syscalls"][0]["args"][0]["valueTwo"] == 3)
        );
        // an entry that did not change keeps what the model does not have
        let proc = oci["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["destination"] == "/proc");
        assert_eq!(proc.unwrap()["uidMappings"], json!([{"hostID": 1}]));
        // what was not touched is as it was
        assert_eq!(oci["linux"]["namespaces"], sample()["linux"]["namespaces"]);
        assert_eq!(oci["ociVersion"], "1.0.2");
    }

    #[test]
    fn removing_what_is_there_removes_it() {
        let mut oci = sample();
        let before = spec_of_oci(&oci);
        let mut after = before.clone();
        after.seccomp = Seccomp::None;
        after.rdt = None;
        after.memory_policy = None;
        after.io_priority = None;
        after.scheduler = None;
        after.sysctl.clear();
        after.net_devices.clear();
        after.mounts.clear();
        after.resources.unified.clear();
        write_oci(&mut oci, &before, &after);
        for p in [
            "/linux/seccomp",
            "/linux/intelRdt",
            "/linux/memoryPolicy",
            "/process/ioPriority",
            "/process/scheduler",
            "/linux/sysctl",
            "/linux/netDevices",
            "/mounts",
            "/linux/resources/unified",
        ] {
            assert!(oci.pointer(p).is_none(), "{p}");
        }
        assert_eq!(spec_of_oci(&oci), after);
    }

    #[test]
    fn a_document_that_is_not_a_spec_is_read_as_nothing_and_written_over() {
        for odd in [
            json!(null),
            json!(5),
            json!([1]),
            json!({"linux": 3, "process": "x", "mounts": {"a": 1}}),
        ] {
            let spec = spec_of_oci(&odd);
            assert_eq!(spec, Spec::default());
            let mut doc = odd.clone();
            let mut after = spec.clone();
            after.cgroups_path = "/x".into();
            after.env = vec!["A=1".into()];
            write_oci(&mut doc, &spec, &after);
            assert_eq!(spec_of_oci(&doc).cgroups_path, "/x");
            assert_eq!(spec_of_oci(&doc).env, ["A=1"]);
        }
    }

    #[test]
    fn the_wire_form_of_the_answers_is_read_back() {
        let a = NriAdjust {
            draft: "d".into(),
            answers: vec![NriAnswer {
                plugin: "10-a".into(),
                adjustment: Adjustment::default(),
            }],
        };
        let back: NriAdjust = serde_json::from_slice(&serde_json::to_vec(&a).unwrap()).unwrap();
        assert_eq!(back, a);
    }

    /// The seeds of the fuzz target, and what is left of them cut short,
    /// are run: a panic fails here without a fuzzer.
    #[test]
    fn the_corpus_of_the_target_replays() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/nri_oci");
        let mut seeds = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let data = std::fs::read(entry.unwrap().path()).unwrap();
            for cut in (0..=data.len()).step_by(7).chain([data.len()]) {
                assert!(fuzzing::run("nri_oci", &data[..cut]));
            }
            seeds += 1;
        }
        assert!(seeds >= 2, "{seeds} seeds");
        assert!(!fuzzing::run("nope", b""));
    }
}
