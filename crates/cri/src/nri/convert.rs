// SPDX-License-Identifier: Apache-2.0
//! The messages of NRI (`velarx-nri-proto`, as prost made them) and the
//! plain model of `velarx-nri-core`, one into the other.  Every function is
//! total: what a plugin sends is never a reason to panic, and a message
//! that says nothing becomes the model that says nothing.
//!
//! Where the proto marks a removal with a leading `-` on a key (an
//! annotation, a variable, a mount destination, a device path, a namespace
//! type, a sysctl, a net device) the model has `Edit::Remove`; the
//! entries of a map come out sorted by key, so that the same message is
//! always the same adjustment.  `to_*` is the way back (what a validator
//! plugin is shown, what a test plugin answers): `from_*(to_*(m)) == m`.

use std::collections::{BTreeMap, HashMap};
use velarx_nri_core::{
    Adjustment, Args, Cpu, Device, DeviceRule, Edit, Hook, Hooks, Hugepage, IoPriority, KeyValue,
    Memory, MemoryPolicy, Mount, Namespace, NetDevice, Owners, RdtEdit, Resources, Rlimit,
    Scheduler, SeccompPolicy, Syscall, SyscallArg, Update,
};
use velarx_nri_proto as p;

/// The prefix of a key that is a removal.
const REMOVE: &str = "-";

fn optional<T, W>(w: &Option<W>, get: impl Fn(&W) -> T) -> Option<T> {
    w.as_ref().map(get)
}

// ---- edits, from the proto

fn edits_of_map<V, T>(map: &HashMap<String, V>, edit: impl Fn(&str, &V) -> T) -> Vec<T> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys.into_iter().map(|k| edit(k, &map[k])).collect()
}

fn key_values_of_map(map: &HashMap<String, String>) -> Vec<Edit<KeyValue>> {
    edits_of_map(map, |k, v| match k.strip_prefix(REMOVE) {
        Some(key) => Edit::Remove(key.to_string()),
        None => Edit::Set(KeyValue::new(k, v)),
    })
}

fn map_of_key_values(edits: &[Edit<KeyValue>]) -> HashMap<String, String> {
    edits
        .iter()
        .map(|e| match e {
            Edit::Set(kv) => (kv.key.clone(), kv.value.clone()),
            Edit::Remove(k) => (format!("{REMOVE}{k}"), String::new()),
        })
        .collect()
}

pub fn mount(m: &p::Mount) -> Edit<Mount> {
    match m.destination.strip_prefix(REMOVE) {
        Some(d) => Edit::Remove(d.to_string()),
        None => Edit::Set(Mount {
            destination: m.destination.clone(),
            kind: m.r#type.clone(),
            source: m.source.clone(),
            options: m.options.clone(),
        }),
    }
}

pub fn to_mount(e: &Edit<Mount>) -> p::Mount {
    match e {
        Edit::Set(m) => mount_to(m),
        Edit::Remove(d) => p::Mount {
            destination: format!("{REMOVE}{d}"),
            ..Default::default()
        },
    }
}

/// A mount of the container, as the proto has it.
pub fn mount_to(m: &Mount) -> p::Mount {
    p::Mount {
        destination: m.destination.clone(),
        r#type: m.kind.clone(),
        source: m.source.clone(),
        options: m.options.clone(),
    }
}

pub fn device(d: &p::LinuxDevice) -> Edit<Device> {
    match d.path.strip_prefix(REMOVE) {
        Some(path) => Edit::Remove(path.to_string()),
        None => Edit::Set(device_of(d)),
    }
}

fn device_of(d: &p::LinuxDevice) -> Device {
    Device {
        path: d.path.clone(),
        kind: d.r#type.clone(),
        major: d.major,
        minor: d.minor,
        file_mode: optional(&d.file_mode, |v| v.value),
        uid: optional(&d.uid, |v| v.value),
        gid: optional(&d.gid, |v| v.value),
    }
}

pub fn to_device(e: &Edit<Device>) -> p::LinuxDevice {
    match e {
        Edit::Set(d) => device_to(d),
        Edit::Remove(path) => p::LinuxDevice {
            path: format!("{REMOVE}{path}"),
            ..Default::default()
        },
    }
}

/// A device of the container, as the proto has it.
pub fn device_to(d: &Device) -> p::LinuxDevice {
    p::LinuxDevice {
        path: d.path.clone(),
        r#type: d.kind.clone(),
        major: d.major,
        minor: d.minor,
        file_mode: d.file_mode.map(|value| p::OptionalFileMode { value }),
        uid: d.uid.map(|value| p::OptionalUInt32 { value }),
        gid: d.gid.map(|value| p::OptionalUInt32 { value }),
    }
}

pub fn namespace(n: &p::LinuxNamespace) -> Edit<Namespace> {
    match n.r#type.strip_prefix(REMOVE) {
        Some(kind) => Edit::Remove(kind.to_string()),
        None => Edit::Set(Namespace {
            kind: n.r#type.clone(),
            path: n.path.clone(),
        }),
    }
}

fn to_namespace(e: &Edit<Namespace>) -> p::LinuxNamespace {
    match e {
        Edit::Set(n) => namespace_to(n),
        Edit::Remove(kind) => p::LinuxNamespace {
            r#type: format!("{REMOVE}{kind}"),
            path: String::new(),
        },
    }
}

/// A namespace of the container, as the proto has it.
pub fn namespace_to(n: &Namespace) -> p::LinuxNamespace {
    p::LinuxNamespace {
        r#type: n.kind.clone(),
        path: n.path.clone(),
    }
}

fn net_devices_of_map(map: &HashMap<String, p::LinuxNetDevice>) -> Vec<Edit<NetDevice>> {
    edits_of_map(map, |k, v| match k.strip_prefix(REMOVE) {
        Some(host) => Edit::Remove(host.to_string()),
        None => Edit::Set(NetDevice {
            host: k.to_string(),
            name: v.name.clone(),
        }),
    })
}

fn map_of_net_devices(edits: &[Edit<NetDevice>]) -> HashMap<String, p::LinuxNetDevice> {
    edits
        .iter()
        .map(|e| match e {
            Edit::Set(d) => (
                d.host.clone(),
                p::LinuxNetDevice {
                    name: d.name.clone(),
                },
            ),
            Edit::Remove(h) => (format!("{REMOVE}{h}"), p::LinuxNetDevice::default()),
        })
        .collect()
}

// ---- the small ones

pub fn hook(h: &p::Hook) -> Hook {
    Hook {
        path: h.path.clone(),
        args: h.args.clone(),
        env: h.env.clone(),
        timeout: optional(&h.timeout, |t| t.value),
    }
}

fn to_hook(h: &Hook) -> p::Hook {
    p::Hook {
        path: h.path.clone(),
        args: h.args.clone(),
        env: h.env.clone(),
        timeout: h.timeout.map(|value| p::OptionalInt { value }),
    }
}

pub fn hooks(h: &p::Hooks) -> Hooks {
    let of = |l: &[p::Hook]| l.iter().map(hook).collect();
    Hooks {
        prestart: of(&h.prestart),
        create_runtime: of(&h.create_runtime),
        create_container: of(&h.create_container),
        start_container: of(&h.start_container),
        poststart: of(&h.poststart),
        poststop: of(&h.poststop),
    }
}

/// The hooks of the container, as the proto has them; `None` for none.
pub fn hooks_to(h: &Hooks) -> Option<p::Hooks> {
    if h.is_empty() {
        return None;
    }
    let to = |l: &[Hook]| l.iter().map(to_hook).collect();
    Some(p::Hooks {
        prestart: to(&h.prestart),
        create_runtime: to(&h.create_runtime),
        create_container: to(&h.create_container),
        start_container: to(&h.start_container),
        poststart: to(&h.poststart),
        poststop: to(&h.poststop),
    })
}

pub fn rlimit(r: &p::PosixRlimit) -> Rlimit {
    Rlimit {
        kind: r.r#type.clone(),
        hard: r.hard,
        soft: r.soft,
    }
}

/// A resource limit, as the proto has it.
pub fn rlimit_to(r: &Rlimit) -> p::PosixRlimit {
    p::PosixRlimit {
        r#type: r.kind.clone(),
        hard: r.hard,
        soft: r.soft,
    }
}

/// The arguments the plugin sets: an empty first argument means the plugin
/// takes the arguments over, and the others are its own.
fn args_of(list: &[String]) -> Option<Args> {
    let (first, rest) = list.split_first()?;
    Some(if first.is_empty() {
        Args {
            replace: true,
            args: rest.to_vec(),
        }
    } else {
        Args {
            replace: false,
            args: list.to_vec(),
        }
    })
}

fn to_args(a: &Option<Args>) -> Vec<String> {
    match a {
        None => Vec::new(),
        Some(a) if a.replace => std::iter::once(String::new())
            .chain(a.args.iter().cloned())
            .collect(),
        Some(a) => a.args.clone(),
    }
}

pub fn io_priority(p: &p::LinuxIoPriority) -> IoPriority {
    IoPriority {
        class: p.class,
        priority: p.priority,
    }
}

pub fn to_io_priority(i: &IoPriority) -> p::LinuxIoPriority {
    p::LinuxIoPriority {
        class: i.class,
        priority: i.priority,
    }
}

pub fn scheduler(s: &p::LinuxScheduler) -> Scheduler {
    Scheduler {
        policy: s.policy,
        nice: s.nice,
        priority: s.priority,
        flags: s.flags.clone(),
        runtime: s.runtime,
        deadline: s.deadline,
        period: s.period,
    }
}

pub fn to_scheduler(s: &Scheduler) -> p::LinuxScheduler {
    p::LinuxScheduler {
        policy: s.policy,
        nice: s.nice,
        priority: s.priority,
        flags: s.flags.clone(),
        runtime: s.runtime,
        deadline: s.deadline,
        period: s.period,
    }
}

fn memory_policy(m: &p::LinuxMemoryPolicy) -> MemoryPolicy {
    MemoryPolicy {
        mode: m.mode,
        nodes: m.nodes.clone(),
        flags: m.flags.clone(),
    }
}

pub fn to_memory_policy(m: &MemoryPolicy) -> p::LinuxMemoryPolicy {
    p::LinuxMemoryPolicy {
        mode: m.mode,
        nodes: m.nodes.clone(),
        flags: m.flags.clone(),
    }
}

fn rdt(r: &p::LinuxRdt) -> RdtEdit {
    RdtEdit {
        remove: r.remove,
        clos_id: optional(&r.clos_id, |v| v.value.clone()),
        schemata: optional(&r.schemata, |v| v.value.clone()),
        enable_monitoring: optional(&r.enable_monitoring, |v| v.value),
    }
}

/// The RDT group of a container, as the proto has it.
pub fn rdt_to(r: &velarx_nri_core::Rdt) -> p::LinuxRdt {
    p::LinuxRdt {
        remove: false,
        clos_id: r.clos_id.clone().map(|value| p::OptionalString { value }),
        schemata: r
            .schemata
            .clone()
            .map(|value| p::OptionalRepeatedString { value }),
        enable_monitoring: r.enable_monitoring.map(|value| p::OptionalBool { value }),
    }
}

fn to_rdt(r: &RdtEdit) -> p::LinuxRdt {
    p::LinuxRdt {
        remove: r.remove,
        clos_id: r.clos_id.clone().map(|value| p::OptionalString { value }),
        schemata: r
            .schemata
            .clone()
            .map(|value| p::OptionalRepeatedString { value }),
        enable_monitoring: r.enable_monitoring.map(|value| p::OptionalBool { value }),
    }
}

pub fn seccomp(s: &p::LinuxSeccomp) -> SeccompPolicy {
    SeccompPolicy {
        default_action: s.default_action.clone(),
        default_errno: optional(&s.default_errno, |v| v.value),
        architectures: s.architectures.clone(),
        flags: s.flags.clone(),
        listener_path: s.listener_path.clone(),
        listener_metadata: s.listener_metadata.clone(),
        syscalls: s
            .syscalls
            .iter()
            .map(|c| Syscall {
                names: c.names.clone(),
                action: c.action.clone(),
                errno_ret: optional(&c.errno_ret, |v| v.value),
                args: c
                    .args
                    .iter()
                    .map(|a| SyscallArg {
                        index: a.index,
                        value: a.value,
                        value_two: a.value_two,
                        op: a.op.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

pub fn to_seccomp(s: &SeccompPolicy) -> p::LinuxSeccomp {
    p::LinuxSeccomp {
        default_action: s.default_action.clone(),
        default_errno: s.default_errno.map(|value| p::OptionalUInt32 { value }),
        architectures: s.architectures.clone(),
        flags: s.flags.clone(),
        listener_path: s.listener_path.clone(),
        listener_metadata: s.listener_metadata.clone(),
        syscalls: s
            .syscalls
            .iter()
            .map(|c| p::LinuxSyscall {
                names: c.names.clone(),
                action: c.action.clone(),
                errno_ret: c.errno_ret.map(|value| p::OptionalUInt32 { value }),
                args: c
                    .args
                    .iter()
                    .map(|a| p::LinuxSeccompArg {
                        index: a.index,
                        value: a.value,
                        value_two: a.value_two,
                        op: a.op.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

// ---- resources

pub fn resources(r: &p::LinuxResources) -> Resources {
    let m = r.memory.unwrap_or_default();
    let c = r.cpu.clone().unwrap_or_default();
    Resources {
        memory: Memory {
            limit: optional(&m.limit, |v| v.value),
            reservation: optional(&m.reservation, |v| v.value),
            swap: optional(&m.swap, |v| v.value),
            kernel: optional(&m.kernel, |v| v.value),
            kernel_tcp: optional(&m.kernel_tcp, |v| v.value),
            swappiness: optional(&m.swappiness, |v| v.value),
            disable_oom_killer: optional(&m.disable_oom_killer, |v| v.value),
            use_hierarchy: optional(&m.use_hierarchy, |v| v.value),
        },
        cpu: Cpu {
            shares: optional(&c.shares, |v| v.value),
            quota: optional(&c.quota, |v| v.value),
            period: optional(&c.period, |v| v.value),
            realtime_runtime: optional(&c.realtime_runtime, |v| v.value),
            realtime_period: optional(&c.realtime_period, |v| v.value),
            cpus: c.cpus,
            mems: c.mems,
        },
        hugepage_limits: r
            .hugepage_limits
            .iter()
            .map(|h| Hugepage {
                page_size: h.page_size.clone(),
                limit: h.limit,
            })
            .collect(),
        blockio_class: optional(&r.blockio_class, |v| v.value.clone()),
        rdt_class: optional(&r.rdt_class, |v| v.value.clone()),
        unified: r
            .unified
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<BTreeMap<_, _>>(),
        devices: r
            .devices
            .iter()
            .map(|d| DeviceRule {
                allow: d.allow,
                kind: d.r#type.clone(),
                major: optional(&d.major, |v| v.value),
                minor: optional(&d.minor, |v| v.value),
                access: d.access.clone(),
            })
            .collect(),
        pids: optional(&r.pids, |v| v.limit),
    }
}

/// The resources as the proto has them; every part that is not set is left
/// out, so that what a plugin does not mention is not sent as a zero.
pub fn resources_to(r: &Resources) -> p::LinuxResources {
    let m = &r.memory;
    let c = &r.cpu;
    let memory = Memory::default() != *m;
    let cpu = Cpu::default() != *c;
    p::LinuxResources {
        memory: memory.then(|| p::LinuxMemory {
            limit: m.limit.map(|value| p::OptionalInt64 { value }),
            reservation: m.reservation.map(|value| p::OptionalInt64 { value }),
            swap: m.swap.map(|value| p::OptionalInt64 { value }),
            kernel: m.kernel.map(|value| p::OptionalInt64 { value }),
            kernel_tcp: m.kernel_tcp.map(|value| p::OptionalInt64 { value }),
            swappiness: m.swappiness.map(|value| p::OptionalUInt64 { value }),
            disable_oom_killer: m.disable_oom_killer.map(|value| p::OptionalBool { value }),
            use_hierarchy: m.use_hierarchy.map(|value| p::OptionalBool { value }),
        }),
        cpu: cpu.then(|| p::LinuxCpu {
            shares: c.shares.map(|value| p::OptionalUInt64 { value }),
            quota: c.quota.map(|value| p::OptionalInt64 { value }),
            period: c.period.map(|value| p::OptionalUInt64 { value }),
            realtime_runtime: c.realtime_runtime.map(|value| p::OptionalInt64 { value }),
            realtime_period: c.realtime_period.map(|value| p::OptionalUInt64 { value }),
            cpus: c.cpus.clone(),
            mems: c.mems.clone(),
        }),
        hugepage_limits: r
            .hugepage_limits
            .iter()
            .map(|h| p::HugepageLimit {
                page_size: h.page_size.clone(),
                limit: h.limit,
            })
            .collect(),
        blockio_class: r
            .blockio_class
            .clone()
            .map(|value| p::OptionalString { value }),
        rdt_class: r.rdt_class.clone().map(|value| p::OptionalString { value }),
        unified: r
            .unified
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        devices: r
            .devices
            .iter()
            .map(|d| p::LinuxDeviceCgroup {
                allow: d.allow,
                r#type: d.kind.clone(),
                major: d.major.map(|value| p::OptionalInt64 { value }),
                minor: d.minor.map(|value| p::OptionalInt64 { value }),
                access: d.access.clone(),
            })
            .collect(),
        pids: r.pids.map(|limit| p::LinuxPids { limit }),
    }
}

// ---- what a plugin answers

/// The adjustment of a plugin's answer to `CreateContainer`; an answer
/// that has none is the empty adjustment.
pub fn adjustment(a: Option<&p::ContainerAdjustment>) -> Adjustment {
    let Some(a) = a else {
        return Adjustment::default();
    };
    let empty = p::LinuxContainerAdjustment::default();
    let l = a.linux.as_ref().unwrap_or(&empty);
    Adjustment {
        annotations: key_values_of_map(&a.annotations),
        mounts: a.mounts.iter().map(mount).collect(),
        env: a
            .env
            .iter()
            .map(|kv| match kv.key.strip_prefix(REMOVE) {
                Some(k) => Edit::Remove(k.to_string()),
                None => Edit::Set(KeyValue::new(&kv.key, &kv.value)),
            })
            .collect(),
        args: args_of(&a.args),
        hooks: a.hooks.as_ref().map(hooks).unwrap_or_default(),
        cdi_devices: a.cdi_devices.iter().map(|d| d.name.clone()).collect(),
        rlimits: a.rlimits.iter().map(rlimit).collect(),
        devices: l.devices.iter().map(device).collect(),
        resources: l.resources.as_ref().map(resources).unwrap_or_default(),
        cgroups_path: l.cgroups_path.clone(),
        oom_score_adj: optional(&l.oom_score_adj, |v| v.value),
        io_priority: l.io_priority.as_ref().map(io_priority),
        seccomp_policy: l.seccomp_policy.as_ref().map(seccomp),
        namespaces: l.namespaces.iter().map(namespace).collect(),
        sysctl: key_values_of_map(&l.sysctl),
        net_devices: net_devices_of_map(&l.net_devices),
        scheduler: l.scheduler.as_ref().map(scheduler),
        rdt: l.rdt.as_ref().map(rdt),
        memory_policy: l.memory_policy.as_ref().map(memory_policy),
    }
}

/// The adjustment as the proto has it: what a validator plugin is shown.
pub fn adjustment_to(a: &Adjustment) -> p::ContainerAdjustment {
    let linux = p::LinuxContainerAdjustment {
        devices: a.devices.iter().map(to_device).collect(),
        resources: (a.resources != Resources::default()).then(|| resources_to(&a.resources)),
        cgroups_path: a.cgroups_path.clone(),
        oom_score_adj: a.oom_score_adj.map(|value| p::OptionalInt { value }),
        io_priority: a.io_priority.as_ref().map(to_io_priority),
        seccomp_policy: a.seccomp_policy.as_ref().map(to_seccomp),
        namespaces: a.namespaces.iter().map(to_namespace).collect(),
        sysctl: map_of_key_values(&a.sysctl),
        net_devices: map_of_net_devices(&a.net_devices),
        scheduler: a.scheduler.as_ref().map(to_scheduler),
        rdt: a.rdt.as_ref().map(to_rdt),
        memory_policy: a.memory_policy.as_ref().map(to_memory_policy),
    };
    let has_linux = linux != p::LinuxContainerAdjustment::default();
    p::ContainerAdjustment {
        annotations: map_of_key_values(&a.annotations),
        mounts: a.mounts.iter().map(to_mount).collect(),
        env: a
            .env
            .iter()
            .map(|e| match e {
                Edit::Set(kv) => p::KeyValue {
                    key: kv.key.clone(),
                    value: kv.value.clone(),
                },
                Edit::Remove(k) => p::KeyValue {
                    key: format!("{REMOVE}{k}"),
                    value: String::new(),
                },
            })
            .collect(),
        hooks: hooks_to(&a.hooks),
        linux: has_linux.then_some(linux),
        rlimits: a.rlimits.iter().map(rlimit_to).collect(),
        cdi_devices: a
            .cdi_devices
            .iter()
            .map(|name| p::CdiDevice { name: name.clone() })
            .collect(),
        args: to_args(&a.args),
    }
}

/// The updates of other containers in a plugin's answer.
pub fn updates(list: &[p::ContainerUpdate]) -> Vec<Update> {
    list.iter().map(update).collect()
}

pub fn update(u: &p::ContainerUpdate) -> Update {
    Update {
        container: u.container_id.clone(),
        resources: u
            .linux
            .as_ref()
            .and_then(|l| l.resources.as_ref())
            .map(resources)
            .unwrap_or_default(),
        ignore_failure: u.ignore_failure,
    }
}

/// An update as the proto has it.
pub fn update_to(u: &Update) -> p::ContainerUpdate {
    p::ContainerUpdate {
        container_id: u.container.clone(),
        linux: Some(p::LinuxContainerUpdate {
            resources: Some(resources_to(&u.resources)),
        }),
        ignore_failure: u.ignore_failure,
    }
}

/// Who owns what, as the proto has it, for the validators.
pub fn owners_to(container: &str, o: &Owners) -> p::OwningPlugins {
    p::OwningPlugins {
        owners: HashMap::from([(
            container.to_string(),
            p::FieldOwners {
                simple: o.simple.iter().map(|(f, v)| (*f, v.clone())).collect(),
                compound: o
                    .compound
                    .iter()
                    .map(|(f, m)| {
                        (
                            *f,
                            p::CompoundFieldOwners {
                                owners: m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                            },
                        )
                    })
                    .collect(),
            },
        )]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    fn adj(bytes: &[u8]) -> Adjustment {
        adjustment(Some(&p::ContainerAdjustment::decode(bytes).unwrap()))
    }

    #[test]
    fn an_answer_with_no_adjustment_is_the_empty_one() {
        assert!(adjustment(None).is_empty());
        assert!(adj(&[]).is_empty());
    }

    #[test]
    fn a_key_with_a_dash_is_a_removal() {
        let a = p::ContainerAdjustment {
            annotations: HashMap::from([("-gone".into(), String::new()), ("k".into(), "v".into())]),
            env: vec![
                p::KeyValue {
                    key: "-OLD".into(),
                    value: String::new(),
                },
                p::KeyValue {
                    key: "NEW".into(),
                    value: "1".into(),
                },
            ],
            mounts: vec![p::Mount {
                destination: "-/data".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let m = adjustment(Some(&a));
        assert_eq!(
            m.annotations,
            vec![
                Edit::Remove("gone".into()),
                Edit::Set(KeyValue::new("k", "v"))
            ]
        );
        assert_eq!(
            m.env,
            vec![
                Edit::Remove("OLD".into()),
                Edit::Set(KeyValue::new("NEW", "1"))
            ]
        );
        assert_eq!(m.mounts, vec![Edit::Remove("/data".into())]);
    }

    /// The entries of a map come out in the order of their keys, whatever
    /// the order of the hash map.
    #[test]
    fn the_entries_of_a_map_are_sorted() {
        let a = p::ContainerAdjustment {
            annotations: (0..20)
                .map(|i| (format!("k{:02}", 19 - i), "v".to_string()))
                .collect(),
            ..Default::default()
        };
        let keys: Vec<String> = adjustment(Some(&a))
            .annotations
            .into_iter()
            .map(|e| match e {
                Edit::Set(kv) => kv.key,
                Edit::Remove(k) => k,
            })
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn an_empty_first_argument_takes_the_arguments_over() {
        assert_eq!(args_of(&[]), None);
        assert_eq!(
            args_of(&["".into(), "sleep".into()]),
            Some(Args {
                replace: true,
                args: vec!["sleep".into()]
            })
        );
        assert_eq!(
            args_of(&["sh".into()]),
            Some(Args {
                replace: false,
                args: vec!["sh".into()]
            })
        );
        // (an empty first argument alone drops the arguments of the others)
        assert_eq!(
            args_of(&["".into()]),
            Some(Args {
                replace: true,
                args: vec![]
            })
        );
        for list in [
            vec![],
            vec!["".to_string()],
            vec!["".into(), "x".into()],
            vec!["a".into()],
        ] {
            assert_eq!(to_args(&args_of(&list)), list);
        }
    }

    /// A value that is zero is not a value that is unset, in both
    /// directions.
    #[test]
    fn a_zero_is_not_an_unset_value() {
        let r = p::LinuxResources {
            cpu: Some(p::LinuxCpu {
                shares: Some(p::OptionalUInt64 { value: 0 }),
                ..Default::default()
            }),
            pids: Some(p::LinuxPids { limit: -1 }),
            ..Default::default()
        };
        let m = resources(&r);
        assert_eq!(m.cpu.shares, Some(0));
        assert_eq!(m.cpu.quota, None);
        assert_eq!(m.pids, Some(-1));
        assert_eq!(resources(&resources_to(&m)), m);
        assert_eq!(
            resources(&p::LinuxResources::default()),
            Resources::default()
        );
        assert_eq!(
            resources_to(&Resources::default()),
            p::LinuxResources::default()
        );
    }

    #[test]
    fn what_a_plugin_sets_comes_back_the_same() {
        let a = p::ContainerAdjustment {
            annotations: HashMap::from([("a".into(), "1".into()), ("-b".into(), "".into())]),
            mounts: vec![
                p::Mount {
                    destination: "/m".into(),
                    r#type: "bind".into(),
                    source: "/src".into(),
                    options: vec!["ro".into()],
                },
                p::Mount {
                    destination: "-/old".into(),
                    ..Default::default()
                },
            ],
            env: vec![p::KeyValue {
                key: "A".into(),
                value: "b".into(),
            }],
            hooks: Some(p::Hooks {
                prestart: vec![p::Hook {
                    path: "/h".into(),
                    args: vec!["x".into()],
                    env: vec![],
                    timeout: Some(p::OptionalInt { value: 3 }),
                }],
                ..Default::default()
            }),
            rlimits: vec![p::PosixRlimit {
                r#type: "RLIMIT_NOFILE".into(),
                hard: 2,
                soft: 1,
            }],
            cdi_devices: vec![p::CdiDevice {
                name: "vendor.com/dev=a".into(),
            }],
            args: vec!["".into(), "a".into()],
            linux: Some(p::LinuxContainerAdjustment {
                devices: vec![
                    p::LinuxDevice {
                        path: "/dev/x".into(),
                        r#type: "c".into(),
                        major: 1,
                        minor: 3,
                        file_mode: Some(p::OptionalFileMode { value: 0o600 }),
                        uid: Some(p::OptionalUInt32 { value: 0 }),
                        gid: None,
                    },
                    p::LinuxDevice {
                        path: "-/dev/y".into(),
                        ..Default::default()
                    },
                ],
                resources: Some(p::LinuxResources {
                    memory: Some(p::LinuxMemory {
                        limit: Some(p::OptionalInt64 { value: 1 << 20 }),
                        ..Default::default()
                    }),
                    cpu: Some(p::LinuxCpu {
                        cpus: "0-1".into(),
                        ..Default::default()
                    }),
                    unified: HashMap::from([("memory.high".into(), "max".into())]),
                    hugepage_limits: vec![p::HugepageLimit {
                        page_size: "2MB".into(),
                        limit: 4,
                    }],
                    devices: vec![p::LinuxDeviceCgroup {
                        allow: true,
                        r#type: "c".into(),
                        major: Some(p::OptionalInt64 { value: 1 }),
                        minor: None,
                        access: "rw".into(),
                    }],
                    ..Default::default()
                }),
                cgroups_path: "/x".into(),
                oom_score_adj: Some(p::OptionalInt { value: -5 }),
                io_priority: Some(p::LinuxIoPriority {
                    class: 2,
                    priority: 4,
                }),
                seccomp_policy: Some(p::LinuxSeccomp {
                    default_action: "SCMP_ACT_ERRNO".into(),
                    default_errno: Some(p::OptionalUInt32 { value: 1 }),
                    syscalls: vec![p::LinuxSyscall {
                        names: vec!["read".into()],
                        action: "SCMP_ACT_ALLOW".into(),
                        errno_ret: None,
                        args: vec![p::LinuxSeccompArg {
                            index: 1,
                            value: 2,
                            value_two: 3,
                            op: "SCMP_CMP_EQ".into(),
                        }],
                    }],
                    ..Default::default()
                }),
                namespaces: vec![p::LinuxNamespace {
                    r#type: "-network".into(),
                    path: String::new(),
                }],
                sysctl: HashMap::from([("net.x".into(), "1".into())]),
                net_devices: HashMap::from([(
                    "eth9".into(),
                    p::LinuxNetDevice {
                        name: "eth1".into(),
                    },
                )]),
                scheduler: Some(p::LinuxScheduler {
                    policy: 2,
                    priority: 3,
                    flags: vec![1],
                    ..Default::default()
                }),
                rdt: Some(p::LinuxRdt {
                    remove: true,
                    clos_id: Some(p::OptionalString { value: "c".into() }),
                    schemata: Some(p::OptionalRepeatedString {
                        value: vec!["L3:0=f".into()],
                    }),
                    enable_monitoring: Some(p::OptionalBool { value: true }),
                }),
                memory_policy: Some(p::LinuxMemoryPolicy {
                    mode: 2,
                    nodes: "0".into(),
                    flags: vec![0],
                }),
            }),
        };
        let m = adjustment(Some(&a));
        assert!(!m.is_empty());
        assert!(m.args.as_ref().unwrap().replace);
        assert_eq!(m.devices.len(), 2);
        assert_eq!(adjustment(Some(&adjustment_to(&m))), m);
        // (and the message of the model is the message of the plugin)
        assert_eq!(adjustment_to(&m), a);
    }

    #[test]
    fn an_update_is_the_resources_of_a_container() {
        let u = p::ContainerUpdate {
            container_id: "c1".into(),
            linux: Some(p::LinuxContainerUpdate {
                resources: Some(p::LinuxResources {
                    cpu: Some(p::LinuxCpu {
                        mems: "1".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }),
            ignore_failure: true,
        };
        let m = update(&u);
        assert_eq!(m.container, "c1");
        assert_eq!(m.resources.cpu.mems, "1");
        assert!(m.ignore_failure);
        assert_eq!(update_to(&m), u);
        // (an update with no resources is an update that changes nothing)
        assert_eq!(update(&p::ContainerUpdate::default()), Update::default());
    }

    #[test]
    fn owners_are_sent_under_the_container() {
        let mut m = velarx_nri_core::Merged::new();
        m.merge(
            "10-a",
            &Adjustment {
                annotations: vec![Edit::Set(KeyValue::new("k", "v"))],
                cgroups_path: "/p".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let o = owners_to("c1", &m.owners());
        let f = &o.owners["c1"];
        assert_eq!(f.simple.len(), 1);
        assert_eq!(
            f.compound[&velarx_nri_core::Field::Annotations.number()].owners["k"],
            "10-a"
        );
    }
}
