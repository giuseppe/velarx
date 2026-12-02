// SPDX-License-Identifier: Apache-2.0
//! The merge of what several plugins answer to one `CreateContainer`, and
//! who owns what in the result: a port of `pkg/adaptation/result.go` and
//! `pkg/api/owners.go` of containerd/nri (v0.12.5, with the fixes of its
//! main branch).
//!
//! The plugins answer one after the other, in the order of their index.  Each
//! field of the container, and each key of a keyed field (an annotation, a
//! mount by its destination, ...), has at most one owner:
//!
//! 1. A plugin that sets a field or a key that another plugin set fails the
//!    merge with a [`Conflict`]: there is no winner.  The same plugin
//!    setting it twice conflicts too (two mounts of one destination in one
//!    answer, two limits of one resource type).
//! 2. A plugin that removes a key that an earlier plugin set takes that set
//!    back, and becomes its *remover*: only it may set that key again.  A
//!    plugin that removes a key and sets it in one answer replaces what an
//!    earlier plugin set, with no conflict.
//! 3. A removal of a key that nobody set is the removal of an entry of the
//!    container as the engine generated it; it has no owner, and a later
//!    plugin may set the key.
//! 4. Hooks accumulate, in the order of the plugins, and never conflict;
//!    all the plugins that added some own them.
//! 5. A plugin that begins its arguments with an empty one takes them over
//!    from the plugin that set them.  One that asks to remove the RDT group
//!    takes it over the same way.
//! 6. Namespaces are claimed by a removal as by a setting.
//!
//! A merge that fails changes nothing: the plugin's answer is all or none.

use std::collections::BTreeMap;

use crate::field::Field;
use crate::model::{
    Adjustment, Args, Cpu, Device, Edit, Hooks, Hugepage, IoPriority, KeyValue, Memory,
    MemoryPolicy, Mount, Namespace, NetDevice, Rdt, RdtEdit, Resources, Rlimit, Scheduler,
    SeccompPolicy, Update,
};

/// Two plugins that both set one field or key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub field: Field,
    /// The key of a keyed field.
    pub key: Option<String>,
    /// The plugin whose answer was being merged.
    pub plugin: String,
    /// The plugin that owns it (or removed it).
    pub other: String,
}

impl std::error::Error for Conflict {}

impl std::fmt::Display for Conflict {
    /// As Go says it: `plugins "a" and "b" both tried to set Annotations k`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "plugins {:?} and {:?} both tried to set {}",
            self.plugin,
            self.other,
            self.field.name()
        )?;
        if let Some(key) = &self.key {
            write!(f, " {key}")?;
        }
        Ok(())
    }
}

/// An entry of a field that plugins touched.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Slot<V> {
    /// Set by `owner`; `seq` is the order of the settings.
    Set { value: V, owner: String, seq: u64 },
    /// Removed; by a plugin that took back what another had set, else it is
    /// the removal of an entry the engine generated and nobody owns.
    Removed { by: Option<String> },
}

fn removed<V>(plugin: &str) -> Option<Slot<V>> {
    Some(Slot::Removed {
        by: Some(plugin.to_string()),
    })
}

fn conflict(field: Field, key: Option<&str>, plugin: &str, other: &str) -> Conflict {
    Conflict {
        field,
        key: key.map(str::to_string),
        plugin: plugin.to_string(),
        other: other.to_string(),
    }
}

/// Whether `plugin` may set an entry whose slot is `slot`, and who stands in
/// the way if not.
fn blocker<'a, V>(slot: Option<&'a Slot<V>>, plugin: &str) -> Option<&'a str> {
    match slot {
        Some(Slot::Set { owner, .. }) => Some(owner),
        Some(Slot::Removed { by: Some(by) }) if by != plugin => Some(by),
        _ => None,
    }
}

/// A scalar field.
fn claim<V>(
    slot: &mut Option<Slot<V>>,
    field: Field,
    plugin: &str,
    value: V,
    next: &mut u64,
) -> Result<(), Conflict> {
    if let Some(other) = blocker(slot.as_ref(), plugin) {
        return Err(conflict(field, None, plugin, other));
    }
    *next += 1;
    *slot = Some(Slot::Set {
        value,
        owner: plugin.to_string(),
        seq: *next,
    });
    Ok(())
}

/// A keyed field: its entries, and the count of the settings so far.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Keyed<V> {
    slots: BTreeMap<String, Slot<V>>,
    seq: u64,
}

impl<V> Default for Keyed<V> {
    fn default() -> Self {
        Keyed {
            slots: BTreeMap::new(),
            seq: 0,
        }
    }
}

impl<V: Clone> Keyed<V> {
    fn claim(&mut self, field: Field, plugin: &str, key: String, value: V) -> Result<(), Conflict> {
        if let Some(other) = blocker(self.slots.get(&key), plugin) {
            return Err(conflict(field, Some(&key), plugin, other));
        }
        self.seq += 1;
        self.slots.insert(
            key,
            Slot::Set {
                value,
                owner: plugin.to_string(),
                seq: self.seq,
            },
        );
        Ok(())
    }

    fn remove(&mut self, key: &str, plugin: &str) {
        let by = match self.slots.get(key) {
            Some(Slot::Set { .. }) => Some(plugin.to_string()),
            Some(Slot::Removed { .. }) => return,
            None => None,
        };
        self.slots.insert(key.to_string(), Slot::Removed { by });
    }

    /// The edits of one answer: the removals first, then the settings, so
    /// that a plugin that removes and sets a key replaces it.
    fn edits(
        &mut self,
        field: Field,
        plugin: &str,
        edits: &[Edit<V>],
        key_of: impl Fn(&V) -> String,
    ) -> Result<(), Conflict> {
        for e in edits {
            if let Edit::Remove(k) = e {
                self.remove(k, plugin);
            }
        }
        for e in edits {
            if let Edit::Set(v) = e {
                self.claim(field, plugin, key_of(v), v.clone())?;
            }
        }
        Ok(())
    }

    /// The settings of an answer, with no removals.
    fn sets(
        &mut self,
        field: Field,
        plugin: &str,
        values: &[V],
        key_of: impl Fn(&V) -> String,
    ) -> Result<(), Conflict> {
        for v in values {
            self.claim(field, plugin, key_of(v), v.clone())?;
        }
        Ok(())
    }

    /// What was set, in the order of the settings.
    fn values(&self) -> Vec<&V> {
        let mut sets: Vec<(u64, &V)> = self
            .slots
            .values()
            .filter_map(|s| match s {
                Slot::Set { value, seq, .. } => Some((*seq, value)),
                Slot::Removed { .. } => None,
            })
            .collect();
        sets.sort_by_key(|(seq, _)| *seq);
        sets.into_iter().map(|(_, v)| v).collect()
    }

    /// The edits that make the result: the removals, then the settings.
    fn to_edits(&self) -> Vec<Edit<V>> {
        let mut out: Vec<Edit<V>> = self
            .slots
            .iter()
            .filter_map(|(k, s)| match s {
                Slot::Removed { .. } => Some(Edit::Remove(k.clone())),
                Slot::Set { .. } => None,
            })
            .collect();
        out.extend(self.values().into_iter().cloned().map(Edit::Set));
        out
    }

    fn owners(&self, into: &mut BTreeMap<String, String>) {
        for (k, s) in &self.slots {
            match s {
                Slot::Set { owner, .. } => {
                    into.insert(k.clone(), owner.clone());
                }
                Slot::Removed { by: Some(by) } => {
                    into.insert(k.clone(), format!("-{by}"));
                }
                Slot::Removed { by: None } => {}
            }
        }
    }
}

/// Who owns what: the `OwningPlugins` of one container, as the proto has
/// it.  A removal is the name of the plugin with a leading `-`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Owners {
    /// The owner of each field that is not keyed, by `Field::number`.
    pub simple: BTreeMap<i32, String>,
    /// The owners of each key of the keyed fields, by `Field::number`.
    pub compound: BTreeMap<i32, BTreeMap<String, String>>,
}

impl Owners {
    /// The plugin that owns (or removed) the field, or its key, if the
    /// field is keyed.
    pub fn of(&self, field: Field, key: Option<&str>) -> Option<&str> {
        let owner = match key {
            Some(k) => self.compound.get(&field.number())?.get(k)?,
            None => self.simple.get(&field.number())?,
        };
        Some(owner.strip_prefix('-').unwrap_or(owner))
    }

    fn put(&mut self, field: Field, owner: Option<String>) {
        if let Some(o) = owner {
            self.simple.insert(field.number(), o);
        }
    }

    fn keyed(&mut self, field: Field, fill: impl FnOnce(&mut BTreeMap<String, String>)) {
        let mut m = BTreeMap::new();
        fill(&mut m);
        if !m.is_empty() {
            self.compound.insert(field.number(), m);
        }
    }
}

fn owner_of<V>(slot: &Option<Slot<V>>) -> Option<String> {
    match slot {
        Some(Slot::Set { owner, .. }) => Some(owner.clone()),
        Some(Slot::Removed { by: Some(by) }) => Some(format!("-{by}")),
        _ => None,
    }
}

fn value_of<V: Clone>(slot: &Option<Slot<V>>) -> Option<V> {
    match slot {
        Some(Slot::Set { value, .. }) => Some(value.clone()),
        _ => None,
    }
}

/// The resources of a container: the owners of each of their fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResourceMerge {
    next: u64,
    mem_limit: Option<Slot<i64>>,
    mem_reservation: Option<Slot<i64>>,
    mem_swap: Option<Slot<i64>>,
    mem_kernel: Option<Slot<i64>>,
    mem_kernel_tcp: Option<Slot<i64>>,
    mem_swappiness: Option<Slot<u64>>,
    mem_disable_oom_killer: Option<Slot<bool>>,
    mem_use_hierarchy: Option<Slot<bool>>,
    cpu_shares: Option<Slot<u64>>,
    cpu_quota: Option<Slot<i64>>,
    cpu_period: Option<Slot<u64>>,
    cpu_realtime_runtime: Option<Slot<i64>>,
    cpu_realtime_period: Option<Slot<u64>>,
    cpus: Option<Slot<String>>,
    mems: Option<Slot<String>>,
    pids: Option<Slot<i64>>,
    hugepages: Keyed<Hugepage>,
    unified: Keyed<String>,
    blockio_class: Option<Slot<String>>,
    rdt_class: Option<Slot<String>>,
    /// The rules of the device cgroup are not owned: they accumulate.
    devices: Vec<crate::model::DeviceRule>,
}

macro_rules! claim_each {
    ($self:ident, $plugin:expr, $($slot:ident, $field:ident, $value:expr;)*) => {
        $(
            if let Some(v) = $value {
                claim(&mut $self.$slot, Field::$field, $plugin, v, &mut $self.next)?;
            }
        )*
    };
}

impl ResourceMerge {
    pub fn new() -> ResourceMerge {
        ResourceMerge::default()
    }

    /// Merge what `plugin` sets.  Nothing is merged if it conflicts.
    pub fn merge(&mut self, plugin: &str, r: &Resources) -> Result<(), Conflict> {
        let mut next = self.clone();
        next.merge_in(plugin, r)?;
        *self = next;
        Ok(())
    }

    fn merge_in(&mut self, plugin: &str, r: &Resources) -> Result<(), Conflict> {
        let m = &r.memory;
        claim_each!(self, plugin,
            mem_limit, MemLimit, m.limit;
            mem_reservation, MemReservation, m.reservation;
            mem_swap, MemSwapLimit, m.swap;
            mem_kernel, MemKernelLimit, m.kernel;
            mem_kernel_tcp, MemTCPLimit, m.kernel_tcp;
            mem_swappiness, MemSwappiness, m.swappiness;
            mem_disable_oom_killer, MemDisableOomKiller, m.disable_oom_killer;
            mem_use_hierarchy, MemUseHierarchy, m.use_hierarchy;
        );
        let c = &r.cpu;
        let non_empty = |s: &String| (!s.is_empty()).then(|| s.clone());
        claim_each!(self, plugin,
            cpu_shares, CPUShares, c.shares;
            cpu_quota, CPUQuota, c.quota;
            cpu_period, CPUPeriod, c.period;
            cpu_realtime_runtime, CPURealtimeRuntime, c.realtime_runtime;
            cpu_realtime_period, CPURealtimePeriod, c.realtime_period;
            cpus, CPUSetCPUs, non_empty(&c.cpus);
            mems, CPUSetMems, non_empty(&c.mems);
        );
        self.hugepages
            .sets(Field::HugepageLimits, plugin, &r.hugepage_limits, |h| {
                h.page_size.clone()
            })?;
        self.devices.extend(r.devices.iter().cloned());
        for (k, v) in &r.unified {
            self.unified
                .claim(Field::CgroupsUnified, plugin, k.clone(), v.clone())?;
        }
        claim_each!(self, plugin,
            blockio_class, BlockioClass, r.blockio_class.clone();
            rdt_class, RdtClass, r.rdt_class.clone();
            pids, PidsLimit, r.pids;
        );
        Ok(())
    }

    /// What the plugins set, as resources.
    pub fn resources(&self) -> Resources {
        Resources {
            memory: Memory {
                limit: value_of(&self.mem_limit),
                reservation: value_of(&self.mem_reservation),
                swap: value_of(&self.mem_swap),
                kernel: value_of(&self.mem_kernel),
                kernel_tcp: value_of(&self.mem_kernel_tcp),
                swappiness: value_of(&self.mem_swappiness),
                disable_oom_killer: value_of(&self.mem_disable_oom_killer),
                use_hierarchy: value_of(&self.mem_use_hierarchy),
            },
            cpu: Cpu {
                shares: value_of(&self.cpu_shares),
                quota: value_of(&self.cpu_quota),
                period: value_of(&self.cpu_period),
                realtime_runtime: value_of(&self.cpu_realtime_runtime),
                realtime_period: value_of(&self.cpu_realtime_period),
                cpus: value_of(&self.cpus).unwrap_or_default(),
                mems: value_of(&self.mems).unwrap_or_default(),
            },
            hugepage_limits: self.hugepages.values().into_iter().cloned().collect(),
            blockio_class: value_of(&self.blockio_class),
            rdt_class: value_of(&self.rdt_class),
            unified: self
                .unified
                .slots
                .iter()
                .filter_map(|(k, s)| match s {
                    Slot::Set { value, .. } => Some((k.clone(), value.clone())),
                    Slot::Removed { .. } => None,
                })
                .collect(),
            devices: self.devices.clone(),
            pids: value_of(&self.pids),
        }
    }

    fn owners_into(&self, o: &mut Owners) {
        o.put(Field::MemLimit, owner_of(&self.mem_limit));
        o.put(Field::MemReservation, owner_of(&self.mem_reservation));
        o.put(Field::MemSwapLimit, owner_of(&self.mem_swap));
        o.put(Field::MemKernelLimit, owner_of(&self.mem_kernel));
        o.put(Field::MemTCPLimit, owner_of(&self.mem_kernel_tcp));
        o.put(Field::MemSwappiness, owner_of(&self.mem_swappiness));
        o.put(
            Field::MemDisableOomKiller,
            owner_of(&self.mem_disable_oom_killer),
        );
        o.put(Field::MemUseHierarchy, owner_of(&self.mem_use_hierarchy));
        o.put(Field::CPUShares, owner_of(&self.cpu_shares));
        o.put(Field::CPUQuota, owner_of(&self.cpu_quota));
        o.put(Field::CPUPeriod, owner_of(&self.cpu_period));
        o.put(
            Field::CPURealtimeRuntime,
            owner_of(&self.cpu_realtime_runtime),
        );
        o.put(
            Field::CPURealtimePeriod,
            owner_of(&self.cpu_realtime_period),
        );
        o.put(Field::CPUSetCPUs, owner_of(&self.cpus));
        o.put(Field::CPUSetMems, owner_of(&self.mems));
        o.put(Field::PidsLimit, owner_of(&self.pids));
        o.put(Field::BlockioClass, owner_of(&self.blockio_class));
        o.put(Field::RdtClass, owner_of(&self.rdt_class));
        o.keyed(Field::HugepageLimits, |m| self.hugepages.owners(m));
        o.keyed(Field::CgroupsUnified, |m| self.unified.owners(m));
    }
}

/// The group of RDT: the three fields and whether the plugins asked to
/// drop the group of the container.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct RdtMerge {
    remove: bool,
    clos_id: Option<Slot<String>>,
    schemata: Option<Slot<Vec<String>>>,
    monitoring: Option<Slot<bool>>,
}

/// What the plugins answered to the creation of one container, merged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Merged {
    next: u64,
    annotations: Keyed<KeyValue>,
    mounts: Keyed<Mount>,
    env: Keyed<KeyValue>,
    args: Option<Slot<Args>>,
    hooks: Hooks,
    hooks_owners: Vec<String>,
    cdi_devices: Keyed<String>,
    rlimits: Keyed<Rlimit>,
    devices: Keyed<Device>,
    resources: ResourceMerge,
    cgroups_path: Option<Slot<String>>,
    oom_score_adj: Option<Slot<i64>>,
    io_priority: Option<Slot<IoPriority>>,
    seccomp_policy: Option<Slot<SeccompPolicy>>,
    namespaces: Keyed<Edit<Namespace>>,
    sysctl: Keyed<KeyValue>,
    net_devices: Keyed<NetDevice>,
    scheduler: Option<Slot<Scheduler>>,
    rdt: RdtMerge,
    memory_policy: Option<Slot<MemoryPolicy>>,
}

fn kv_key(kv: &KeyValue) -> String {
    kv.key.clone()
}

impl Merged {
    pub fn new() -> Merged {
        Merged::default()
    }

    /// Merge the answer of `plugin`: it is merged whole, or, when it
    /// conflicts with what the plugins before it set, not at all.  The
    /// plugins are merged in the order they are called.
    pub fn merge(&mut self, plugin: &str, adj: &Adjustment) -> Result<(), Conflict> {
        let mut next = self.clone();
        next.merge_in(plugin, adj)?;
        *self = next;
        Ok(())
    }

    fn merge_in(&mut self, plugin: &str, a: &Adjustment) -> Result<(), Conflict> {
        self.annotations
            .edits(Field::Annotations, plugin, &a.annotations, kv_key)?;
        self.mounts
            .edits(Field::Mounts, plugin, &a.mounts, |m| m.destination.clone())?;
        self.env.edits(Field::Env, plugin, &a.env, kv_key)?;
        self.merge_args(plugin, a.args.as_ref())?;
        self.merge_hooks(plugin, &a.hooks);
        self.devices
            .edits(Field::Devices, plugin, &a.devices, |d| d.path.clone())?;
        self.resources.merge_in(plugin, &a.resources)?;
        if !a.cgroups_path.is_empty() {
            claim(
                &mut self.cgroups_path,
                Field::CgroupsPath,
                plugin,
                a.cgroups_path.clone(),
                &mut self.next,
            )?;
        }
        claim_each!(self, plugin,
            oom_score_adj, OomScoreAdj, a.oom_score_adj;
            io_priority, IoPriority, a.io_priority;
            seccomp_policy, SeccompPolicy, a.seccomp_policy.clone();
        );
        self.merge_namespaces(plugin, &a.namespaces)?;
        self.sysctl
            .edits(Field::Sysctl, plugin, &a.sysctl, kv_key)?;
        self.net_devices
            .edits(Field::LinuxNetDevices, plugin, &a.net_devices, |d| {
                d.host.clone()
            })?;
        claim_each!(self, plugin,
            scheduler, LinuxSched, a.scheduler.clone();
        );
        self.merge_rdt(plugin, a.rdt.as_ref())?;
        claim_each!(self, plugin,
            memory_policy, MemoryPolicy, a.memory_policy.clone();
        );
        self.rlimits
            .sets(Field::Rlimits, plugin, &a.rlimits, Rlimit::key)?;
        self.cdi_devices
            .sets(Field::CdiDevices, plugin, &a.cdi_devices, |n| n.clone())?;
        Ok(())
    }

    fn merge_args(&mut self, plugin: &str, args: Option<&Args>) -> Result<(), Conflict> {
        let Some(a) = args else { return Ok(()) };
        if a.args.is_empty() && !a.replace {
            return Ok(());
        }
        if a.replace {
            self.args = removed(plugin);
        }
        claim(
            &mut self.args,
            Field::Args,
            plugin,
            a.clone(),
            &mut self.next,
        )
    }

    fn merge_hooks(&mut self, plugin: &str, hooks: &Hooks) {
        if hooks.is_empty() {
            return;
        }
        self.hooks.append(hooks);
        self.hooks_owners.push(plugin.to_string());
    }

    /// A removal claims a namespace as a setting does.
    fn merge_namespaces(
        &mut self,
        plugin: &str,
        edits: &[Edit<Namespace>],
    ) -> Result<(), Conflict> {
        for e in edits {
            let key = match e {
                Edit::Set(n) => n.kind.clone(),
                Edit::Remove(k) => k.clone(),
            };
            self.namespaces
                .claim(Field::Namespace, plugin, key, e.clone())?;
        }
        Ok(())
    }

    fn merge_rdt(&mut self, plugin: &str, rdt: Option<&RdtEdit>) -> Result<(), Conflict> {
        let Some(r) = rdt else { return Ok(()) };
        if r.remove {
            self.rdt = RdtMerge {
                remove: true,
                clos_id: removed(plugin),
                schemata: removed(plugin),
                monitoring: removed(plugin),
            };
        }
        if let Some(v) = &r.clos_id {
            claim(
                &mut self.rdt.clos_id,
                Field::RdtClosID,
                plugin,
                v.clone(),
                &mut self.next,
            )?;
            self.rdt.remove = false;
        }
        if let Some(v) = &r.schemata {
            claim(
                &mut self.rdt.schemata,
                Field::RdtSchemata,
                plugin,
                v.clone(),
                &mut self.next,
            )?;
            self.rdt.remove = false;
        }
        if let Some(v) = r.enable_monitoring {
            claim(
                &mut self.rdt.monitoring,
                Field::RdtEnableMonitoring,
                plugin,
                v,
                &mut self.next,
            )?;
            self.rdt.remove = false;
        }
        Ok(())
    }

    /// The adjustment that all the plugins make together: what the engine
    /// applies, and what a validator plugin is shown.
    pub fn adjustment(&self) -> Adjustment {
        let rdt = (self.rdt.remove
            || self.rdt.clos_id.is_some()
            || self.rdt.schemata.is_some()
            || self.rdt.monitoring.is_some())
        .then(|| RdtEdit {
            remove: self.rdt.remove,
            clos_id: value_of(&self.rdt.clos_id),
            schemata: value_of(&self.rdt.schemata),
            enable_monitoring: value_of(&self.rdt.monitoring),
        });
        Adjustment {
            annotations: self.annotations.to_edits(),
            mounts: self.mounts.to_edits(),
            env: self.env.to_edits(),
            args: value_of(&self.args),
            hooks: self.hooks.clone(),
            cdi_devices: self.cdi_devices.values().into_iter().cloned().collect(),
            rlimits: self.rlimits.values().into_iter().cloned().collect(),
            devices: self.devices.to_edits(),
            resources: self.resources.resources(),
            cgroups_path: value_of(&self.cgroups_path).unwrap_or_default(),
            oom_score_adj: value_of(&self.oom_score_adj),
            io_priority: value_of(&self.io_priority),
            seccomp_policy: value_of(&self.seccomp_policy),
            namespaces: self
                .namespaces
                .values()
                .into_iter()
                .cloned()
                .collect::<Vec<_>>(),
            sysctl: self.sysctl.to_edits(),
            net_devices: self.net_devices.to_edits(),
            scheduler: value_of(&self.scheduler),
            rdt,
            memory_policy: value_of(&self.memory_policy),
        }
    }

    /// Who owns what.
    pub fn owners(&self) -> Owners {
        let mut o = Owners::default();
        o.keyed(Field::Annotations, |m| self.annotations.owners(m));
        o.keyed(Field::Mounts, |m| self.mounts.owners(m));
        o.keyed(Field::Devices, |m| self.devices.owners(m));
        o.keyed(Field::CdiDevices, |m| self.cdi_devices.owners(m));
        o.keyed(Field::Env, |m| self.env.owners(m));
        o.keyed(Field::Rlimits, |m| self.rlimits.owners(m));
        o.keyed(Field::Namespace, |m| self.namespaces.owners(m));
        o.keyed(Field::Sysctl, |m| self.sysctl.owners(m));
        o.keyed(Field::LinuxNetDevices, |m| self.net_devices.owners(m));
        if !self.hooks_owners.is_empty() {
            o.put(Field::OciHooks, Some(self.hooks_owners.join(",")));
        }
        o.put(Field::Args, owner_of(&self.args));
        o.put(Field::CgroupsPath, owner_of(&self.cgroups_path));
        o.put(Field::OomScoreAdj, owner_of(&self.oom_score_adj));
        o.put(Field::IoPriority, owner_of(&self.io_priority));
        o.put(Field::SeccompPolicy, owner_of(&self.seccomp_policy));
        o.put(Field::LinuxSched, owner_of(&self.scheduler));
        o.put(Field::MemoryPolicy, owner_of(&self.memory_policy));
        o.put(Field::RdtClosID, owner_of(&self.rdt.clos_id));
        o.put(Field::RdtSchemata, owner_of(&self.rdt.schemata));
        o.put(Field::RdtEnableMonitoring, owner_of(&self.rdt.monitoring));
        self.resources.owners_into(&mut o);
        o
    }
}

/// Why an answer with updates of other containers was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// A plugin updated a field another plugin updated.
    Conflict(Conflict),
    /// A plugin asked for an update of the container being created.
    DuringCreation { plugin: String, container: String },
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateError::Conflict(c) => c.fmt(f),
            UpdateError::DuringCreation { plugin, container } => {
                write!(
                    f,
                    "plugin {plugin:?} asked update of {container:?} during creation"
                )
            }
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<Conflict> for UpdateError {
    fn from(c: Conflict) -> Self {
        UpdateError::Conflict(c)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct UpdateEntry {
    resources: ResourceMerge,
    ignore_failure: bool,
}

/// The updates of other containers that the plugins ask for, merged: the
/// resources of each container, with their owners.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Updates {
    creating: Option<String>,
    order: Vec<String>,
    entries: BTreeMap<String, UpdateEntry>,
}

impl Updates {
    /// `creating`: the container being created, which plugins may not
    /// update.
    pub fn new(creating: Option<&str>) -> Updates {
        Updates {
            creating: creating.map(str::to_string),
            ..Updates::default()
        }
    }

    /// Merge the updates in the answer of `plugin`, one after the other.
    /// An update that conflicts and has `ignore_failure` is skipped; one
    /// that does not is an error and the updates before it stay merged.
    pub fn merge(&mut self, plugin: &str, updates: &[Update]) -> Result<(), UpdateError> {
        for u in updates {
            if self.creating.as_deref() == Some(u.container.as_str()) {
                return Err(UpdateError::DuringCreation {
                    plugin: plugin.to_string(),
                    container: u.container.clone(),
                });
            }
            if !self.entries.contains_key(&u.container) {
                self.order.push(u.container.clone());
                self.entries.insert(
                    u.container.clone(),
                    UpdateEntry {
                        resources: ResourceMerge::new(),
                        ignore_failure: u.ignore_failure,
                    },
                );
            }
            let entry = self.entries.get_mut(&u.container).expect("just inserted");
            entry.ignore_failure = entry.ignore_failure && u.ignore_failure;
            match entry.resources.merge(plugin, &u.resources) {
                Ok(()) => {}
                Err(_) if u.ignore_failure => {}
                Err(c) => return Err(c.into()),
            }
        }
        Ok(())
    }

    /// The updates, the containers in the order they were first named.  An
    /// update ignores failures only when every plugin that asked for it did.
    pub fn updates(&self) -> Vec<Update> {
        self.order
            .iter()
            .map(|id| {
                let e = &self.entries[id];
                Update {
                    container: id.clone(),
                    resources: e.resources.resources(),
                    ignore_failure: e.ignore_failure,
                }
            })
            .collect()
    }

    /// Who owns what in each updated container.
    pub fn owners(&self) -> BTreeMap<String, Owners> {
        self.entries
            .iter()
            .map(|(id, e)| {
                let mut o = Owners::default();
                e.resources.owners_into(&mut o);
                (id.clone(), o)
            })
            .collect()
    }
}

/// The merged adjustment's `Rdt` of a spec that has none is `Rdt::default()`.
impl From<&RdtEdit> for Rdt {
    fn from(r: &RdtEdit) -> Rdt {
        Rdt {
            clos_id: r.clos_id.clone(),
            schemata: r.schemata.clone(),
            enable_monitoring: r.enable_monitoring,
            ..Rdt::default()
        }
    }
}
