// SPDX-License-Identifier: Apache-2.0
//! The parts of a container that the NRI protocol can read and change, as
//! plain data: what a plugin sends ([`Adjustment`], [`Update`]) and what it
//! changes ([`Spec`]).  The names and the shapes are those of the proto
//! (`nri.pkg.api.v1alpha1`), so that the conversion from the protobuf
//! messages is a field by field copy; where the proto spells a thing with a
//! marker, this module has a variant of its own:
//!
//! - a key with a leading `-` (a removal) is [`Edit::Remove`]; a plugin that
//!   removes and sets the same key sends both entries;
//! - an `Optional*` message is an `Option`;
//! - a string that the proto cannot tell from "not set" (`cgroups_path`,
//!   `cpus`, `mems`) is empty when not set;
//! - the numbers of the enums (`io_priority.class`, `scheduler.policy`, ...)
//!   stay numbers: nothing here depends on their values.

use std::collections::BTreeMap;

/// A pair of strings: an annotation, an environment variable, a sysctl, a
/// cgroup v2 file.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyValue {
    pub key: String,
    pub value: String,
}

impl KeyValue {
    pub fn new(key: &str, value: &str) -> KeyValue {
        KeyValue {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// A mount: `destination` is where it is, and its key.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Mount {
    pub destination: String,
    /// `type` in the proto: `bind`, `tmpfs`, ...
    pub kind: String,
    pub source: String,
    pub options: Vec<String>,
}

/// A device node.  `path` is its key.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Device {
    pub path: String,
    /// `c`, `b`, `u` or `p`.
    pub kind: String,
    pub major: i64,
    pub minor: i64,
    pub file_mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// A rule of the device cgroup (`linux.resources.devices`).
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceRule {
    pub allow: bool,
    /// `a`, `c` or `b`.
    pub kind: String,
    /// None: every major.
    pub major: Option<i64>,
    pub minor: Option<i64>,
    pub access: String,
}

/// An OCI hook.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hook {
    pub path: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub timeout: Option<i64>,
}

/// The six lists of OCI hooks.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hooks {
    pub prestart: Vec<Hook>,
    pub create_runtime: Vec<Hook>,
    pub create_container: Vec<Hook>,
    pub start_container: Vec<Hook>,
    pub poststart: Vec<Hook>,
    pub poststop: Vec<Hook>,
}

impl Hooks {
    pub fn is_empty(&self) -> bool {
        self.lists().iter().all(|l| l.is_empty())
    }

    /// The six lists, in the order of the proto.
    pub fn lists(&self) -> [&Vec<Hook>; 6] {
        [
            &self.prestart,
            &self.create_runtime,
            &self.create_container,
            &self.start_container,
            &self.poststart,
            &self.poststop,
        ]
    }

    fn lists_mut(&mut self) -> [&mut Vec<Hook>; 6] {
        [
            &mut self.prestart,
            &mut self.create_runtime,
            &mut self.create_container,
            &mut self.start_container,
            &mut self.poststart,
            &mut self.poststop,
        ]
    }

    /// Append the hooks of `other` to the lists of the same name.
    pub fn append(&mut self, other: &Hooks) {
        for (mine, theirs) in self.lists_mut().into_iter().zip(other.lists()) {
            mine.extend(theirs.iter().cloned());
        }
    }
}

/// A resource limit of the process: `kind` is `RLIMIT_NOFILE` or `nofile`.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rlimit {
    pub kind: String,
    pub hard: u64,
    pub soft: u64,
}

impl Rlimit {
    /// What the type is compared by: the two spellings of a type are one.
    pub fn key(&self) -> String {
        let up = self.kind.to_ascii_uppercase();
        match up.strip_prefix("RLIMIT_") {
            Some(rest) => rest.to_string(),
            None => up,
        }
    }
}

/// A Linux namespace; `kind` (`pid`, `network`, ...) is its key.  An empty
/// `path` is a namespace of its own.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Namespace {
    pub kind: String,
    pub path: String,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoPriority {
    pub class: i32,
    pub priority: i32,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scheduler {
    pub policy: i32,
    pub nice: i32,
    pub priority: i32,
    pub flags: Vec<i32>,
    pub runtime: u64,
    pub deadline: u64,
    pub period: u64,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemoryPolicy {
    pub mode: i32,
    pub nodes: String,
    pub flags: Vec<i32>,
}

/// A host network device moved into the container; `host` is its key.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetDevice {
    pub host: String,
    /// Its name in the container.
    pub name: String,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hugepage {
    /// `2MB`: the key.
    pub page_size: String,
    pub limit: u64,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Memory {
    pub limit: Option<i64>,
    pub reservation: Option<i64>,
    pub swap: Option<i64>,
    pub kernel: Option<i64>,
    pub kernel_tcp: Option<i64>,
    pub swappiness: Option<u64>,
    pub disable_oom_killer: Option<bool>,
    pub use_hierarchy: Option<bool>,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cpu {
    pub shares: Option<u64>,
    pub quota: Option<i64>,
    pub period: Option<u64>,
    pub realtime_runtime: Option<i64>,
    pub realtime_period: Option<u64>,
    /// Empty: not set.
    pub cpus: String,
    pub mems: String,
}

/// `LinuxResources`: what a plugin sets, or what a container has.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resources {
    pub memory: Memory,
    pub cpu: Cpu,
    pub hugepage_limits: Vec<Hugepage>,
    pub blockio_class: Option<String>,
    pub rdt_class: Option<String>,
    /// cgroup v2 files and their values.
    pub unified: BTreeMap<String, String>,
    /// The rules of the device cgroup (NRI v1 emulation).
    pub devices: Vec<DeviceRule>,
    /// The limit of the number of processes; -1 is no limit.
    pub pids: Option<i64>,
}

/// One syscall rule of a seccomp policy.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Syscall {
    pub names: Vec<String>,
    pub action: String,
    pub errno_ret: Option<u32>,
    pub args: Vec<SyscallArg>,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyscallArg {
    pub index: u32,
    pub value: u64,
    pub value_two: u64,
    pub op: String,
}

/// A whole seccomp policy, as a plugin sends it.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SeccompPolicy {
    pub default_action: String,
    pub default_errno: Option<u32>,
    pub architectures: Vec<String>,
    pub flags: Vec<String>,
    pub listener_path: String,
    pub listener_metadata: String,
    pub syscalls: Vec<Syscall>,
}

/// The seccomp filter of a container.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Seccomp {
    /// No filter.
    #[default]
    None,
    /// The filter the engine built (its default or the profile asked for):
    /// what a plugin did not replace.
    Engine,
    /// The policy of a plugin.
    Policy(SeccompPolicy),
}

/// The Intel RDT group of a container.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rdt {
    pub clos_id: Option<String>,
    pub schemata: Option<Vec<String>>,
    pub enable_monitoring: Option<bool>,
    /// `l3CacheSchema` and `memBwSchema` of a CDI device, which a plugin
    /// cannot send; the engine reads them so that it can judge them.
    pub l3_cache_schema: Option<String>,
    pub mem_bw_schema: Option<String>,
}

/// What a plugin asks for of the RDT group.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RdtEdit {
    /// Drop the group of the container, then set what follows.
    pub remove: bool,
    pub clos_id: Option<String>,
    pub schemata: Option<Vec<String>>,
    pub enable_monitoring: Option<bool>,
}

/// The arguments of the process, as a plugin sends them.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Args {
    /// The first argument was empty: the plugin takes the arguments over
    /// from the plugin that set them.
    pub replace: bool,
    pub args: Vec<String>,
}

/// A change to one key of a keyed field (annotations, mounts, ...): set an
/// entry, whose key is that of the value, or remove the entry of a key.
/// Removing a key that is not there is not an error.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit<V> {
    Set(V),
    Remove(String),
}

/// What a plugin answers to `CreateContainer`: the changes it asks for in
/// the container being created.  Also what [`crate::Merged`] gives back for
/// all the plugins.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Adjustment {
    pub annotations: Vec<Edit<KeyValue>>,
    pub mounts: Vec<Edit<Mount>>,
    pub env: Vec<Edit<KeyValue>>,
    pub args: Option<Args>,
    pub hooks: Hooks,
    /// Names of CDI devices to inject, as the proto has them.  Only added.
    pub cdi_devices: Vec<String>,
    pub rlimits: Vec<Rlimit>,
    pub devices: Vec<Edit<Device>>,
    pub resources: Resources,
    /// Empty: not set.
    pub cgroups_path: String,
    pub oom_score_adj: Option<i64>,
    pub io_priority: Option<IoPriority>,
    pub seccomp_policy: Option<SeccompPolicy>,
    pub namespaces: Vec<Edit<Namespace>>,
    pub sysctl: Vec<Edit<KeyValue>>,
    pub net_devices: Vec<Edit<NetDevice>>,
    pub scheduler: Option<Scheduler>,
    pub rdt: Option<RdtEdit>,
    pub memory_policy: Option<MemoryPolicy>,
}

impl Adjustment {
    /// Whether the adjustment changes nothing.
    pub fn is_empty(&self) -> bool {
        *self == Adjustment::default()
    }
}

/// What a plugin answers for another container: new resources for it.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Update {
    pub container: String,
    pub resources: Resources,
    /// A conflict or a failure of this update is skipped, not an error.
    pub ignore_failure: bool,
}

/// The parts of a container that an [`Adjustment`] changes: what the engine
/// generated before the plugins, and what `apply` makes of it.  The
/// engine fills it from its spec and writes back what changed; it holds
/// nothing a plugin cannot see or change except `additional_gids`, `l3_cache_schema` and `mem_bw_schema` (which only CDI devices set) and that `seccomp` says which
/// filter there is, not what is in it.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Spec {
    pub annotations: BTreeMap<String, String>,
    /// `NAME=value`, in the order the process gets them.
    pub env: Vec<String>,
    pub args: Vec<String>,
    pub mounts: Vec<Mount>,
    pub hooks: Hooks,
    pub rlimits: Vec<Rlimit>,
    pub devices: Vec<Device>,
    pub resources: Resources,
    pub cgroups_path: String,
    pub oom_score_adj: Option<i64>,
    pub io_priority: Option<IoPriority>,
    pub scheduler: Option<Scheduler>,
    pub seccomp: Seccomp,
    pub namespaces: Vec<Namespace>,
    pub sysctl: BTreeMap<String, String>,
    /// Host name to the name in the container.
    pub net_devices: BTreeMap<String, String>,
    pub rdt: Option<Rdt>,
    pub memory_policy: Option<MemoryPolicy>,
    /// The supplementary groups of the process: a CDI device adds some, a
    /// plugin cannot.
    pub additional_gids: Vec<u32>,
}

#[cfg(all(test, feature = "serde"))]
mod serde_tests {
    use super::*;

    /// The wire form of an adjustment is read back as it was written,
    /// removals and unset options included.
    #[test]
    fn an_adjustment_is_read_back_as_written() {
        let adj = Adjustment {
            annotations: vec![Edit::Set(KeyValue::new("a", "b")), Edit::Remove("c".into())],
            args: Some(Args {
                replace: true,
                args: vec!["x".into()],
            }),
            oom_score_adj: Some(0),
            seccomp_policy: Some(SeccompPolicy::default()),
            ..Adjustment::default()
        };
        let json = serde_json::to_string(&adj).unwrap();
        assert_eq!(serde_json::from_str::<Adjustment>(&json).unwrap(), adj);
    }
}
