// SPDX-License-Identifier: Apache-2.0
//! What the engine lets a plugin change.  Plugins are trusted code of the
//! node, like OCI hooks: these rules are not a sandbox against a malicious
//! plugin.  Their purpose is that what velarx states of a container still
//! holds after any plugin, and that a plugin bug fails loudly instead of
//! quietly taking a guarantee away.
//!
//! NRI cannot express several things at all (`root.path`, `root.readonly`,
//! the user, the capabilities, `noNewPrivileges`, the SELinux and AppArmor
//! labels, the masked and read-only paths): the read-only root, the root and
//! the image mounts attached from checked descriptors, and the decisions of
//! `velarx-caps-core` and `velarx-mcs-core` cannot be touched through it.
//!
//! The rules ([`Rule`]), for the merged adjustment:
//!
//! - annotations: none under `run.oci.` (crun reads its confinement from
//!   them), `io.velarx.` (the engine's own) or `org.criu.`; a removal is
//!   refused too;
//! - paths (of mounts, devices and hooks) are absolute and have no NUL
//!   byte, where the runtime, which reads them as C strings, would end
//!   them;
//! - mounts: `bind` or `tmpfs`; a bind (the type, or the option `bind` or
//!   `rbind`) has an absolute source; the destination is not `/`; none at, under or over (an
//!   ancestor of) a mount of an image, and none at or under `/proc` or
//!   `/sys` unless the container is privileged; the removal of a mount is
//!   refused under the same conditions;
//! - OCI hooks: only when the policy allows them; their paths are absolute;
//! - devices: block or character, an absolute path that is not under a
//!   mount of an image, `/proc` or `/sys` (unless privileged), and
//!   non-negative numbers (a negative one would be a wildcard in the rule
//!   of the device cgroup, which only ever allows that major and minor);
//!   the rules of the device cgroup (`linux.resources.devices`) are refused;
//! - resources: hugepage limits only where the engine has the `hugetlb`
//!   controller; files of cgroup v2 only of the controllers `cpu`, `cpuset`,
//!   `memory`, `io`, `pids` and `hugetlb`, by a plain name; no class of
//!   block I/O or RDT (velarx has no classes); a pids limit of -1 or more;
//! - the path of the cgroup: refused (the engine places the container);
//! - the score of the OOM killer: -1000 to 1000;
//! - the memory policy: only where the runtime has it;
//! - sysctls: those the engine allows the container (those of its own
//!   namespaces: `net.` with its own network namespace, `fs.mqueue.` and
//!   the IPC ones with its own IPC namespace), a key of non-empty names;
//!   removing one is allowed;
//! - net devices: only in the network namespace of the pod's own;
//! - seccomp: refused unless the policy allows it, and then a profile must
//!   remain: no policy that allows (or only logs) everything, and none
//!   with a listener, for a container that is not privileged;
//! - namespaces: refused, added, changed or removed (the pod sharing model,
//!   the id mapping of user namespaces and the network namespace of CNI are
//!   the engine's);
//! - environment, arguments, CDI devices (whose names the engine resolves
//!   with its own trust check), I/O priority, scheduler, resource limits,
//!   RDT groups, the limits of memory, CPU and pids: allowed.

use std::fmt;

use crate::field::Field;
use crate::model::{Adjustment, Edit, Mount, Resources, Seccomp, SeccompPolicy, Spec};
use crate::owners::{Merged, Owners, Updates};
use crate::path::{at_or_under, clean};

/// What the operator allows (`[nri]` of the configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// A plugin may add OCI hooks (they run on the host as root).
    pub allow_hooks: bool,
    /// A plugin may replace the seccomp profile of a container (never
    /// remove it).
    pub allow_seccomp: bool,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy {
            allow_hooks: true,
            allow_seccomp: false,
        }
    }
}

/// What the engine knows of the container that the rules depend on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// `--privileged`.
    pub privileged: bool,
    /// The container is in a network namespace of its own (not the host's,
    /// not another container's).
    pub own_net: bool,
    /// The container is in an IPC namespace of its own.
    pub own_ipc: bool,
    /// The cgroups of the engine have the `hugetlb` controller.
    pub hugetlb: bool,
    /// The runtime supports a memory policy.
    pub memory_policy: bool,
    /// Where the engine attached the mounts of the image from checked
    /// descriptors (not the root, which no mount may be at: a `/` here is
    /// ignored).
    pub image_mounts: Vec<String>,
}

/// The rule that a refusal is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    ReservedAnnotation,
    MountType,
    MountSource,
    MountDestination,
    MountOverImage,
    MountSystem,
    HooksDenied,
    HookPath,
    DeviceType,
    DevicePath,
    DevicePlacement,
    DeviceNumber,
    DeviceRules,
    Hugepages,
    UnifiedFile,
    Class,
    CgroupsPath,
    OomScoreAdj,
    PidsLimit,
    MemoryPolicy,
    Sysctl,
    NetDevices,
    SeccompDenied,
    SeccompUnconfined,
    Namespaces,
}

impl Rule {
    /// What the rule says, for the message of a refusal.
    pub fn text(self) -> &'static str {
        match self {
            Rule::ReservedAnnotation => "annotations of run.oci., io.velarx. and org.criu. cannot be adjusted",
            Rule::MountType => "only bind and tmpfs mounts can be added",
            Rule::MountSource => "a bind mount needs an absolute source with no NUL byte",
            Rule::MountDestination => "a mount needs an absolute destination other than / with no NUL byte",
            Rule::MountOverImage => "mounts of the image cannot be mounted over, under or removed",
            Rule::MountSystem => "mounts at or under /proc and /sys need a privileged container",
            Rule::HooksDenied => "OCI hooks are not allowed (nri.allow_hooks)",
            Rule::HookPath => "a hook needs an absolute path with no NUL byte",
            Rule::DeviceType => "only block and character devices can be added",
            Rule::DevicePath => "a device needs an absolute path other than / with no NUL byte",
            Rule::DevicePlacement => "a device cannot be at or under a mount of the image, /proc or /sys",
            Rule::DeviceNumber => "a device needs a major and a minor that are not negative",
            Rule::DeviceRules => "the rules of the device cgroup cannot be adjusted",
            Rule::Hugepages => "hugepage limits need the hugetlb cgroup controller",
            Rule::UnifiedFile => "cgroup files other than those of cpu, cpuset, memory, io, pids and hugetlb cannot be set",
            Rule::Class => "classes of block I/O and RDT are not supported",
            Rule::CgroupsPath => "the cgroups path cannot be adjusted",
            Rule::OomScoreAdj => "the score of the OOM killer is from -1000 to 1000",
            Rule::PidsLimit => "a pids limit is -1 (none) or more",
            Rule::MemoryPolicy => "the memory policy is not supported by the runtime",
            Rule::Sysctl => "the sysctl cannot be set in this container",
            Rule::NetDevices => "net devices need a network namespace of the container's own",
            Rule::SeccompDenied => "the seccomp policy cannot be adjusted (nri.allow_seccomp)",
            Rule::SeccompUnconfined => "a seccomp policy that allows everything or has a listener cannot replace the profile",
            Rule::Namespaces => "namespaces cannot be adjusted",
        }
    }
}

/// What the engine refuses of the plugins, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub rule: Rule,
    /// The plugins that own what is refused: one, unless the field is the
    /// hooks, which several own.
    pub plugins: Vec<String>,
    /// The key or the value that is refused, when there is one.
    pub subject: Option<String>,
}

impl fmt::Display for Refusal {
    /// `NRI plugin 10-foo: namespaces cannot be adjusted`, with the subject
    /// after it in parentheses.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let who = if self.plugins.is_empty() {
            "NRI plugins".to_string()
        } else {
            format!("NRI plugin {}", self.plugins.join(", "))
        };
        write!(f, "{who}: {}", self.rule.text())?;
        if let Some(s) = &self.subject {
            write!(f, " ({s})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Refusal {}

/// The first rule that the merged adjustment breaks.  The rules depend on
/// the adjustment and on the facts, not on the container as it was: what a
/// plugin may do is the same whatever the engine generated.
pub fn check(policy: &Policy, facts: &Facts, merged: &Merged) -> Result<(), Refusal> {
    let adj = merged.adjustment();
    let owners = merged.owners();
    Checker {
        policy,
        facts,
        owners: &owners,
    }
    .adjustment(&adj)
}

/// The first rule that the updates of other containers break: the rules
/// of the resources, which are the only thing an update changes.  The
/// engine amends a running container with them, so a plugin must not be
/// able to set there what it may not set at the creation of one.
pub fn check_update(facts: &Facts, updates: &Updates) -> Result<(), Refusal> {
    let owners = updates.owners();
    for u in updates.updates() {
        let none = Owners::default();
        Checker {
            policy: &Policy::default(),
            facts,
            owners: owners.get(&u.container).unwrap_or(&none),
        }
        .resources(&u.resources)?;
    }
    Ok(())
}

struct Checker<'a> {
    policy: &'a Policy,
    facts: &'a Facts,
    owners: &'a Owners,
}

type Verdict = Result<(), Refusal>;

impl Checker<'_> {
    fn refuse(
        &self,
        rule: Rule,
        field: Field,
        key: Option<&str>,
        subject: Option<&str>,
    ) -> Verdict {
        let plugins = match field {
            Field::OciHooks => self
                .owners
                .simple
                .get(&field.number())
                .map(|s| s.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
            _ => self
                .owners
                .of(field, key)
                .map(|p| vec![p.to_string()])
                .unwrap_or_default(),
        };
        Err(Refusal {
            rule,
            plugins,
            subject: subject.map(str::to_string),
        })
    }

    fn adjustment(&self, a: &Adjustment) -> Verdict {
        self.annotations(a)?;
        self.mounts(a)?;
        self.hooks(a)?;
        self.devices(a)?;
        self.resources(&a.resources)?;
        if !a.cgroups_path.is_empty() {
            return self.refuse(
                Rule::CgroupsPath,
                Field::CgroupsPath,
                None,
                Some(&a.cgroups_path),
            );
        }
        if let Some(n) = a.oom_score_adj {
            if !(-1000..=1000).contains(&n) {
                return self.refuse(
                    Rule::OomScoreAdj,
                    Field::OomScoreAdj,
                    None,
                    Some(&n.to_string()),
                );
            }
        }
        if a.memory_policy.is_some() && !self.facts.memory_policy {
            return self.refuse(Rule::MemoryPolicy, Field::MemoryPolicy, None, None);
        }
        self.sysctl(a)?;
        if !a.net_devices.is_empty() && !self.facts.own_net {
            let host = match &a.net_devices[0] {
                Edit::Set(d) => &d.host,
                Edit::Remove(h) => h,
            };
            return self.refuse(
                Rule::NetDevices,
                Field::LinuxNetDevices,
                Some(host),
                Some(host),
            );
        }
        self.seccomp(a)?;
        if let Some(e) = a.namespaces.first() {
            let kind = match e {
                Edit::Set(n) => &n.kind,
                Edit::Remove(k) => k,
            };
            return self.refuse(Rule::Namespaces, Field::Namespace, Some(kind), Some(kind));
        }
        Ok(())
    }

    fn annotations(&self, a: &Adjustment) -> Verdict {
        for e in &a.annotations {
            let key = match e {
                Edit::Set(kv) => &kv.key,
                Edit::Remove(k) => k,
            };
            if ["run.oci.", "io.velarx.", "org.criu."]
                .iter()
                .any(|p| key.starts_with(p))
            {
                return self.refuse(
                    Rule::ReservedAnnotation,
                    Field::Annotations,
                    Some(key),
                    Some(key),
                );
            }
        }
        Ok(())
    }

    /// The clean places of the mounts of the image.
    fn image_mounts(&self) -> impl Iterator<Item = String> + '_ {
        self.facts
            .image_mounts
            .iter()
            .map(|t| clean(t))
            .filter(|t| t != "/")
    }

    /// Whether a mount at `dest` is over, at or under a mount of the image.
    fn over_image(&self, dest: &str) -> bool {
        self.image_mounts()
            .any(|t| at_or_under(dest, &t) || at_or_under(&t, dest))
    }

    /// Whether `dest` is at or under a mount of the image (what a removal
    /// or a device node is checked against).
    fn in_image(&self, dest: &str) -> bool {
        self.image_mounts().any(|t| at_or_under(dest, &t))
    }

    fn in_system(&self, dest: &str) -> bool {
        !self.facts.privileged && (at_or_under(dest, "/proc") || at_or_under(dest, "/sys"))
    }

    fn mounts(&self, a: &Adjustment) -> Verdict {
        for e in &a.mounts {
            match e {
                Edit::Set(m) => self.mount(m)?,
                Edit::Remove(dest) => {
                    let d = clean(dest);
                    if self.in_image(&d) {
                        return self.refuse(
                            Rule::MountOverImage,
                            Field::Mounts,
                            Some(dest),
                            Some(dest),
                        );
                    }
                    if self.in_system(&d) {
                        return self.refuse(
                            Rule::MountSystem,
                            Field::Mounts,
                            Some(dest),
                            Some(dest),
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn mount(&self, m: &Mount) -> Verdict {
        let key = Some(m.destination.as_str());
        let field = Field::Mounts;
        if m.kind != "bind" && m.kind != "tmpfs" {
            return self.refuse(Rule::MountType, field, key, Some(&m.kind));
        }
        if is_bind(m) && !path_ok(&m.source) {
            return self.refuse(Rule::MountSource, field, key, Some(&m.source));
        }
        if !path_ok(&m.destination) || clean(&m.destination) == "/" {
            return self.refuse(Rule::MountDestination, field, key, key);
        }
        let dest = clean(&m.destination);
        if self.over_image(&dest) {
            return self.refuse(Rule::MountOverImage, field, key, key);
        }
        if self.in_system(&dest) {
            return self.refuse(Rule::MountSystem, field, key, key);
        }
        Ok(())
    }

    fn hooks(&self, a: &Adjustment) -> Verdict {
        if a.hooks.is_empty() {
            return Ok(());
        }
        if !self.policy.allow_hooks {
            return self.refuse(Rule::HooksDenied, Field::OciHooks, None, None);
        }
        for h in a.hooks.lists().into_iter().flatten() {
            if !path_ok(&h.path) {
                return self.refuse(Rule::HookPath, Field::OciHooks, None, Some(&h.path));
            }
        }
        Ok(())
    }

    fn devices(&self, a: &Adjustment) -> Verdict {
        for e in &a.devices {
            let Edit::Set(d) = e else { continue };
            let key = Some(d.path.as_str());
            let field = Field::Devices;
            if !["c", "b", "u"].contains(&d.kind.as_str()) {
                return self.refuse(Rule::DeviceType, field, key, Some(&d.kind));
            }
            if !path_ok(&d.path) || clean(&d.path) == "/" {
                return self.refuse(Rule::DevicePath, field, key, key);
            }
            if d.major < 0 || d.minor < 0 {
                return self.refuse(Rule::DeviceNumber, field, key, key);
            }
            let p = clean(&d.path);
            if self.in_image(&p) || self.in_system(&p) {
                return self.refuse(Rule::DevicePlacement, field, key, key);
            }
        }
        Ok(())
    }

    fn resources(&self, r: &Resources) -> Verdict {
        if !r.devices.is_empty() {
            return self.refuse(Rule::DeviceRules, Field::Devices, None, None);
        }
        if !r.hugepage_limits.is_empty() && !self.facts.hugetlb {
            let size = &r.hugepage_limits[0].page_size;
            return self.refuse(
                Rule::Hugepages,
                Field::HugepageLimits,
                Some(size),
                Some(size),
            );
        }
        for file in r.unified.keys() {
            if !unified_file_ok(file) {
                return self.refuse(
                    Rule::UnifiedFile,
                    Field::CgroupsUnified,
                    Some(file),
                    Some(file),
                );
            }
        }
        if r.blockio_class.as_deref().is_some_and(|c| !c.is_empty()) {
            return self.refuse(
                Rule::Class,
                Field::BlockioClass,
                None,
                r.blockio_class.as_deref(),
            );
        }
        if r.rdt_class.as_deref().is_some_and(|c| !c.is_empty()) {
            return self.refuse(Rule::Class, Field::RdtClass, None, r.rdt_class.as_deref());
        }
        if let Some(n) = r.pids {
            if n < -1 {
                return self.refuse(
                    Rule::PidsLimit,
                    Field::PidsLimit,
                    None,
                    Some(&n.to_string()),
                );
            }
        }
        Ok(())
    }

    fn sysctl(&self, a: &Adjustment) -> Verdict {
        for e in &a.sysctl {
            let Edit::Set(kv) = e else { continue };
            if !sysctl_ok(&kv.key, self.facts) {
                return self.refuse(Rule::Sysctl, Field::Sysctl, Some(&kv.key), Some(&kv.key));
            }
        }
        Ok(())
    }

    fn seccomp(&self, a: &Adjustment) -> Verdict {
        let Some(p) = &a.seccomp_policy else {
            return Ok(());
        };
        if !self.policy.allow_seccomp {
            return self.refuse(Rule::SeccompDenied, Field::SeccompPolicy, None, None);
        }
        if !self.facts.privileged && allows_everything(p) {
            return self.refuse(Rule::SeccompUnconfined, Field::SeccompPolicy, None, None);
        }
        Ok(())
    }
}

/// An absolute path with no NUL byte: the runtime reads the paths of
/// config.json as C strings, so `/proc\0` would be `/proc` to it and not
/// to the checks here.
fn path_ok(path: &str) -> bool {
    path.starts_with('/') && !path.contains('\0')
}

/// A bind mount: of the type `bind`, or of another type with the option
/// `bind` or `rbind`, which the runtime mounts as a bind of its source.
fn is_bind(m: &Mount) -> bool {
    m.kind == "bind" || m.options.iter().any(|o| o == "bind" || o == "rbind")
}

/// The cgroup v2 files a plugin may write: `cpu.max`, `memory.high`, ...,
/// of the six controllers, by a plain name (no `/`, no `..`).
fn unified_file_ok(file: &str) -> bool {
    ["cpu.", "cpuset.", "memory.", "io.", "pids.", "hugetlb."]
        .iter()
        .any(|p| file.starts_with(p))
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !file.contains("..")
}

/// The sysctls of the namespaces the container owns.
fn sysctl_ok(key: &str, facts: &Facts) -> bool {
    const IPC: [&str; 8] = [
        "kernel.msgmax",
        "kernel.msgmnb",
        "kernel.msgmni",
        "kernel.sem",
        "kernel.shmall",
        "kernel.shmmax",
        "kernel.shmmni",
        "kernel.shm_rmid_forced",
    ];
    // (a key of names separated by `.` or `/`: no empty name, so no `..`,
    // and no NUL byte, where the runtime would end the key)
    if key.contains('\0') || key.split(['.', '/']).any(str::is_empty) {
        return false;
    }
    let key = key.replace('/', ".");
    if key.starts_with("net.") {
        facts.own_net
    } else if key.starts_with("fs.mqueue.") || IPC.contains(&key.as_str()) {
        facts.own_ipc
    } else {
        false
    }
}

/// A policy with no filter in effect: no default action, or one that
/// allows (or only logs) and no rule that does anything else; or a policy
/// with a listener, a process on the host that decides the system calls
/// it is notified of.
fn allows_everything(p: &SeccompPolicy) -> bool {
    let allows = |action: &str| action == "SCMP_ACT_ALLOW" || action == "SCMP_ACT_LOG";
    !p.listener_path.is_empty()
        || p.default_action.is_empty()
        || (allows(&p.default_action) && p.syscalls.iter().all(|s| allows(&s.action)))
}

/// An invariant of a container that an adjustment broke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation(pub &'static str);

/// Whether `after`, the container that [`crate::apply`] made of `before`
/// after a [`check`] that passed, keeps what the policy is for.  It is the
/// check written as a function of the two containers, so that the engine
/// can run it on the result (and the tests and the fuzz targets run it on
/// every result):
///
/// - the namespaces and the cgroups path are those of `before`;
/// - no mount of `after` that `before` did not have is at `/`, over, at or
///   under a mount of the image, or at or under `/proc` or `/sys` of a
///   container that is not privileged; no mount of `before` that is one of
///   those went;
/// - the rules of the device cgroup of `before` come first and the ones that
///   follow allow one device node, never a wildcard;
/// - a container that is not privileged and had a seccomp filter has one,
///   and a plugin's policy is only there if the policy allows it and it does
///   not allow everything;
/// - the annotations under `run.oci.`, `io.velarx.` and `org.criu.` are those
///   of `before`;
/// - the cgroup files that were set or changed are of the allowed controllers;
/// - no hooks were added unless the policy allows them;
/// - the net devices are those of `before` unless the container has a network
///   namespace of its own.
pub fn kept(policy: &Policy, facts: &Facts, before: &Spec, after: &Spec) -> Result<(), Violation> {
    if before.namespaces != after.namespaces {
        return Err(Violation("the namespaces changed"));
    }
    if before.cgroups_path != after.cgroups_path {
        return Err(Violation("the cgroups path changed"));
    }
    let c = Checker {
        policy,
        facts,
        owners: &Owners::default(),
    };
    for m in &after.mounts {
        if before.mounts.contains(m) {
            continue;
        }
        let d = clean(&m.destination);
        if !path_ok(&m.destination) || d == "/" || c.over_image(&d) || c.in_system(&d) {
            return Err(Violation("a mount is where none may be"));
        }
    }
    for m in &before.mounts {
        let d = clean(&m.destination);
        if !after.mounts.contains(m) && (c.in_image(&d) || c.in_system(&d)) {
            return Err(Violation("a mount that none may remove went"));
        }
    }
    let (b, a) = (&before.resources.devices, &after.resources.devices);
    if a.len() < b.len() || a[..b.len()] != b[..] {
        return Err(Violation("the rules of the device cgroup changed"));
    }
    if a[b.len()..]
        .iter()
        .any(|r| !r.allow || r.major.is_none() || r.minor.is_none() || r.kind == "a")
    {
        return Err(Violation("a rule of the device cgroup is a wildcard"));
    }
    if !facts.privileged && before.seccomp != Seccomp::None && after.seccomp == Seccomp::None {
        return Err(Violation("the seccomp filter is gone"));
    }
    if let (Seccomp::Policy(p), true) = (&after.seccomp, after.seccomp != before.seccomp) {
        if !policy.allow_seccomp || (!facts.privileged && allows_everything(p)) {
            return Err(Violation("a seccomp policy that may not be there"));
        }
    }
    for (k, v) in &after.annotations {
        let reserved = ["run.oci.", "io.velarx.", "org.criu."]
            .iter()
            .any(|p| k.starts_with(p));
        if reserved && before.annotations.get(k) != Some(v) {
            return Err(Violation("a reserved annotation was set"));
        }
    }
    for k in before.annotations.keys() {
        let reserved = ["run.oci.", "io.velarx.", "org.criu."]
            .iter()
            .any(|p| k.starts_with(p));
        if reserved && !after.annotations.contains_key(k) {
            return Err(Violation("a reserved annotation was removed"));
        }
    }
    for (k, v) in &after.resources.unified {
        if before.resources.unified.get(k) != Some(v) && !unified_file_ok(k) {
            return Err(Violation("a cgroup file that may not be set was set"));
        }
    }
    if !policy.allow_hooks && before.hooks != after.hooks {
        return Err(Violation("hooks were added"));
    }
    if !facts.own_net && before.net_devices != after.net_devices {
        return Err(Violation(
            "net devices changed in a namespace not the container's",
        ));
    }
    Ok(())
}
