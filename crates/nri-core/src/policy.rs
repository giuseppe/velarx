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
//!   them; those of mounts and devices (also the removal of a mount)
//!   have no `.` or `..` component either: the runtime follows the links
//!   of the container before it applies a `..`, so the text of such a path
//!   does not say where it leads;
//! - the paths of mounts and devices are checked where they say and where
//!   the symbolic links of the image lead them ([`Facts::resolved`]: the
//!   engine looks them up in the image, as the runtime will follow them),
//!   so a link of an adversarial image cannot take a mount over a mount of
//!   the image, into `/proc` or `/sys`, or to `/`.  Text is compared here;
//!   hooks are paths of the host, which the image does not hold;
//! - mounts: `bind` or `tmpfs`; a bind (the type, or the option `bind` or
//!   `rbind`) has an absolute source; the destination is not `/`; none at, under or over (an
//!   ancestor of) a mount of an image, and none at or under `/proc` or
//!   `/sys` unless the container is privileged; the removal of a mount is
//!   refused under the same conditions;
//! - nothing is mounted or made as a device node under another mount of
//!   the container that can hold links ([`holds_links`]: a bind mount, a
//!   volume, not a fresh `tmpfs` or the standard `/proc`, `/dev`, `/sys`
//!   ones), whether the mount is the container's own
//!   ([`Facts::link_holders`]) or one the adjustment adds, nor at or under
//!   a link the runtime makes in `/dev` (`/dev/fd`, `/dev/stdout`, ...):
//!   the runtime follows a link inside a mount, which the engine cannot
//!   look up;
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
//!   the limits of memory, CPU and pids: allowed;
//! - the RDT group: its `closID` is a plain name (not empty, not `.` or
//!   `..`, no `/`, no NUL byte), as it is a directory of resctrl, and none
//!   of the files of resctrl; and a group that gets schemata (also those
//!   of a CDI device, `l3CacheSchema` and `memBwSchema`) is not one of the
//!   names the engine found in resctrl ([`Facts::resctrl_groups`]), so
//!   that no plugin writes the schemata of the root group or of the
//!   group of another container;
//! - the supplementary groups of the process, which NRI cannot express
//!   and a CDI device can add, are not added to by the result;
//! - the CDI devices a plugin names are resolved by the engine first, and
//!   what they add (mounts, devices, hooks, an RDT group) is held to the
//!   rules above by [`kept`], like what the plugin adds itself.

use std::collections::BTreeMap;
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
    /// Where the symbolic links of the image lead a path of a mount or of
    /// a device, as the engine looked them up (the key is the clean path as
    /// the plugin or the mount wrote it): the runtime follows them, so a
    /// path is checked at the place it says and at the place it leads to.
    /// A path that is not here leads where it says.
    pub resolved: BTreeMap<String, String>,
    /// Where the mounts of the container itself are that can hold symbolic
    /// links (see [`holds_links`]): the runtime follows a link of a bind
    /// mount, so nothing is mounted under one.
    pub link_holders: Vec<String>,
    /// The names in the resctrl file system of the host (its groups and
    /// its own files), which the engine read: a group of a container is
    /// never one of them when schemata are written to it.
    pub resctrl_groups: Vec<String>,
}

impl Facts {
    /// The clean path and, when the image's links lead it elsewhere, the
    /// place it leads to.
    fn places(&self, path: &str) -> Vec<String> {
        let path = clean(path);
        let led = self.resolved.get(&path).cloned();
        std::iter::once(path).chain(led).collect()
    }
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
    MountUnderMount,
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
    RdtClosId,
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
            Rule::MountDestination => "a mount needs an absolute destination other than / with no NUL byte and no . or .. in it",
            Rule::MountOverImage => "mounts of the image cannot be mounted over, under or removed",
            Rule::MountSystem => "mounts at or under /proc and /sys need a privileged container",
            Rule::MountUnderMount => "a mount or a device cannot be under another mount, whose links the runtime would follow, or under a link of /dev",
            Rule::HooksDenied => "OCI hooks are not allowed (nri.allow_hooks)",
            Rule::HookPath => "a hook needs an absolute path with no NUL byte",
            Rule::DeviceType => "only block and character devices can be added",
            Rule::DevicePath => "a device needs an absolute path other than / with no NUL byte and no . or .. in it",
            Rule::DevicePlacement => "a device cannot be at or under a mount of the image, /proc or /sys",
            Rule::DeviceNumber => "a device needs a major and a minor that are not negative",
            Rule::DeviceRules => "the rules of the device cgroup cannot be adjusted",
            Rule::Hugepages => "hugepage limits need the hugetlb cgroup controller",
            Rule::UnifiedFile => "cgroup files other than those of cpu, cpuset, memory, io, pids and hugetlb cannot be set",
            Rule::Class => "classes of block I/O and RDT are not supported",
            Rule::RdtClosId => "an RDT group is a plain name: not empty, not . or .., no / and no NUL byte, not a file of resctrl, and no group that exists when schemata are written",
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
        self.rdt(a)?;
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

    /// The places of the mounts of the image, as written and as the
    /// links of the image lead them.
    fn image_mounts(&self) -> impl Iterator<Item = String> + '_ {
        self.facts
            .image_mounts
            .iter()
            .flat_map(|t| self.facts.places(t))
            .filter(|t| t != "/")
    }

    /// Whether a mount at `dest` is over, at or under a mount of the image,
    /// at the place it says or at the one it leads to.
    fn over_image(&self, dest: &str) -> bool {
        let dests = self.facts.places(dest);
        self.image_mounts().any(|t| {
            dests
                .iter()
                .any(|d| at_or_under(d, &t) || at_or_under(&t, d))
        })
    }

    /// Whether `dest` is at or under a mount of the image (what a removal
    /// or a device node is checked against).
    fn in_image(&self, dest: &str) -> bool {
        let dests = self.facts.places(dest);
        self.image_mounts()
            .any(|t| dests.iter().any(|d| at_or_under(d, &t)))
    }

    /// Whether `dest` is the root, or leads to it.
    fn is_root(&self, dest: &str) -> bool {
        self.facts.places(dest).iter().any(|d| d == "/")
    }

    fn in_system(&self, dest: &str) -> bool {
        !self.facts.privileged
            && self
                .facts
                .places(dest)
                .iter()
                .any(|d| at_or_under(d, "/proc") || at_or_under(d, "/sys"))
    }

    /// The places of the mounts of the container that can hold links: its
    /// own, and those the adjustment adds.
    fn holders(&self, a: &Adjustment) -> Vec<String> {
        let added = a.mounts.iter().filter_map(|e| match e {
            Edit::Set(m) if holds_links(m) => Some(m.destination.clone()),
            _ => None,
        });
        self.facts
            .link_holders
            .iter()
            .cloned()
            .chain(added)
            .collect()
    }

    /// Whether `dest` is under a place of `holders` (not at it), or at or
    /// under a link the runtime makes in /dev, as the engine says it is
    /// here or where the links of the image lead it.
    fn under_link(&self, dest: &str, holders: &[String]) -> bool {
        let dests = self.facts.places(dest);
        dests
            .iter()
            .any(|d| RUNTIME_LINKS.iter().any(|l| at_or_under(d, l)))
            || holders
                .iter()
                .flat_map(|h| self.facts.places(h))
                .any(|h| dests.iter().any(|d| *d != h && at_or_under(d, &h)))
    }

    fn mounts(&self, a: &Adjustment) -> Verdict {
        let holders = self.holders(a);
        for e in &a.mounts {
            match e {
                Edit::Set(m) => self.mount(m, &holders)?,
                Edit::Remove(dest) => {
                    if !dest_ok(dest) {
                        return self.refuse(
                            Rule::MountDestination,
                            Field::Mounts,
                            Some(dest),
                            Some(dest),
                        );
                    }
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

    fn mount(&self, m: &Mount, holders: &[String]) -> Verdict {
        let key = Some(m.destination.as_str());
        let field = Field::Mounts;
        if m.kind != "bind" && m.kind != "tmpfs" {
            return self.refuse(Rule::MountType, field, key, Some(&m.kind));
        }
        if is_bind(m) && !path_ok(&m.source) {
            return self.refuse(Rule::MountSource, field, key, Some(&m.source));
        }
        if !dest_ok(&m.destination) || self.is_root(&m.destination) {
            return self.refuse(Rule::MountDestination, field, key, key);
        }
        let dest = clean(&m.destination);
        if self.over_image(&dest) {
            return self.refuse(Rule::MountOverImage, field, key, key);
        }
        if self.in_system(&dest) {
            return self.refuse(Rule::MountSystem, field, key, key);
        }
        if self.under_link(&dest, holders) {
            return self.refuse(Rule::MountUnderMount, field, key, key);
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

    fn rdt(&self, a: &Adjustment) -> Verdict {
        let Some(r) = &a.rdt else { return Ok(()) };
        match r.clos_id.as_deref() {
            Some(id) if !group_name(id) => {
                self.refuse(Rule::RdtClosId, Field::RdtClosID, None, Some(id))
            }
            Some(id)
                if r.schemata.is_some() && self.facts.resctrl_groups.iter().any(|g| g == id) =>
            {
                self.refuse(Rule::RdtClosId, Field::RdtClosID, None, Some(id))
            }
            _ => Ok(()),
        }
    }

    fn devices(&self, a: &Adjustment) -> Verdict {
        let holders = self.holders(a);
        for e in &a.devices {
            let Edit::Set(d) = e else {
                if let Edit::Remove(path) = e {
                    if !dest_ok(path) {
                        return self.refuse(
                            Rule::DevicePath,
                            Field::Devices,
                            Some(path),
                            Some(path),
                        );
                    }
                }
                continue;
            };
            let key = Some(d.path.as_str());
            let field = Field::Devices;
            if !["c", "b", "u"].contains(&d.kind.as_str()) {
                return self.refuse(Rule::DeviceType, field, key, Some(&d.kind));
            }
            if !dest_ok(&d.path) || self.is_root(&d.path) {
                return self.refuse(Rule::DevicePath, field, key, key);
            }
            if d.major < 0 || d.minor < 0 {
                return self.refuse(Rule::DeviceNumber, field, key, key);
            }
            let p = clean(&d.path);
            if self.in_image(&p) || self.in_system(&p) {
                return self.refuse(Rule::DevicePlacement, field, key, key);
            }
            if self.under_link(&p, &holders) {
                return self.refuse(Rule::MountUnderMount, field, key, key);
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

/// A path of a mount or a device in the container: absolute, no NUL byte
/// and no `.` or `..` component.  The runtime follows the links of the
/// container's file system before it applies a `..`, so the text of such a
/// path does not say where it leads (`/l/../x` is not `/x` when `/l` is a
/// link), and the checks here compare text.
fn dest_ok(path: &str) -> bool {
    path_ok(path) && !path.split('/').any(|c| c == "." || c == "..")
}

/// The links the runtime makes in `/dev` (to `/proc` and to the terminal):
/// nothing is mounted at or under them.
const RUNTIME_LINKS: [&str; 6] = [
    "/dev/fd",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/ptmx",
    "/dev/core",
];

/// Whether a mount of the container can hold a symbolic link that the
/// runtime follows when it mounts under it: a bind mount (a directory of
/// the host or a volume), or any type but the fresh file systems of the
/// runtime (`tmpfs`, `proc`, `sysfs`, `devpts`, `mqueue`, `cgroup`), and
/// not `/proc`, `/dev`, `/sys` and what the runtime makes of them.
pub fn holds_links(m: &Mount) -> bool {
    const FRESH: [&str; 7] = [
        "tmpfs", "proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2",
    ];
    const STANDARD: [&str; 7] = [
        "/proc",
        "/sys",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/dev/mqueue",
        "/sys/fs/cgroup",
    ];
    (is_bind(m) || !FRESH.contains(&m.kind.as_str()))
        && !STANDARD.contains(&clean(&m.destination).as_str())
}

/// The names resctrl has in its root that are not groups of a container.
const RESCTRL_NAMES: [&str; 10] = [
    "info",
    "mon_groups",
    "mon_data",
    "tasks",
    "cpus",
    "cpus_list",
    "schemata",
    "size",
    "mode",
    "id",
];

/// The name of an RDT group: a plain name that is none of the files of
/// resctrl.
fn group_name(name: &str) -> bool {
    plain_name(name) && !RESCTRL_NAMES.contains(&name)
}

/// A name of one file in a directory (the RDT group is a directory of
/// resctrl): not empty, not `.` or `..`, no `/` and no NUL byte.
fn plain_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['/', '\0'])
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
/// - every device, hook and RDT group of `after` that `before` did not have
///   obeys the rules of [`check`] (a device is not at the root, under a
///   mount of the image, `/proc` or `/sys`; a hook has an absolute path; the
///   RDT group is a plain name), and so does every mount (a bind or a
///   tmpfs, of an absolute source); the engine runs it on the container
///   that the plugins' answers and the CDI devices they name made, so what
///   a CDI specification adds is held to the rules of what a plugin adds;
/// - no mount of `after` that `before` did not have is at `/`, over, at or
///   under a mount of the image, or at or under `/proc` or `/sys` of a
///   container that is not privileged; no mount of `before` that is one of
///   those went;
/// - the rules of the device cgroup of `before` come first and the ones that
///   follow allow one device node, never a wildcard;
/// - a container that is not privileged and had a seccomp filter has one,
///   and a plugin's policy is only there if the policy allows it and it does
///   not allow everything;
/// - no mount or device that `before` did not have is under another mount
///   that can hold links ([`holds_links`]) or at or under a link of `/dev`
///   (`/dev/fd`, ...): the runtime follows a link of a mount or of its
///   own, so the place the text says is not where the mount goes;
/// - the supplementary groups of the process (which NRI cannot express, and
///   a CDI device can add) are those of `before`;
/// - an RDT group that changed has a plain name, and one that gets schemata
///   is not one that exists (`Facts::resctrl_groups`, the files of resctrl);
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
    let holders: Vec<String> = after
        .mounts
        .iter()
        .filter(|m| holds_links(m))
        .map(|m| m.destination.clone())
        .collect();
    for m in &after.mounts {
        if before.mounts.contains(m) {
            continue;
        }
        let d = clean(&m.destination);
        if !dest_ok(&m.destination) || c.is_root(&d) || c.over_image(&d) || c.in_system(&d) {
            return Err(Violation("a mount is where none may be"));
        }
        if c.under_link(&d, &holders) {
            return Err(Violation("a mount is under a mount that holds links"));
        }
        if (m.kind != "bind" && m.kind != "tmpfs") || (is_bind(m) && !path_ok(&m.source)) {
            return Err(Violation("a mount is not a bind or a tmpfs of a path"));
        }
    }
    for d in after.devices.iter().filter(|d| !before.devices.contains(d)) {
        let p = clean(&d.path);
        if !["c", "b", "u"].contains(&d.kind.as_str())
            || !dest_ok(&d.path)
            || c.is_root(&p)
            || d.major < 0
            || d.minor < 0
            || c.in_image(&p)
            || c.in_system(&p)
        {
            return Err(Violation("a device is where none may be, or not one"));
        }
        if c.under_link(&p, &holders) {
            return Err(Violation("a device is under a mount that holds links"));
        }
    }
    let (b, a) = (before.hooks.lists(), after.hooks.lists());
    for (b, a) in b.into_iter().zip(a) {
        if a.iter().any(|h| !b.contains(h) && !path_ok(&h.path)) {
            return Err(Violation("a hook has no absolute path"));
        }
    }
    if after.rdt != before.rdt {
        if let Some(r) = &after.rdt {
            let id = r.clos_id.as_deref();
            let was = before.rdt.as_ref().and_then(|b| b.clos_id.as_deref());
            if id != was && id.is_some_and(|id| !group_name(id)) {
                return Err(Violation("an RDT group is not a plain name"));
            }
            let writes =
                r.schemata.is_some() || r.l3_cache_schema.is_some() || r.mem_bw_schema.is_some();
            if writes
                && id.is_some_and(|id| {
                    !group_name(id) || facts.resctrl_groups.iter().any(|g| g == id)
                })
            {
                return Err(Violation("schemata are written to a group that is not new"));
            }
        }
    }
    if after
        .additional_gids
        .iter()
        .any(|g| !before.additional_gids.contains(g))
    {
        return Err(Violation("supplementary groups were added"));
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
