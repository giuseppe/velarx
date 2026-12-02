// SPDX-License-Identifier: Apache-2.0
//! What the engine lets a plugin change.  Plugins are trusted code of the
//! node, like OCI hooks: these rules are not a sandbox against a malicious
//! plugin.  Their purpose is that what velarx states of a container still
//! holds after any plugin, and that a plugin bug fails loudly instead of
//! quietly taking a guarantee away.  What they do not do: a bind mount may
//! have any path of the host as its source, a device node any major and
//! minor (and the device cgroup allows exactly that one), and hooks (on by
//! default, `nri.allow_hooks`) run on the host as root, so a plugin that is
//! malicious, and not only buggy, can reach the host through them; the rules
//! keep a plugin from widening the places and the namespaces of the
//! container that velarx itself guarantees, and nothing else.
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
//!   have no `.` or `..` component either, and no component of them is a
//!   symbolic link of the image (or of the directory of a container made of
//!   one) as the engine looks them up ([`Facts::linked`], [`Rule::LinkInPath`]):
//!   the runtime follows the links of the container's file system as it
//!   makes a mount or a node, and in the order it makes them, so the text of
//!   such a path does not say where it leads, and the rules here judge text.
//!   Nothing models where a link leads for a path of a plugin: a path whose
//!   text is not where it goes is refused.  The mounts of the container
//!   itself (a volume, a mount of an image, a bind of a file, `/proc`,
//!   `/sys`, the device nodes) are the engine's, at paths of the operator or
//!   the kubelet that may have a link in them (`/var/run/secrets/x` where
//!   `/var/run` is a link to `/run`): their places are looked up by following
//!   the links of the image ([`Facts::own_places`]) and the rules judge
//!   what is over, at or under them there.  What cannot be placed (a loop, a
//!   name that cannot be read, a `..`) closes the mounts and devices of the
//!   adjustment ([`Facts::own_linked`]), and a mount under a volume or a
//!   bind that can hold links is where that content leads, so no mount that
//!   can hold links is added ([`Facts::own_nested`]);
//!   hooks are paths of the host, which the image does not hold;
//! - mounts: `bind` or `tmpfs`; a bind (the type, or the option `bind` or
//!   `rbind`) has an absolute source (any path of the host: the rules do not
//!   look at it); the destination is not `/`; none at, under or over (an
//!   ancestor of) a mount of an image, and none at or under `/proc` or
//!   `/sys` unless the container is privileged; the removal of a mount is
//!   refused under the same conditions, and when a mount or a device of the
//!   container is under it (what is under it would be made in the directory
//!   of the image: [`kept`]);
//! - nothing is mounted or made as a device node under another mount of
//!   the container that can hold links ([`holds_links`]: a bind mount
//!   wherever it is, also one at `/dev`, `/dev/pts`, `/proc`; a volume;
//!   whatever is at `/dev/shm`; not a fresh `tmpfs`, `proc`, `sysfs`,
//!   `devpts` or `mqueue`), whether the mount is the container's own
//!   ([`Facts::link_holders`]) or one the adjustment adds, nor at or under
//!   a link the runtime makes in `/dev` (`/dev/fd`, `/dev/stdout`, ...):
//!   the runtime follows a link inside a mount, which the engine cannot
//!   look up.  And no mount or device node the container has already
//!   ([`Facts::placed`]) is under a mount the adjustment adds that can hold
//!   links: the runtime makes the shallower mount first;
//! - an adjustment has at most [`MAX_PLACED`] mounts and devices together,
//!   and every rule that looks at them is linear in their number;
//! - OCI hooks: only when the policy allows them; their paths are absolute;
//! - devices: block or character, an absolute path that is not under a
//!   mount of an image, `/proc` or `/sys` (unless privileged), and
//!   non-negative numbers (a negative one would be a wildcard in the rule
//!   of the device cgroup, which only ever allows that major and minor; any
//!   major and minor is accepted, the rules do not know which devices the
//!   host has);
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
//!   names the engine found in resctrl ([`Facts::resctrl_groups`]; none
//!   is written when it could not read them, [`Facts::resctrl_unknown`]),
//!   so that no plugin writes the schemata of the root group or of the
//!   group of another container; a name is at most [`MAX_GROUP_NAME`] bytes
//!   because the engine names a new group that gets schemata for its
//!   container (two containers created at once cannot share it);
//! - the supplementary groups of the process, which NRI cannot express
//!   and a CDI device can add, are not added to by the result;
//! - the CDI devices a plugin names are resolved by the engine first, and
//!   what they add (mounts, devices, hooks, an RDT group) is held to the
//!   rules above by [`kept`], like what the plugin adds itself.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use crate::field::Field;
use crate::model::{Adjustment, Device, Edit, Mount, Rdt, Resources, Seccomp, SeccompPolicy, Spec};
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
    /// The clean paths of mounts and devices (those the adjustment and the
    /// CDI devices add or remove) that have a symbolic link of the image, or
    /// of the directory of the container, among their components, as the
    /// engine looked them up, each with the path of the first link: the
    /// runtime follows a link as it makes a mount or a node, so the text of
    /// the path is not where it goes and the path is refused.
    pub linked: BTreeMap<String, String>,
    /// Where the mounts of the container itself (a volume, a mount of an
    /// image, a bind of a file, `/proc`, `/sys`) that have a link of the
    /// image among the names of their destination really are: the clean
    /// destination and the clean path the runtime reaches by following the
    /// links, which the engine looked up (see [`Facts::place`]).  The places
    /// the rules compare are these.
    pub own_places: BTreeMap<String, String>,
    /// The destination of the first mount of the container itself that is
    /// somewhere the engine could not find out (a link that loops, a name it
    /// cannot read, a destination the rules cannot read), with why: the text
    /// of no other path is judged against it and no mount or device is added
    /// or removed.
    pub own_linked: Option<String>,
    /// A mount of the container itself that is under another one (a volume,
    /// a bind) that can hold links, with that one: what the runtime follows
    /// there is in the content of the volume, which the engine cannot look
    /// at, so where the mount goes is not known and no mount of the
    /// adjustment is one that can hold links.
    pub own_nested: Option<String>,
    /// Where the mounts of the container itself are that can hold symbolic
    /// links (see [`holds_links`]): the runtime follows a link of a bind
    /// mount, so nothing is mounted under one.
    pub link_holders: Vec<String>,
    /// Where the mounts and the device nodes of the container itself are
    /// (before the adjustment): none is under a mount of the adjustment that
    /// can hold links, which the runtime would make first.
    pub placed: Vec<String>,
    /// The names in the resctrl file system of the host (its groups and
    /// its own files), which the engine read: a group of a container is
    /// never one of them when schemata are written to it.
    pub resctrl_groups: Vec<String>,
    /// The engine found resctrl mounted but could not read its names: no
    /// schemata are written to a group that is named.
    pub resctrl_unknown: bool,
}

impl Facts {
    /// The place the runtime makes a mount of the container itself at, for
    /// its destination `dest`: where its links lead ([`Facts::own_places`]),
    /// or the clean path.  For the mounts of the container itself only: a
    /// path a plugin names is never one with a link in it.
    pub fn place(&self, dest: &str) -> String {
        let d = clean(dest);
        self.own_places.get(&d).cloned().unwrap_or(d)
    }

    /// The path of the first link among the components of `path`, if the
    /// engine found one.
    fn link_in(&self, path: &str) -> Option<&str> {
        self.linked.get(&clean(path)).map(String::as_str)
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
    LinkInPath,
    TooMany,
    TooManyFlags,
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
            Rule::LinkInPath => "a mount or a device cannot be at a path that has a symbolic link of the image in it (name the real path)",
            Rule::TooMany => "an adjustment has at most 4096 mounts and devices together",
            Rule::TooManyFlags => "the flags of a scheduler or of a memory policy are at most 16",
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
            Rule::RdtClosId => "an RDT group is a plain name: not empty, not . or .., no / and no NUL byte, not a file of resctrl, at most 128 bytes, and no group that exists (or that cannot be told from one) when schemata are written",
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

/// Whether the merged adjustment is of a size the other rules are made for
/// ([`MAX_PLACED`]): the engine asks before it applies the adjustment, whose
/// application is linear in it but need not be done for what is refused.
pub fn check_size(merged: &Merged) -> Result<(), Refusal> {
    let owners = merged.owners();
    Checker {
        policy: &Policy::default(),
        facts: &Facts::default(),
        owners: &owners,
    }
    .size(&merged.adjustment())
}

/// The most mounts and devices (together) that an adjustment has.
pub const MAX_PLACED: usize = 4096;

/// The most flags a scheduler or a memory policy has: the kernel has fewer
/// than ten of each, and the list is a byte a flag on the wire (a packed
/// list of enums), which an answer of megabytes would make millions of.
pub const MAX_FLAGS: usize = 16;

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
        self.size(a)?;
        self.annotations(a)?;
        self.own_links(a)?;
        self.nested_holders(a)?;
        // (the mounts that can hold links: the container's own and the
        // adjustment's; nothing is under one that the adjustment adds, which
        // the runtime makes before those under it, nor is anything the
        // container already has)
        let added = self.added_holders(a);
        let holders = Holders::new(
            self.facts
                .link_holders
                .iter()
                .map(String::as_str)
                .chain(added.paths.iter().map(String::as_str)),
        );
        self.mounts(a, &holders)?;
        self.hooks(a)?;
        self.devices(a, &holders)?;
        for p in &self.facts.placed {
            if added.over(&clean(p)) {
                return self.refuse(Rule::MountUnderMount, Field::Mounts, None, Some(p));
            }
        }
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

    /// The number of mounts and devices an adjustment may have: every rule
    /// that looks at them is linear in it.
    fn size(&self, a: &Adjustment) -> Verdict {
        let flags = a.scheduler.as_ref().map_or(0, |s| s.flags.len());
        let flags = flags.max(a.memory_policy.as_ref().map_or(0, |m| m.flags.len()));
        if flags > MAX_FLAGS {
            let field = if a
                .scheduler
                .as_ref()
                .is_some_and(|s| s.flags.len() > MAX_FLAGS)
            {
                Field::LinuxSched
            } else {
                Field::MemoryPolicy
            };
            return self.refuse(Rule::TooManyFlags, field, None, Some(&flags.to_string()));
        }
        if a.mounts.len() + a.devices.len() > MAX_PLACED {
            let n = (a.mounts.len() + a.devices.len()).to_string();
            return self.refuse(Rule::TooMany, Field::Mounts, None, Some(&n));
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

    /// The places of the mounts of the image.
    fn image_mounts(&self) -> impl Iterator<Item = String> + '_ {
        self.facts
            .image_mounts
            .iter()
            .map(|t| self.facts.place(t))
            .filter(|t| t != "/")
    }

    /// Whether a mount at `dest` is over, at or under a mount of the image.
    fn over_image(&self, dest: &str) -> bool {
        let d = clean(dest);
        self.image_mounts()
            .any(|t| at_or_under(&d, &t) || at_or_under(&t, &d))
    }

    /// Whether `dest` is at or under a mount of the image (what a removal
    /// or a device node is checked against).
    fn in_image(&self, dest: &str) -> bool {
        let d = clean(dest);
        self.image_mounts().any(|t| at_or_under(&d, &t))
    }

    /// Whether `dest` is the root.
    fn is_root(&self, dest: &str) -> bool {
        clean(dest) == "/"
    }

    fn in_system(&self, dest: &str) -> bool {
        let d = clean(dest);
        // (the places the runtime makes them at, where the image has a link)
        !self.facts.privileged
            && ["/proc", "/sys"]
                .iter()
                .any(|s| at_or_under(&d, s) || at_or_under(&d, &self.facts.place(s)))
    }

    /// Refuse the path `dest` of a mount or a device when the engine found a
    /// link of the image among its components.
    fn linked(&self, dest: &str, field: Field, key: Option<&str>) -> Verdict {
        match self.facts.link_in(dest) {
            None => Ok(()),
            Some(link) => {
                let what = format!("{dest}: {link} is a symbolic link");
                self.refuse(Rule::LinkInPath, field, key, Some(&what))
            }
        }
    }

    /// Refuse any mount or device when a mount of the container itself is
    /// at a path with a link in it ([`Facts::own_linked`]).
    fn own_links(&self, a: &Adjustment) -> Verdict {
        match &self.facts.own_linked {
            Some(link) if !a.mounts.is_empty() || !a.devices.is_empty() => self.refuse(
                Rule::LinkInPath,
                Field::Mounts,
                None,
                Some(&format!("a mount of the container is at {link}")),
            ),
            _ => Ok(()),
        }
    }

    /// The places of the mounts that the adjustment adds and that can hold
    /// links.
    fn added_holders(&self, a: &Adjustment) -> Holders {
        Holders::new(a.mounts.iter().filter_map(|e| match e {
            Edit::Set(m) if holds_links(m) => Some(m.destination.as_str()),
            _ => None,
        }))
    }

    /// Whether `dest` is at or under a link the runtime makes in /dev, or
    /// under (not at) a place of `holders`.
    fn under_link(&self, dest: &str, holders: &Holders) -> bool {
        let d = clean(dest);
        // (in `/dev` as the runtime makes it: where the image has a link
        // for `/dev`, at the place the link leads to)
        let dev = self.facts.place("/dev");
        let moved = |l: &str| format!("{dev}{}", l.trim_start_matches("/dev"));
        RUNTIME_LINKS
            .iter()
            .any(|l| at_or_under(&d, l) || (dev != "/dev" && at_or_under(&d, &moved(l))))
            || holders.over(&d)
    }

    /// Refuse a mount that can hold links when a mount of the container
    /// itself is somewhere that depends on the content of another
    /// ([`Facts::own_nested`]): the runtime would make it where a link of
    /// that content leads, maybe into the mount of the plugin.
    fn nested_holders(&self, a: &Adjustment) -> Verdict {
        match &self.facts.own_nested {
            Some(why) => match a.mounts.iter().find_map(|e| match e {
                Edit::Set(m) if holds_links(m) => Some(m),
                _ => None,
            }) {
                Some(m) => self.refuse(
                    Rule::LinkInPath,
                    Field::Mounts,
                    Some(&m.destination),
                    Some(&format!(
                        "{}: a mount of the container is under a volume that can hold links ({why})",
                        m.destination
                    )),
                ),
                None => Ok(()),
            },
            None => Ok(()),
        }
    }

    fn mounts(&self, a: &Adjustment, holders: &Holders) -> Verdict {
        for e in &a.mounts {
            match e {
                Edit::Set(m) => self.mount(m, holders)?,
                Edit::Remove(dest) => {
                    if !dest_ok(dest) {
                        return self.refuse(
                            Rule::MountDestination,
                            Field::Mounts,
                            Some(dest),
                            Some(dest),
                        );
                    }
                    self.linked(dest, Field::Mounts, Some(dest))?;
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

    fn mount(&self, m: &Mount, holders: &Holders) -> Verdict {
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
        self.linked(&m.destination, field, key)?;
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
            Some(id) if !group_name(id, MAX_GROUP_NAME) => {
                self.refuse(Rule::RdtClosId, Field::RdtClosID, None, Some(id))
            }
            Some(id)
                if r.schemata.is_some()
                    && (self.facts.resctrl_unknown
                        || self.facts.resctrl_groups.iter().any(|g| g == id)) =>
            {
                self.refuse(Rule::RdtClosId, Field::RdtClosID, None, Some(id))
            }
            _ => Ok(()),
        }
    }

    fn devices(&self, a: &Adjustment, holders: &Holders) -> Verdict {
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
            self.linked(&d.path, field, key)?;
            let p = clean(&d.path);
            if self.in_image(&p) || self.in_system(&p) {
                return self.refuse(Rule::DevicePlacement, field, key, key);
            }
            if self.under_link(&p, holders) {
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
pub fn dest_ok(path: &str) -> bool {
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

/// Places of mounts that can hold links, to ask of a path whether it is under
/// one.
struct Holders {
    /// The places as written (clean or not).
    paths: Vec<String>,
    /// The clean places.
    places: BTreeSet<String>,
}

impl Holders {
    fn new<'a>(paths: impl Iterator<Item = &'a str>) -> Holders {
        let paths: Vec<String> = paths.map(str::to_string).collect();
        let places = paths.iter().map(|p| clean(p)).collect();
        Holders { paths, places }
    }

    /// Whether `dest` (clean) is under a place here, not at it.
    fn over(&self, dest: &str) -> bool {
        !self.places.is_empty() && parents(dest).any(|p| self.places.contains(p))
    }
}

/// The directories above the clean path `path`: `/a/b` has `/a` and `/`.
fn parents(path: &str) -> impl Iterator<Item = &str> {
    let mut rest = path;
    std::iter::from_fn(move || {
        if rest == "/" || rest.is_empty() {
            return None;
        }
        let at = rest.rfind('/')?;
        rest = if at == 0 { "/" } else { &rest[..at] };
        Some(rest)
    })
}

/// Whether a mount of the container can hold a symbolic link that the
/// runtime follows when it mounts under it: a bind mount (a directory of
/// the host or a volume, wherever it is: a bind of a host directory at
/// `/dev`, `/dev/pts`, `/proc` is one too), any type but the fresh file
/// systems of the runtime (`tmpfs`, `proc`, `sysfs`, `devpts`, `mqueue`,
/// `cgroup`), and what is at `/dev/shm` whatever it is: the engine makes it
/// a bind of the shared memory of the pod after the policy, where the other
/// containers of the pod can write links.
pub fn holds_links(m: &Mount) -> bool {
    is_bind(m) || !FRESH.contains(&m.kind.as_str()) || clean(&m.destination) == "/dev/shm"
}

/// The first mount, device or mount of an image of the container itself
/// (`own` has its mounts and devices, [`Facts::image_mounts`] the others)
/// that is under a mount of the container that can hold links (a volume, a
/// bind; not what is at or under `/proc` or `/sys`, whose content is the
/// kernel's), at the places the runtime makes them ([`Facts::place`]), with
/// that mount: [`Facts::own_nested`].
pub fn nested_own(facts: &Facts, own: &Spec) -> Option<String> {
    let holders: BTreeMap<String, &str> = own
        .mounts
        .iter()
        .filter(|m| holds_links(m))
        .map(|m| (facts.place(&m.destination), m.destination.as_str()))
        .filter(|(p, _)| !at_or_under(p, "/proc") && !at_or_under(p, "/sys"))
        .collect();
    if holders.is_empty() {
        return None;
    }
    own.mounts
        .iter()
        .map(|m| m.destination.as_str())
        .chain(own.devices.iter().map(|d| d.path.as_str()))
        .chain(facts.image_mounts.iter().map(String::as_str))
        .find_map(|dest| {
            let place = facts.place(dest);
            let holder = parents(&place).find_map(|q| holders.get(q));
            holder.map(|h| format!("{dest} is under {h}"))
        })
}

/// The file systems the runtime makes empty (the content of a bind or of a
/// volume is not).
const FRESH: [&str; 7] = [
    "tmpfs", "proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2",
];

/// Whether a mount of the container hides what the image has at its
/// destination and under it: a fresh file system (`/dev`, `/dev/shm`,
/// `--tmpfs`) that is not told to copy it up (`tmpcopyup`).  The links of the
/// image under such a mount are not seen by the container.
pub fn hides_image(m: &Mount) -> bool {
    !is_bind(m) && FRESH.contains(&m.kind.as_str()) && !m.options.iter().any(|o| o == "tmpcopyup")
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
fn group_name(name: &str, longest: usize) -> bool {
    plain_name(name, longest) && !RESCTRL_NAMES.contains(&name)
}

/// Whether the group gets schemata (also those of a CDI device).
fn writes_schemata(r: &Rdt) -> bool {
    r.schemata.is_some() || r.l3_cache_schema.is_some() || r.mem_bw_schema.is_some()
}

/// The longest name of an RDT group that a plugin chooses: the engine adds
/// the id of the container to the name of a group that gets schemata, so the
/// result is a name of resctrl ([`group_written`]).
pub const MAX_GROUP_NAME: usize = 128;

/// The longest name of a file in resctrl, a group as the engine writes it.
const MAX_FILE_NAME: usize = 255;

/// Whether `name`, the name of an RDT group as the engine writes it (the
/// one a plugin chose and the id of the container after it), is a name the
/// file system has: a plain one, no longer than a file name.
pub fn group_written(name: &str) -> bool {
    group_name(name, MAX_FILE_NAME)
}

/// A name of one file in a directory (the RDT group is a directory of
/// resctrl): not empty, not `.` or `..`, no `/` and no NUL byte.
fn plain_name(name: &str, longest: usize) -> bool {
    !matches!(name, "" | "." | "..") && name.len() <= longest && !name.contains(['/', '\0'])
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
/// - no mount of `before` went (and none took its place) that a mount or a
///   device of `after` is under: a plugin that removes `/dev` makes
///   `/dev/pts` and the nodes in the directory `/dev` of the image, whose
///   links the checks did not follow;
/// - the rules of the device cgroup of `before` come first and the ones that
///   follow allow one device node, never a wildcard;
/// - a container that is not privileged and had a seccomp filter has one,
///   and a plugin's policy is only there if the policy allows it and it does
///   not allow everything;
/// - no mount or device that `before` did not have is under another mount
///   that can hold links ([`holds_links`]) or at or under a link of `/dev`
///   (`/dev/fd`, ...): the runtime follows a link of a mount or of its
///   own, so the place the text says is not where the mount goes; and no
///   mount or device of `after`, one `before` had or not, is under a mount
///   that holds links and that `before` did not have (a plugin's bind at
///   `/data` over the volume `/data/cache`, which the runtime makes
///   first); there are at most [`MAX_PLACED`] more mounts and devices
///   together than `before` had;
/// - no mount or device that `before` did not have is at a path with a
///   symbolic link of the image in it ([`Facts::linked`]), and when a mount
///   of the container is at one ([`Facts::own_linked`]) the mounts and the
///   devices are those of `before`, and when one is under a mount that can
///   hold links ([`Facts::own_nested`]) none that can hold links was added;
/// - the supplementary groups of the process (which NRI cannot express, and
///   a CDI device can add) are those of `before`;
/// - an RDT group that changed has a plain name, and one that gets schemata
///   is not one that exists (`Facts::resctrl_groups`, the files of resctrl)
///   and the groups are known (`Facts::resctrl_unknown`);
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
    // (what `before` had is looked up in sets: the checks are linear)
    let had_mount: HashSet<&Mount> = before.mounts.iter().collect();
    let had_device: HashSet<&Device> = before.devices.iter().collect();
    // (the container's own mounts are where their links lead)
    let place = |m: &Mount| {
        holds_links(m).then(|| {
            if had_mount.contains(m) {
                facts.place(&m.destination)
            } else {
                m.destination.clone()
            }
        })
    };
    let places: Vec<String> = after.mounts.iter().filter_map(place).collect();
    let holders = Holders::new(places.iter().map(String::as_str));
    // (the mounts that hold links and that are not the container's own: the
    // runtime makes them before what is under them, whoever put it there)
    let new_places: Vec<String> = after
        .mounts
        .iter()
        .filter(|m| !had_mount.contains(m))
        .filter_map(place)
        .collect();
    if facts.own_nested.is_some() && !new_places.is_empty() {
        return Err(Violation(
            "a mount of the container is under a volume that can hold links and a mount that can hold links was added",
        ));
    }
    let added = Holders::new(new_places.iter().map(String::as_str));
    if after.mounts.len() + after.devices.len()
        > MAX_PLACED + before.mounts.len() + before.devices.len()
    {
        return Err(Violation("there are too many mounts and devices"));
    }
    for m in &after.mounts {
        let d = clean(&m.destination);
        if had_mount.contains(m) {
            if added.over(&d) {
                return Err(Violation(
                    "a mount of the container is under a mount that holds links and is not its own",
                ));
            }
            continue;
        }
        if !dest_ok(&m.destination) || c.is_root(&d) || c.over_image(&d) || c.in_system(&d) {
            return Err(Violation("a mount is where none may be"));
        }
        if facts.link_in(&d).is_some() {
            return Err(Violation("a mount is at a path with a symbolic link in it"));
        }
        if c.under_link(&d, &holders) {
            return Err(Violation("a mount is under a mount that holds links"));
        }
        if (m.kind != "bind" && m.kind != "tmpfs") || (is_bind(m) && !path_ok(&m.source)) {
            return Err(Violation("a mount is not a bind or a tmpfs of a path"));
        }
    }
    for d in &after.devices {
        let p = clean(&d.path);
        if had_device.contains(d) {
            if added.over(&p) {
                return Err(Violation(
                    "a device of the container is under a mount that holds links and is not its own",
                ));
            }
            continue;
        }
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
        if facts.link_in(&p).is_some() {
            return Err(Violation(
                "a device is at a path with a symbolic link in it",
            ));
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
            if id != was && id.is_some_and(|id| !group_name(id, MAX_GROUP_NAME)) {
                return Err(Violation("an RDT group is not a plain name"));
            }
            if writes_schemata(r)
                && id.is_some_and(|id| {
                    !group_name(id, MAX_GROUP_NAME)
                        || facts.resctrl_unknown
                        || facts.resctrl_groups.iter().any(|g| g == id)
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
    let have: HashSet<&Mount> = after.mounts.iter().collect();
    // (a mount of the container is somewhere else than its text says: no
    // mount or device is added or removed)
    if facts.own_linked.is_some()
        && (have != had_mount || after.devices.iter().collect::<HashSet<_>>() != had_device)
    {
        return Err(Violation(
            "a mount of the container is at a path with a link in it and the mounts or devices changed",
        ));
    }
    for m in &before.mounts {
        let d = clean(&m.destination);
        if !have.contains(m) && (c.in_image(&d) || c.in_system(&d)) {
            return Err(Violation("a mount that none may remove went"));
        }
    }
    // (a mount that went, and none took its place: what is under it is
    // made in the directory of the image there, in the links of which
    // the checks above did not look, as they look in the mounts that stay)
    let kept_places: HashSet<String> = after.mounts.iter().map(|m| clean(&m.destination)).collect();
    let gone: HashSet<String> = before
        .mounts
        .iter()
        .filter(|m| !have.contains(m) && !kept_places.contains(&clean(&m.destination)))
        .map(|m| clean(&m.destination))
        .collect();
    if !gone.is_empty()
        && after
            .mounts
            .iter()
            .map(|m| m.destination.as_str())
            .chain(after.devices.iter().map(|d| d.path.as_str()))
            .any(|p| parents(&clean(p)).any(|q| gone.contains(q)))
    {
        return Err(Violation(
            "a mount went that mounts or devices of the container are under",
        ));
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
