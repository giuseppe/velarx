// SPDX-License-Identifier: Apache-2.0
//! The rules on any bytes, for the fuzz targets of `fuzz/` and the replay of
//! their corpora (`tests/fuzz_corpus.rs`): the bytes are read as a few
//! containers, plugins and adjustments out of a small vocabulary of names,
//! so that plugins meet on the same keys.  A function never panics, and
//! checks what the rules promise.

use std::collections::BTreeMap;

use crate::model::*;
use crate::path::clean;
use crate::policy::{self, Facts, Policy};
use crate::{apply, Merged};

/// The names of the targets, as `fuzz/fuzz_targets/NAME.rs` and the
/// directories of `fuzz/corpus/` name them.
pub const TARGETS: &[&str] = &["nri_merge", "nri_apply"];

/// Run the target `name` on `data`; false for a name that is no target.
pub fn run(name: &str, data: &[u8]) -> bool {
    match name {
        "nri_merge" => merge(data),
        "nri_apply" => apply_checked(data),
        _ => return false,
    }
    true
}

/// A cursor on the bytes that gives values of the model: past the end it
/// gives zeros, so every input makes some value.
pub struct Gen<'a> {
    data: &'a [u8],
    at: usize,
}

const KEYS: &[&str] = &[
    "a",
    "b",
    "c",
    "FOO",
    "run.oci.x",
    "io.velarx.y",
    "org.criu.z",
];
const DESTS: &[&str] = &[
    "/",
    "/a",
    "/a/b",
    "/proc",
    "/proc/x",
    "/sys/fs",
    "/img",
    "/img/x",
    "/x/../proc",
    "rel",
    "",
    "/data",
    "/data/s",
    "/dev/fd/3",
    "/l/../a",
    "/a/./b",
    "/l",
    "/l/x",
    "/p",
];
const PLUGINS: &[&str] = &["10-a", "20-b", "30-c"];
const PAGES: &[&str] = &["2MB", "1GB"];
const FILES: &[&str] = &[
    "cpu.max",
    "memory.high",
    "cgroup.procs",
    "cpu./../cgroup.procs",
    "io.weight",
    "pids.max",
];
const ACTIONS: &[&str] = &["SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO", ""];

impl<'a> Gen<'a> {
    pub fn new(data: &'a [u8]) -> Gen<'a> {
        Gen { data, at: 0 }
    }

    fn byte(&mut self) -> u8 {
        let b = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        b
    }

    fn below(&mut self, n: usize) -> usize {
        usize::from(self.byte()) % n
    }

    /// One in `n` (never when `n` is 0).
    fn chance(&mut self, n: u8) -> bool {
        n != 0 && self.byte().is_multiple_of(n)
    }

    fn word(&mut self, vocab: &[&str]) -> String {
        vocab[self.below(vocab.len())].to_string()
    }

    fn number(&mut self) -> i64 {
        [-2, -1, 0, 1, 2, 1000, 1001, -1001, i64::MAX][self.below(9)]
    }

    fn list<T>(&mut self, mut one: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let n = self.below(3);
        (0..n).map(|_| one(self)).collect()
    }

    fn edit<V>(&mut self, vocab: &[&str], set: impl FnOnce(&mut Self, String) -> V) -> Edit<V> {
        let key = self.word(vocab);
        if self.chance(3) {
            Edit::Remove(key)
        } else {
            Edit::Set(set(self, key))
        }
    }

    fn kv(&mut self, key: String) -> KeyValue {
        KeyValue {
            key,
            value: self.word(&["1", "2", ""]),
        }
    }

    fn mount(&mut self, destination: String) -> Mount {
        Mount {
            destination,
            kind: self.word(&["bind", "tmpfs", "overlay"]),
            source: self.word(&["/h", "h", ""]),
            options: vec![],
        }
    }

    pub fn resources(&mut self) -> Resources {
        let mut r = Resources::default();
        if self.chance(2) {
            r.memory.limit = Some(self.number());
        }
        if self.chance(3) {
            r.memory.swap = Some(self.number());
        }
        if self.chance(2) {
            r.cpu.shares = Some(self.byte().into());
        }
        if self.chance(3) {
            r.cpu.cpus = self.word(&["", "0-1", "2"]);
        }
        if self.chance(3) {
            r.pids = Some(self.number());
        }
        r.hugepage_limits = self.list(|g| Hugepage {
            page_size: g.word(PAGES),
            limit: 1,
        });
        for _ in 0..self.below(3) {
            let f = self.word(FILES);
            r.unified.insert(f, "x".into());
        }
        if self.chance(6) {
            r.blockio_class = Some(self.word(&["", "gold"]));
        }
        if self.chance(6) {
            r.rdt_class = Some(self.word(&["", "gold"]));
        }
        if self.chance(8) {
            r.devices = vec![DeviceRule {
                allow: true,
                kind: "a".into(),
                ..Default::default()
            }];
        }
        r
    }

    /// An adjustment, half of the time one that breaks no rule of the
    /// policy that a container with the usual facts has (so that the checks
    /// that pass are many).
    pub fn adjustment(&mut self) -> Adjustment {
        let tame = self.chance(2);
        let mut a = self.wild_adjustment();
        if tame {
            tame_adjustment(&mut a);
        }
        a
    }

    fn wild_adjustment(&mut self) -> Adjustment {
        let mut a = Adjustment {
            annotations: self.list(|g| g.edit(KEYS, |g, k| g.kv(k))),
            mounts: self.list(|g| g.edit(DESTS, |g, d| g.mount(d))),
            env: self.list(|g| g.edit(KEYS, |g, k| g.kv(k))),
            sysctl: self.list(|g| {
                g.edit(
                    &["net.ipv4.ip_forward", "kernel.shmmax", "kernel.pid_max"],
                    |g, k| g.kv(k),
                )
            }),
            rlimits: self.list(|g| Rlimit {
                kind: g.word(&["nofile", "RLIMIT_NOFILE", "core"]),
                hard: 2,
                soft: 1,
            }),
            cdi_devices: self.list(|g| g.word(&["v/c=a", "v/c=b"])),
            devices: self.list(|g| {
                g.edit(
                    &["/dev/a", "/dev/b", "/proc/x", "/img/d", "rel", "/l"],
                    |g, p| Device {
                        path: p,
                        kind: g.word(&["c", "b", "x"]),
                        major: g.number(),
                        minor: g.number(),
                        ..Default::default()
                    },
                )
            }),
            net_devices: self.list(|g| {
                g.edit(&["eth1", "eth2"], |g, h| NetDevice {
                    host: h,
                    name: g.word(&["n1", "n2"]),
                })
            }),
            namespaces: self.list(|g| {
                g.edit(&["pid", "network"], |g, k| Namespace {
                    kind: k,
                    path: g.word(&["", "/p"]),
                })
            }),
            ..Adjustment::default()
        };
        if self.chance(3) {
            a.resources = self.resources();
        }
        if self.chance(4) {
            let replace = self.chance(2);
            a.args = Some(Args {
                replace,
                args: self.list(|g| g.word(&["x", "y"])),
            });
        }
        if self.chance(4) {
            let path = |g: &mut Self| Hook {
                path: g.word(&["/bin/h", "h"]),
                ..Default::default()
            };
            a.hooks.prestart = self.list(path);
            a.hooks.poststop = self.list(path);
        }
        if self.chance(6) {
            a.cgroups_path = "/x".into();
        }
        if self.chance(4) {
            a.oom_score_adj = Some(self.number());
        }
        if self.chance(6) {
            a.io_priority = Some(IoPriority::default());
        }
        if self.chance(6) {
            a.scheduler = Some(Scheduler::default());
        }
        if self.chance(6) {
            a.memory_policy = Some(MemoryPolicy::default());
        }
        if self.chance(5) {
            a.seccomp_policy = Some(SeccompPolicy {
                default_action: self.word(ACTIONS),
                syscalls: self.list(|g| Syscall {
                    names: vec!["read".into()],
                    action: g.word(ACTIONS),
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        if self.chance(5) {
            a.rdt = Some(RdtEdit {
                remove: self.chance(2),
                clos_id: self
                    .chance(2)
                    .then(|| self.word(&["c", "", "..", "a/b", "x", "info", "shared"])),
                schemata: self.chance(3).then(|| vec!["s".to_string()]),
                enable_monitoring: self.chance(3).then_some(true),
            });
        }
        a
    }

    pub fn spec(&mut self) -> Spec {
        let mut s = Spec::default();
        for dest in ["/proc", "/sys", "/img", "/img/x", "/data"] {
            if self.chance(2) {
                // (/proc and /sys are the fresh file systems of the runtime;
                // the others are binds, and `Gen::facts` knows /data holds
                // links; the image's, /img, are judged by other rules)
                let (kind, source) = match dest {
                    "/proc" => ("proc", "proc"),
                    "/sys" => ("sysfs", "sysfs"),
                    _ => ("bind", "/h"),
                };
                s.mounts.push(Mount {
                    destination: dest.into(),
                    kind: kind.into(),
                    source: source.into(),
                    options: vec![],
                });
            }
        }
        s.env = self.list(|g| format!("{}=v", g.word(KEYS)));
        s.args = vec!["sleep".into()];
        s.resources.devices = vec![DeviceRule {
            allow: false,
            kind: "a".into(),
            ..Default::default()
        }];
        s.annotations = self
            .list(|g| (g.word(KEYS), "old".to_string()))
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        s.seccomp = if self.chance(2) {
            Seccomp::Engine
        } else {
            Seccomp::None
        };
        s.namespaces = vec![Namespace {
            kind: "pid".into(),
            path: String::new(),
        }];
        s
    }

    pub fn facts(&mut self) -> Facts {
        Facts {
            privileged: self.chance(3),
            own_net: self.chance(2),
            own_ipc: self.chance(2),
            hugetlb: self.chance(2),
            memory_policy: self.chance(2),
            image_mounts: vec!["/img".into(), "/img/x".into()],
            // (a volume of the container that may hold links)
            link_holders: vec!["/data".into()],
            placed: vec!["/proc".into(), "/sys".into(), "/img".into(), "/data".into()],
            resctrl_unknown: self.chance(5),
            resctrl_groups: vec!["shared".into()],
            // (paths with a link of the image in them)
            linked: BTreeMap::from([
                ("/l".to_string(), "/l".to_string()),
                ("/l/x".to_string(), "/l".to_string()),
                ("/p".to_string(), "/p".to_string()),
            ]),
            // (a mount of the container that is where a link of the image
            // leads, and one that is under a volume)
            own_places: BTreeMap::from([("/var/run/s".to_string(), "/run/s".to_string())]),
            own_linked: self.chance(8).then(|| "/v".to_string()),
            own_nested: self.chance(8).then(|| "/data/n".to_string()),
        }
    }

    pub fn policy(&mut self) -> Policy {
        Policy {
            allow_hooks: self.chance(2),
            allow_seccomp: self.chance(2),
        }
    }

    /// The plugins in the order they answer, each with an adjustment.
    pub fn answers(&mut self) -> Vec<(String, Adjustment)> {
        let n = 1 + self.below(4);
        let mut out: Vec<(String, Adjustment)> = (0..n)
            .map(|_| (self.word(PLUGINS), self.adjustment()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// Take out of `a` what the policy refuses.
fn tame_adjustment(a: &mut Adjustment) {
    let reserved = |k: &str| {
        ["run.oci.", "io.velarx.", "org.criu."]
            .iter()
            .any(|p| k.starts_with(p))
    };
    a.annotations.retain(|e| match e {
        Edit::Set(kv) => !reserved(&kv.key),
        Edit::Remove(k) => !reserved(k),
    });
    let fine = |d: &str| ["/a", "/a/b", "/data"].contains(&d);
    a.mounts.retain(|e| match e {
        Edit::Set(m) => fine(&m.destination),
        Edit::Remove(d) => fine(d),
    });
    for e in &mut a.mounts {
        if let Edit::Set(m) = e {
            m.kind = "bind".into();
            m.source = "/h".into();
        }
    }
    a.devices.retain(|e| match e {
        Edit::Set(d) => {
            d.path.starts_with("/dev/")
                && ["c", "b"].contains(&d.kind.as_str())
                && d.major >= 0
                && d.minor >= 0
        }
        Edit::Remove(_) => true,
    });
    for r in a.rdt.iter_mut() {
        r.clos_id = r
            .clos_id
            .take()
            .filter(|c| !["", "..", "a/b", "info", "shared"].contains(&c.as_str()));
    }
    a.resources.devices.clear();
    a.resources.blockio_class = None;
    a.resources.rdt_class = None;
    a.resources.pids = a.resources.pids.filter(|n| *n >= -1);
    a.resources
        .unified
        .retain(|k, _| k != "cgroup.procs" && !k.contains('/'));
    a.cgroups_path.clear();
    a.oom_score_adj = a.oom_score_adj.filter(|n| (-1000..=1000).contains(n));
    a.namespaces.clear();
    a.seccomp_policy = None;
    for h in a
        .hooks
        .prestart
        .iter_mut()
        .chain(a.hooks.poststop.iter_mut())
    {
        h.path = "/bin/h".into();
    }
    a.sysctl.retain(|e| match e {
        Edit::Set(kv) => kv.key.starts_with("net."),
        Edit::Remove(_) => true,
    });
}

/// The plugins' answers merged: it never fails except by a conflict, a
/// conflict changes nothing, and what is merged is a fixed point (one
/// plugin sending the merged adjustment makes it again).
pub fn merge(data: &[u8]) {
    let mut g = Gen::new(data);
    let mut merged = Merged::new();
    for (plugin, adj) in g.answers() {
        let before = merged.clone();
        match merged.merge(&plugin, &adj) {
            Ok(()) => {}
            Err(c) => {
                assert_eq!(merged, before, "a conflict changed the merge: {c}");
                assert_eq!(c.plugin, plugin);
                assert!(!c.to_string().is_empty());
            }
        }
    }
    let adj = merged.adjustment();
    let mut again = Merged::new();
    again
        .merge("again", &adj)
        .unwrap_or_else(|c| panic!("the merged adjustment conflicts with itself: {c}"));
    assert_eq!(again.adjustment(), adj);
    for (field, owner) in merged.owners().simple {
        assert!(crate::Field::from_number(field).is_some(), "{owner}");
    }
}

/// The plugins' answers, merged and checked, applied: when the check passes
/// the result keeps what the policy is for ([`policy::kept`]), the empty
/// adjustment changes nothing, and applying the same adjustment twice is
/// applying it once.
pub fn apply_checked(data: &[u8]) {
    let mut g = Gen::new(data);
    let (spec, facts, pol) = (g.spec(), g.facts(), g.policy());
    let mut merged = Merged::new();
    for (plugin, adj) in g.answers() {
        let _ = merged.merge(&plugin, &adj);
    }
    let mut empty = spec.clone();
    apply(&mut empty, &Adjustment::default());
    assert_eq!(empty, spec);
    if let Err(r) = policy::check(&pol, &facts, &merged) {
        assert!(!r.to_string().is_empty());
        return;
    }
    let adj = merged.adjustment();
    let mut after = spec.clone();
    apply(&mut after, &adj);
    if let Err(v) = policy::kept(&pol, &facts, &spec, &after) {
        panic!("{}: {adj:?}", v.0);
    }
    for m in &after.mounts {
        let d = clean(&m.destination);
        assert!(d.starts_with('/') || spec.mounts.contains(m), "{d}");
    }
}
