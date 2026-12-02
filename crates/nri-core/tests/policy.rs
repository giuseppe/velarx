// SPDX-License-Identifier: Apache-2.0
//! What the engine refuses of a plugin: each row of the table of the
//! policy, refused and (for the rows that allow something) allowed, and the
//! text of a refusal.

mod common;

use common::*;
use velarx_nri_core::policy::{check, holds_links, kept};
use velarx_nri_core::*;

fn facts() -> Facts {
    Facts {
        own_net: true,
        own_ipc: true,
        hugetlb: true,
        memory_policy: true,
        image_mounts: vec!["/img".into(), "/img/lib".into()],
        ..Default::default()
    }
}

/// What `check` says of one answer of the plugin `10-p`.
fn verdict(policy: Policy, facts: &Facts, adj: Adjustment) -> Result<(), Refusal> {
    let m = merged(&[("10-p", adj)]).unwrap();
    check(&policy, facts, &m)
}

fn refused(adj: Adjustment) -> Rule {
    verdict(Policy::default(), &facts(), adj)
        .expect_err("refused")
        .rule
}

fn allowed(adj: Adjustment) {
    let v = verdict(Policy::default(), &facts(), adj.clone());
    assert!(v.is_ok(), "{v:?} for {adj:?}");
}

fn mounts(m: Vec<Edit<Mount>>) -> Adjustment {
    Adjustment {
        mounts: m,
        ..Default::default()
    }
}

fn res(f: impl FnOnce(&mut Resources)) -> Adjustment {
    let mut a = Adjustment::default();
    f(&mut a.resources);
    a
}

#[test]
fn nothing_is_allowed_and_the_defaults_are() {
    allowed(Adjustment::default());
    assert_eq!(
        Policy::default(),
        Policy {
            allow_hooks: true,
            allow_seccomp: false
        }
    );
}

#[test]
fn the_reserved_annotations_are_refused_set_or_removed() {
    for k in ["run.oci.seccomp_bpf_data", "io.velarx.x", "org.criu.y"] {
        let set_it = Adjustment {
            annotations: vec![set(k, "1")],
            ..Default::default()
        };
        assert_eq!(refused(set_it), Rule::ReservedAnnotation, "{k}");
        let rm = Adjustment {
            annotations: vec![gone(k)],
            ..Default::default()
        };
        assert_eq!(refused(rm), Rule::ReservedAnnotation, "{k}");
    }
    allowed(annotation("run.oci", "1"));
    allowed(annotation("io.kubernetes.x", "1"));
    allowed(annotation("org.example.run.oci.x", "1"));
}

#[test]
fn environment_arguments_and_cdi_names_are_allowed() {
    allowed(Adjustment {
        env: vec![set("A", "1"), gone("B")],
        args: Some(Args {
            replace: true,
            args: vec!["x".into()],
        }),
        cdi_devices: vec!["vendor.com/class=dev0".into()],
        ..Default::default()
    });
}

#[test]
fn a_bind_or_tmpfs_mount_is_allowed() {
    allowed(mounts(vec![Edit::Set(mount("/data"))]));
    let mut t = mount("/scratch");
    t.kind = "tmpfs".into();
    t.source = "tmpfs".into();
    t.options = vec!["size=1m".into()];
    allowed(mounts(vec![Edit::Set(t)]));
    allowed(mounts(vec![gone("/data")]));
}

#[test]
fn a_mount_of_another_type_or_with_a_relative_source_is_refused() {
    let mut m = mount("/data");
    m.kind = "overlay".into();
    assert_eq!(refused(mounts(vec![Edit::Set(m)])), Rule::MountType);
    let mut m = mount("/data");
    m.kind = String::new();
    assert_eq!(refused(mounts(vec![Edit::Set(m)])), Rule::MountType);
    let mut m = mount("/data");
    m.source = "relative".into();
    assert_eq!(refused(mounts(vec![Edit::Set(m)])), Rule::MountSource);
    let mut m = mount("/data");
    m.source = String::new();
    assert_eq!(refused(mounts(vec![Edit::Set(m)])), Rule::MountSource);
    // a tmpfs with the option bind or rbind is a bind of its source
    for o in ["bind", "rbind"] {
        let mut m = mount("/data");
        m.kind = "tmpfs".into();
        m.source = "relative".into();
        m.options = vec![o.into()];
        assert_eq!(
            refused(mounts(vec![Edit::Set(m)])),
            Rule::MountSource,
            "{o}"
        );
    }
    let mut m = mount("/data");
    m.source = "/src\0".into();
    assert_eq!(refused(mounts(vec![Edit::Set(m)])), Rule::MountSource);
}

#[test]
fn a_mount_needs_an_absolute_destination_that_is_not_the_root() {
    // (a NUL byte ends the path for the runtime: /proc\0 is /proc to it)
    for d in [
        "",
        "rel",
        "./a",
        "/",
        "//",
        "/a/..",
        "/../..",
        "/proc\0",
        "/img\0",
        "/sys\0/fs",
    ] {
        assert_eq!(
            refused(mounts(vec![Edit::Set(mount(d))])),
            Rule::MountDestination,
            "{d:?}"
        );
    }
}

#[test]
fn a_mount_over_under_or_at_a_mount_of_the_image_is_refused() {
    for d in ["/img", "/img/x", "/img/lib/deep", "/img//lib"] {
        assert_eq!(
            refused(mounts(vec![Edit::Set(mount(d))])),
            Rule::MountOverImage,
            "{d}"
        );
    }
    // over: a mount of /usr would hide /usr/lib, an image mount
    let mut f = facts();
    // (a root in the list is ignored: no mount is at the root anyway)
    f.image_mounts = vec!["/".into(), "/usr/lib/x".into()];
    for d in ["/usr", "/usr/lib", "/usr/lib/x/y", "/usr//lib"] {
        let v = verdict(Policy::default(), &f, mounts(vec![Edit::Set(mount(d))]));
        assert_eq!(v.unwrap_err().rule, Rule::MountOverImage, "{d}");
    }
    let v = verdict(
        Policy::default(),
        &f,
        mounts(vec![Edit::Set(mount("/usr/share"))]),
    );
    assert!(v.is_ok());
    let v = verdict(
        Policy::default(),
        &f,
        mounts(vec![Edit::Set(mount("/imgs"))]),
    );
    assert!(v.is_ok());
}

#[test]
fn the_removal_of_a_mount_of_the_image_is_refused() {
    for d in ["/img", "/img/x", "/img/lib/deep"] {
        assert_eq!(refused(mounts(vec![gone(d)])), Rule::MountOverImage, "{d}");
    }
}

#[test]
fn a_mount_at_or_under_proc_or_sys_needs_a_privileged_container() {
    for d in [
        "/proc",
        "/proc/sys",
        "/sys",
        "/sys/fs/cgroup",
        "/proc//y",
        "/sys/",
    ] {
        assert_eq!(
            refused(mounts(vec![Edit::Set(mount(d))])),
            Rule::MountSystem,
            "{d}"
        );
        assert_eq!(refused(mounts(vec![gone(d)])), Rule::MountSystem, "{d}");
        let mut f = facts();
        f.privileged = true;
        let v = verdict(Policy::default(), &f, mounts(vec![Edit::Set(mount(d))]));
        assert!(v.is_ok(), "{d}: {v:?}");
    }
    allowed(mounts(vec![Edit::Set(mount("/procfs"))]));
    allowed(mounts(vec![Edit::Set(mount("/system"))]));
}

#[test]
fn hooks_need_the_policy_and_an_absolute_path() {
    let hook = |p: &str| Adjustment {
        hooks: Hooks {
            poststop: vec![Hook {
                path: p.into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    allowed(hook("/usr/bin/h"));
    assert_eq!(refused(hook("h")), Rule::HookPath);
    assert_eq!(refused(hook("/usr/bin/h\0x")), Rule::HookPath);
    let no_hooks = Policy {
        allow_hooks: false,
        ..Default::default()
    };
    let e = verdict(no_hooks, &facts(), hook("/usr/bin/h")).unwrap_err();
    assert_eq!(e.rule, Rule::HooksDenied);
    assert_eq!(e.plugins, ["10-p"]);
    // with no hooks the policy has nothing to say
    assert!(verdict(no_hooks, &facts(), Adjustment::default()).is_ok());
}

#[test]
fn the_plugins_that_added_hooks_are_all_named() {
    let hook = Adjustment {
        hooks: Hooks {
            prestart: vec![Hook {
                path: "/h".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let m = merged(&[("10-a", hook.clone()), ("20-b", hook)]).unwrap();
    let p = Policy {
        allow_hooks: false,
        ..Default::default()
    };
    let e = check(&p, &facts(), &m).unwrap_err();
    assert_eq!(e.plugins, ["10-a", "20-b"]);
    assert_eq!(
        e.to_string(),
        "NRI plugin 10-a, 20-b: OCI hooks are not allowed (nri.allow_hooks)"
    );
}

#[test]
fn a_device_is_a_block_or_character_node_at_a_plain_absolute_path() {
    let dev1 = |d: Device| Adjustment {
        devices: vec![Edit::Set(d)],
        ..Default::default()
    };
    allowed(dev1(dev("/dev/a", "c")));
    allowed(dev1(dev("/dev/a", "b")));
    allowed(dev1(dev("/dev/a", "u")));
    assert_eq!(refused(dev1(dev("/dev/a", "p"))), Rule::DeviceType);
    assert_eq!(refused(dev1(dev("/dev/a", ""))), Rule::DeviceType);
    assert_eq!(refused(dev1(dev("rel", "c"))), Rule::DevicePath);
    assert_eq!(refused(dev1(dev("/", "c"))), Rule::DevicePath);
    assert_eq!(refused(dev1(dev("/sys\0", "c"))), Rule::DevicePath);
    let mut d = dev("/dev/a", "c");
    d.major = -1;
    assert_eq!(refused(dev1(d)), Rule::DeviceNumber);
    let mut d = dev("/dev/a", "c");
    d.minor = -1;
    assert_eq!(refused(dev1(d)), Rule::DeviceNumber);
    for p in ["/proc/x", "/sys/y", "/img/d", "/img/lib/d"] {
        assert_eq!(refused(dev1(dev(p, "c"))), Rule::DevicePlacement, "{p}");
    }
    allowed(Adjustment {
        devices: vec![gone("/dev/old")],
        ..Default::default()
    });
}

#[test]
fn the_rules_of_the_device_cgroup_are_refused() {
    let rule = DeviceRule {
        allow: true,
        kind: "a".into(),
        ..Default::default()
    };
    assert_eq!(refused(res(|r| r.devices = vec![rule])), Rule::DeviceRules);
}

#[test]
fn resources_of_cpu_memory_and_pids_are_allowed() {
    allowed(res(|r| {
        r.memory.limit = Some(1 << 30);
        r.memory.reservation = Some(1);
        r.cpu.shares = Some(2);
        r.cpu.cpus = "0-3".into();
        r.cpu.mems = "0".into();
        r.pids = Some(100);
    }));
    allowed(res(|r| r.pids = Some(-1)));
    assert_eq!(refused(res(|r| r.pids = Some(-2))), Rule::PidsLimit);
}

#[test]
fn hugepage_limits_need_the_hugetlb_controller() {
    let hp = res(|r| {
        r.hugepage_limits = vec![Hugepage {
            page_size: "2MB".into(),
            limit: 1,
        }]
    });
    allowed(hp.clone());
    let mut f = facts();
    f.hugetlb = false;
    let e = verdict(Policy::default(), &f, hp).unwrap_err();
    assert_eq!(e.rule, Rule::Hugepages);
    assert_eq!(
        e.to_string(),
        "NRI plugin 10-p: hugepage limits need the hugetlb cgroup controller (2MB)"
    );
}

#[test]
fn cgroup_files_are_those_of_six_controllers_by_a_plain_name() {
    let file = |k: &str| {
        res(|r| {
            r.unified.insert(k.into(), "1".into());
        })
    };
    for k in [
        "cpu.max",
        "cpuset.cpus",
        "memory.high",
        "io.weight",
        "pids.max",
        "hugetlb.2MB.max",
    ] {
        allowed(file(k));
    }
    for k in [
        "cgroup.procs",
        "cgroup.subtree_control",
        "cpu/../cgroup.procs",
        "cpu./../cgroup.procs",
        "cpu..x",
        "memory.high\n",
        "cpus.max",
        "",
        "../memory.max",
        "rdma.max",
    ] {
        assert_eq!(refused(file(k)), Rule::UnifiedFile, "{k:?}");
    }
}

#[test]
fn a_class_of_block_io_or_rdt_is_refused_unless_it_is_empty() {
    assert_eq!(
        refused(res(|r| r.blockio_class = Some("gold".into()))),
        Rule::Class
    );
    assert_eq!(
        refused(res(|r| r.rdt_class = Some("gold".into()))),
        Rule::Class
    );
    allowed(res(|r| r.blockio_class = Some(String::new())));
    allowed(res(|r| r.rdt_class = Some(String::new())));
}

#[test]
fn the_rdt_group_is_allowed() {
    allowed(Adjustment {
        rdt: Some(RdtEdit {
            remove: true,
            clos_id: Some("c".into()),
            schemata: Some(vec!["L3:0=f".into()]),
            enable_monitoring: Some(true),
        }),
        ..Default::default()
    });
}

#[test]
fn the_rdt_group_is_a_plain_name() {
    let clos = |id: &str| Adjustment {
        rdt: Some(RdtEdit {
            clos_id: Some(id.into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    for id in ["", ".", "..", "a/b", "/", "/x", "../x", "x/", "a\0b", "a\0"] {
        let e = verdict(Policy::default(), &facts(), clos(id)).unwrap_err();
        assert_eq!(e.rule, Rule::RdtClosId, "{id:?}");
        assert_eq!(e.subject.as_deref(), Some(id));
    }
    for id in ["c", "gold", "a.b", "...", ".x", "a-b_c", "x y", "\u{e9}"] {
        allowed(clos(id));
    }
    // (the other parts of the group are not names)
    allowed(Adjustment {
        rdt: Some(RdtEdit {
            schemata: Some(vec!["L3:0=f".into()]),
            enable_monitoring: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    });
    // and the result is held to it as well, whoever set it (a CDI device)
    let before = Spec::default();
    let after = |id: &str| Spec {
        rdt: Some(Rdt {
            clos_id: Some(id.into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (pol, f) = (Policy::default(), facts());
    assert!(kept(&pol, &f, &before, &after("gold")).is_ok());
    for id in ["", "..", "a/b"] {
        assert!(kept(&pol, &f, &before, &after(id)).is_err(), "{id:?}");
    }
    // (one that was there is not the plugin's)
    assert!(kept(&pol, &f, &after("a/b"), &after("a/b")).is_ok());
}

#[test]
fn the_cgroups_path_is_refused() {
    let a = Adjustment {
        cgroups_path: "/other".into(),
        ..Default::default()
    };
    assert_eq!(refused(a), Rule::CgroupsPath);
}

#[test]
fn the_oom_score_is_from_minus_1000_to_1000() {
    for n in [-1000, 0, 1000] {
        allowed(Adjustment {
            oom_score_adj: Some(n),
            ..Default::default()
        });
    }
    for n in [-1001, 1001, i64::MIN, i64::MAX] {
        let a = Adjustment {
            oom_score_adj: Some(n),
            ..Default::default()
        };
        assert_eq!(refused(a), Rule::OomScoreAdj, "{n}");
    }
}

#[test]
fn io_priority_scheduler_and_limits_are_allowed() {
    allowed(Adjustment {
        io_priority: Some(IoPriority {
            class: 1,
            priority: 0,
        }),
        scheduler: Some(Scheduler::default()),
        rlimits: vec![Rlimit {
            kind: "nofile".into(),
            hard: 1,
            soft: 1,
        }],
        ..Default::default()
    });
}

#[test]
fn the_flags_of_a_scheduler_and_of_a_memory_policy_are_few() {
    use velarx_nri_core::policy::MAX_FLAGS;
    let sched = |n: usize| Adjustment {
        scheduler: Some(Scheduler {
            flags: vec![7; n],
            ..Default::default()
        }),
        ..Default::default()
    };
    let policy = |n: usize| Adjustment {
        memory_policy: Some(MemoryPolicy {
            flags: vec![7; n],
            ..Default::default()
        }),
        ..Default::default()
    };
    allowed(sched(MAX_FLAGS));
    allowed(policy(MAX_FLAGS));
    assert_eq!(refused(sched(MAX_FLAGS + 1)), Rule::TooManyFlags);
    assert_eq!(refused(policy(MAX_FLAGS + 1)), Rule::TooManyFlags);
    // (before anything is decoded or applied)
    let m = merged(&[("10-p", sched(1 << 20))]).unwrap();
    assert!(velarx_nri_core::policy::check_size(&m).is_err());
}

#[test]
fn a_mount_under_a_volume_that_holds_links_closes_the_mounts_that_hold_links() {
    let mut f = facts();
    f.own_nested = Some("/data/a/b is under /data".into());
    let pol = Policy::default();
    let bind = |d: &str| Edit::Set(mount(d));
    let e = verdict(pol, &f, mounts(vec![bind("/target")])).unwrap_err();
    assert_eq!(e.rule, Rule::LinkInPath);
    // (a fresh tmpfs and a device hold no links of the volume's)
    let tmpfs = Mount {
        kind: "tmpfs".into(),
        source: "tmpfs".into(),
        options: vec![],
        ..mount("/scratch")
    };
    assert!(verdict(pol, &f, mounts(vec![Edit::Set(tmpfs.clone())])).is_ok());
    assert!(verdict(
        pol,
        &f,
        Adjustment {
            devices: vec![Edit::Set(dev("/dev/x", "c"))],
            ..Default::default()
        }
    )
    .is_ok());
    // the result
    let before = Spec {
        mounts: vec![mount("/data")],
        ..Default::default()
    };
    let mut more = before.clone();
    more.mounts.push(mount("/target"));
    assert!(kept(&pol, &f, &before, &more).is_err());
    more.mounts[1] = tmpfs;
    assert!(kept(&pol, &f, &before, &more).is_ok());
}

#[test]
fn a_mount_of_the_container_that_is_where_a_link_leads_is_judged_there() {
    let mut f = facts();
    f.own_places = [(
        "/var/run/secrets/sa".to_string(),
        "/run/secrets/sa".to_string(),
    )]
    .into();
    f.link_holders = vec![f.place("/var/run/secrets/sa")];
    f.placed = vec![f.place("/var/run/secrets/sa")];
    let pol = Policy::default();
    // (unrelated mounts and devices pass; over or under the real place do not)
    assert!(verdict(pol, &f, mounts(vec![Edit::Set(mount("/opt/x"))])).is_ok());
    for dest in ["/run/secrets/sa/x", "/run/secrets"] {
        let e = verdict(pol, &f, mounts(vec![Edit::Set(mount(dest))])).unwrap_err();
        assert_eq!(e.rule, Rule::MountUnderMount, "{dest}");
    }
    // (`/proc` at another place than its name)
    let mut f = facts();
    f.own_places = [("/proc".to_string(), "/fp".to_string())].into();
    let e = verdict(pol, &f, mounts(vec![Edit::Set(mount("/fp/sys/kernel"))])).unwrap_err();
    assert_eq!(e.rule, Rule::MountSystem);
    assert!(verdict(pol, &f, mounts(vec![Edit::Set(mount("/x"))])).is_ok());
}

#[test]
fn a_memory_policy_needs_the_runtime_to_have_it() {
    let a = Adjustment {
        memory_policy: Some(MemoryPolicy::default()),
        ..Default::default()
    };
    allowed(a.clone());
    let mut f = facts();
    f.memory_policy = false;
    let e = verdict(Policy::default(), &f, a).unwrap_err();
    assert_eq!(e.rule, Rule::MemoryPolicy);
}

#[test]
fn a_sysctl_is_one_of_the_namespaces_the_container_owns() {
    let sysctl = |k: &str| Adjustment {
        sysctl: vec![set(k, "1")],
        ..Default::default()
    };
    allowed(sysctl("net.ipv4.ip_forward"));
    allowed(sysctl("net/ipv4/ip_forward"));
    allowed(sysctl("kernel.shmmax"));
    allowed(sysctl("fs.mqueue.msg_max"));
    assert_eq!(refused(sysctl("kernel.pid_max")), Rule::Sysctl);
    assert_eq!(refused(sysctl("vm.swappiness")), Rule::Sysctl);
    assert_eq!(refused(sysctl("netx.a")), Rule::Sysctl);
    for k in ["net/../kernel/pid_max", "net..x", "net.", "net.a\0"] {
        assert_eq!(refused(sysctl(k)), Rule::Sysctl, "{k:?}");
    }
    let mut f = facts();
    f.own_net = false;
    let v = verdict(Policy::default(), &f, sysctl("net.ipv4.ip_forward"));
    assert_eq!(v.unwrap_err().rule, Rule::Sysctl);
    f.own_ipc = false;
    let v = verdict(Policy::default(), &f, sysctl("kernel.shmmax"));
    assert_eq!(v.unwrap_err().rule, Rule::Sysctl);
    // removing one is allowed whatever the namespaces
    let rm = Adjustment {
        sysctl: vec![gone("vm.swappiness")],
        ..Default::default()
    };
    assert!(verdict(Policy::default(), &f, rm).is_ok());
}

#[test]
fn net_devices_need_a_network_namespace_of_the_containers_own() {
    let a = Adjustment {
        net_devices: vec![Edit::Set(NetDevice {
            host: "eth1".into(),
            name: "n".into(),
        })],
        ..Default::default()
    };
    allowed(a.clone());
    let mut f = facts();
    f.own_net = false;
    assert_eq!(
        verdict(Policy::default(), &f, a).unwrap_err().rule,
        Rule::NetDevices
    );
    let rm = Adjustment {
        net_devices: vec![gone("eth1")],
        ..Default::default()
    };
    assert_eq!(
        verdict(Policy::default(), &f, rm).unwrap_err().rule,
        Rule::NetDevices
    );
}

#[test]
fn a_seccomp_policy_needs_the_policy_and_must_still_filter() {
    let p = |action: &str, rules: &[&str]| Adjustment {
        seccomp_policy: Some(SeccompPolicy {
            default_action: action.into(),
            syscalls: rules
                .iter()
                .map(|a| Syscall {
                    names: vec!["read".into()],
                    action: a.to_string(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let yes = Policy {
        allow_seccomp: true,
        ..Default::default()
    };
    assert_eq!(refused(p("SCMP_ACT_ERRNO", &[])), Rule::SeccompDenied);
    for a in [
        p("SCMP_ACT_ERRNO", &[]),
        p("SCMP_ACT_ALLOW", &["SCMP_ACT_ERRNO"]),
    ] {
        assert!(verdict(yes, &facts(), a).is_ok());
    }
    for a in [
        p("SCMP_ACT_ALLOW", &[]),
        p("SCMP_ACT_ALLOW", &["SCMP_ACT_ALLOW"]),
        p("SCMP_ACT_LOG", &[]),
        p("SCMP_ACT_ALLOW", &["SCMP_ACT_LOG"]),
        p("", &[]),
    ] {
        let e = verdict(yes, &facts(), a).unwrap_err();
        assert_eq!(e.rule, Rule::SeccompUnconfined);
    }
    // a listener on the host decides the calls it is notified of
    let mut l = p("SCMP_ACT_ERRNO", &["SCMP_ACT_NOTIFY"]);
    l.seccomp_policy.as_mut().unwrap().listener_path = "/run/l.sock".into();
    assert_eq!(
        verdict(yes, &facts(), l).unwrap_err().rule,
        Rule::SeccompUnconfined
    );
    // a privileged container has no filter to keep
    let mut f = facts();
    f.privileged = true;
    assert!(verdict(yes, &f, p("SCMP_ACT_ALLOW", &[])).is_ok());
}

#[test]
fn namespaces_are_refused_added_changed_or_removed() {
    let ns = |e: Edit<Namespace>| Adjustment {
        namespaces: vec![e],
        ..Default::default()
    };
    let add = Edit::Set(Namespace {
        kind: "network".into(),
        path: "/proc/1/ns/net".into(),
    });
    assert_eq!(refused(ns(add)), Rule::Namespaces);
    assert_eq!(refused(ns(gone("pid"))), Rule::Namespaces);
}

#[test]
fn a_refusal_names_the_plugin_that_owns_what_is_refused() {
    let ns = Adjustment {
        namespaces: vec![gone("pid")],
        ..Default::default()
    };
    let m = merged(&[("10-ok", annotation("a", "b")), ("20-foo", ns)]).unwrap();
    let e = check(&Policy::default(), &facts(), &m).unwrap_err();
    assert_eq!(e.plugins, ["20-foo"]);
    assert_eq!(
        e.to_string(),
        "NRI plugin 20-foo: namespaces cannot be adjusted (pid)"
    );
}

#[test]
fn the_first_rule_that_is_broken_is_the_one_told() {
    let a = Adjustment {
        annotations: vec![set("io.velarx.x", "1")],
        cgroups_path: "/x".into(),
        ..Default::default()
    };
    assert_eq!(refused(a), Rule::ReservedAnnotation);
}

#[test]
fn a_result_that_keeps_the_rules_is_told_so_and_one_that_does_not_is_not() {
    let before = Spec {
        mounts: vec![mount("/data")],
        seccomp: Seccomp::Engine,
        resources: res(|r| r.devices = vec![DeviceRule::default()]).resources,
        ..Default::default()
    };
    let pol = Policy::default();
    let f = facts();
    assert!(kept(&pol, &f, &before, &before).is_ok());
    let broken = |f: &dyn Fn(&mut Spec)| {
        let mut after = before.clone();
        f(&mut after);
        kept(&pol, &facts(), &before, &after).unwrap_err().0
    };
    assert!(broken(&|s| s.namespaces.push(Namespace::default())).contains("namespaces"));
    assert!(broken(&|s| s.cgroups_path = "/x".into()).contains("cgroups path"));
    assert!(broken(&|s| s.mounts.push(mount("/proc/x"))).contains("mount"));
    assert!(broken(&|s| s.mounts.push(mount("/img/y"))).contains("mount"));
    assert!(broken(&|s| s.mounts.push(mount("/"))).contains("mount"));
    assert!(broken(&|s| s.mounts.push(mount("/proc\0"))).contains("mount"));
    // a mount that is not the image's or the system's may go
    let mut gone = before.clone();
    gone.mounts.clear();
    assert!(kept(&pol, &f, &before, &gone).is_ok());
    let mut sys = before.clone();
    sys.mounts.push(mount("/proc"));
    assert!(kept(
        &pol,
        &f,
        &sys,
        &Spec {
            mounts: vec![],
            ..sys.clone()
        }
    )
    .is_err());
    assert!(kept(&pol, &f, &sys, &sys).is_ok());
    assert!(broken(&|s| s.resources.devices.clear()).contains("device"));
    assert!(broken(&|s| s.resources.devices.push(DeviceRule {
        allow: true,
        kind: "c".into(),
        major: None,
        minor: Some(1),
        access: "rw".into()
    }))
    .contains("wildcard"));
    assert!(broken(&|s| s.seccomp = Seccomp::None).contains("seccomp"));
    assert!(broken(&|s| s.seccomp = Seccomp::Policy(SeccompPolicy::default())).contains("seccomp"));
    assert!(broken(&|s| {
        s.annotations.insert("run.oci.x".into(), "1".into());
    })
    .contains("annotation"));
    assert!(broken(&|s| {
        s.resources
            .unified
            .insert("cgroup.procs".into(), "1".into());
    })
    .contains("cgroup file"));
    let mut after = before.clone();
    after.net_devices.insert("a".into(), "b".into());
    assert!(kept(&pol, &f, &before, &after).is_ok());
    let host_net = Facts {
        own_net: false,
        ..f.clone()
    };
    assert!(kept(&pol, &host_net, &before, &after).is_err());
    let no_hooks = Policy {
        allow_hooks: false,
        ..pol
    };
    let mut hooked = before.clone();
    hooked.hooks.poststop.push(Hook {
        path: "/usr/bin/true".into(),
        ..Hook::default()
    });
    assert!(kept(&pol, &f, &before, &hooked).is_ok());
    assert!(kept(&no_hooks, &f, &before, &hooked).is_err());
    // a privileged container may lose its filter and have any mount
    let privileged = Facts {
        privileged: true,
        ..f.clone()
    };
    let mut after = before.clone();
    after.seccomp = Seccomp::None;
    after.mounts.push(mount("/proc/x"));
    assert!(kept(&pol, &privileged, &before, &after).is_ok());
}

#[test]
fn what_is_new_in_the_result_is_held_to_the_rules_of_what_a_plugin_adds() {
    let before = Spec {
        mounts: vec![mount("/data")],
        devices: vec![dev("/dev/null", "c")],
        ..Default::default()
    };
    let (pol, f) = (Policy::default(), facts());
    let with = |f: &dyn Fn(&mut Spec)| {
        let mut after = before.clone();
        f(&mut after);
        after
    };
    let why = |edit: &dyn Fn(&mut Spec)| kept(&pol, &facts(), &before, &with(edit)).unwrap_err().0;
    // a mount of another type or of a relative source
    let mut odd = mount("/mnt/x");
    odd.kind = "overlay".into();
    assert!(why(&|s| s.mounts.push(odd.clone())).contains("bind or a tmpfs"));
    let mut relative = mount("/mnt/x");
    relative.source = "host".into();
    assert!(why(&|s| s.mounts.push(relative.clone())).contains("bind or a tmpfs"));
    let mut tmpfs = mount("/mnt/x");
    tmpfs.kind = "tmpfs".into();
    tmpfs.source = "tmpfs".into();
    tmpfs.options.clear();
    assert!(kept(&pol, &f, &before, &with(&|s| s.mounts.push(tmpfs.clone()))).is_ok());
    // devices
    for path in ["/proc/x", "/sys/x", "/img/x", "/", "dev/x", "/dev/x\0"] {
        assert!(
            why(&|s| s.devices.push(dev(path, "c"))).contains("device"),
            "{path:?}"
        );
    }
    assert!(why(&|s| s.devices.push(dev("/dev/x", "x"))).contains("device"));
    let mut negative = dev("/dev/x", "c");
    negative.major = -1;
    assert!(why(&|s| s.devices.push(negative.clone())).contains("device"));
    assert!(kept(
        &pol,
        &f,
        &before,
        &with(&|s| s.devices.push(dev("/dev/x", "c")))
    )
    .is_ok());
    // a privileged container may have a device of /proc (as it may mount there)
    let privileged = Facts {
        privileged: true,
        ..f.clone()
    };
    assert!(kept(
        &pol,
        &privileged,
        &before,
        &with(&|s| s.devices.push(dev("/proc/x", "c")))
    )
    .is_ok());
    // a hook of a relative path, when hooks are allowed
    let hook = |path: &str| Hook {
        path: path.into(),
        ..Hook::default()
    };
    assert!(why(&|s| s.hooks.poststop.push(hook("true"))).contains("hook"));
    assert!(why(&|s| s.hooks.prestart.push(hook("/x\0"))).contains("hook"));
    assert!(kept(
        &pol,
        &f,
        &before,
        &with(&|s| s.hooks.poststop.push(hook("/bin/true")))
    )
    .is_ok());
}

#[test]
fn a_path_with_a_link_of_the_image_in_it_is_refused() {
    use std::collections::BTreeMap;
    let mut f = facts();
    // (the engine found a link in these, as it is the first of each)
    f.linked = BTreeMap::from([
        ("/alias".to_string(), "/alias".to_string()),
        ("/alias/x".to_string(), "/alias".to_string()),
        ("/p/sys".to_string(), "/p".to_string()),
        ("/p/null".to_string(), "/p".to_string()),
    ]);
    fn v(f: &Facts, dest: &str) -> Result<(), Refusal> {
        verdict(Policy::default(), f, mounts(vec![Edit::Set(mount(dest))]))
    }
    for dest in ["/alias/x", "/alias", "/alias//x", "/p/sys", "/alias/"] {
        let e = v(&f, dest).unwrap_err();
        assert_eq!(e.rule, Rule::LinkInPath, "{dest}");
        assert!(e.to_string().contains("is a symbolic link"), "{e}");
    }
    let e = v(&f, "/p/sys").unwrap_err();
    assert!(e.to_string().contains("/p is a symbolic link"), "{e}");
    // (a path with none is as it says)
    assert!(v(&f, "/elsewhere").is_ok());
    // a removal and a device node, the same
    let removal = verdict(
        Policy::default(),
        &f,
        mounts(vec![Edit::Remove("/alias/x".into())]),
    );
    assert_eq!(removal.unwrap_err().rule, Rule::LinkInPath);
    let node = |path: &str| {
        verdict(
            Policy::default(),
            &f,
            Adjustment {
                devices: vec![Edit::Set(dev(path, "c"))],
                ..Default::default()
            },
        )
    };
    assert_eq!(node("/p/null").unwrap_err().rule, Rule::LinkInPath);
    assert!(node("/q/null").is_ok());
    // and the result is held to the same
    let before = Spec::default();
    for (mounts, devices) in [
        (vec![mount("/p/sys")], vec![]),
        (vec![], vec![dev("/p/null", "c")]),
    ] {
        let after = Spec {
            mounts,
            devices,
            ..Default::default()
        };
        assert!(kept(&Policy::default(), &f, &before, &after).is_err());
    }
}

#[test]
fn a_mount_of_the_container_at_a_path_with_a_link_in_it_closes_the_mounts_and_devices() {
    // (/proc is a link of the image to /fp: procfs is at /fp, and the text
    // of a path says nothing of whether it is under it)
    let mut f = facts();
    f.own_linked = Some("/proc".into());
    let pol = Policy::default();
    let e = verdict(pol, &f, mounts(vec![Edit::Set(mount("/fp/sys/kernel"))])).unwrap_err();
    assert_eq!(e.rule, Rule::LinkInPath);
    assert!(e.to_string().contains("/proc"), "{e}");
    for adj in [
        mounts(vec![Edit::Remove("/x".into())]),
        Adjustment {
            devices: vec![Edit::Set(dev("/dev/x", "c"))],
            ..Default::default()
        },
    ] {
        assert_eq!(verdict(pol, &f, adj).unwrap_err().rule, Rule::LinkInPath);
    }
    // (nothing asked, nothing refused)
    assert!(verdict(pol, &f, Adjustment::default()).is_ok());
    // the result: what the container had is what it has
    let before = Spec {
        mounts: vec![mount("/vol")],
        devices: vec![dev("/dev/null", "c")],
        ..Default::default()
    };
    assert!(kept(&pol, &f, &before, &before).is_ok());
    let mut more = before.clone();
    more.mounts.push(mount("/fp/sys/kernel"));
    assert!(kept(&pol, &f, &before, &more).is_err());
    let mut fewer = before.clone();
    fewer.devices.clear();
    assert!(kept(&pol, &f, &before, &fewer).is_err());
    f.own_linked = None;
    assert!(kept(&pol, &f, &before, &more).is_ok());
}

fn updates_of(f: impl FnOnce(&mut Resources)) -> Updates {
    let mut u = Updates::new(None);
    let mut upd = Update {
        container: "other".into(),
        ..Default::default()
    };
    f(&mut upd.resources);
    u.merge("10-p", &[upd]).unwrap();
    u
}

#[test]
fn the_updates_of_other_containers_have_the_rules_of_resources() {
    use velarx_nri_core::policy::check_update;
    let verdict = |facts: &Facts, f: &dyn Fn(&mut Resources)| check_update(facts, &updates_of(f));
    let f = facts();
    assert!(verdict(&f, &|r| {
        r.cpu.cpus = "0-1".into();
        r.memory.limit = Some(1);
        r.pids = Some(-1);
        r.unified.insert("cpu.max".into(), "1".into());
    })
    .is_ok());
    let e = verdict(&f, &|r| {
        r.unified.insert("cgroup.procs".into(), "1".into());
    })
    .unwrap_err();
    assert_eq!(e.rule, Rule::UnifiedFile);
    assert_eq!(e.plugins, ["10-p"]);
    assert_eq!(
        verdict(&f, &|r| r.pids = Some(-2)).unwrap_err().rule,
        Rule::PidsLimit
    );
    assert_eq!(
        verdict(&f, &|r| r.blockio_class = Some("g".into()))
            .unwrap_err()
            .rule,
        Rule::Class
    );
    assert_eq!(
        verdict(&f, &|r| r.devices = vec![DeviceRule::default()])
            .unwrap_err()
            .rule,
        Rule::DeviceRules
    );
    let hp = |r: &mut Resources| {
        r.hugepage_limits = vec![Hugepage {
            page_size: "2MB".into(),
            limit: 1,
        }]
    };
    assert!(verdict(&f, &hp).is_ok());
    let no_hugetlb = Facts {
        hugetlb: false,
        ..f
    };
    assert_eq!(verdict(&no_hugetlb, &hp).unwrap_err().rule, Rule::Hugepages);
}

#[test]
fn a_dot_or_dot_dot_in_the_destination_of_a_mount_or_a_device_is_refused() {
    // (the runtime follows the links of the container before it applies a
    // `..`: with `/l` a link into a mount of the image, `/l/../marker` is
    // not `/marker`, and the text of the check is not where it goes)
    for d in [
        "/l/../marker",
        "/a/../b",
        "/a/./b",
        "/a/..",
        "/./a",
        "/a/b/../../c",
        "/..",
    ] {
        assert_eq!(
            refused(mounts(vec![Edit::Set(mount(d))])),
            Rule::MountDestination,
            "{d:?}"
        );
        assert_eq!(
            refused(mounts(vec![Edit::Remove(d.into())])),
            Rule::MountDestination,
            "{d:?} removed"
        );
        assert_eq!(
            refused(Adjustment {
                devices: vec![Edit::Set(dev(d, "c"))],
                ..Default::default()
            }),
            Rule::DevicePath,
            "{d:?}"
        );
        let (pol, f) = (Policy::default(), facts());
        let added = Spec {
            mounts: vec![mount(d)],
            devices: vec![dev(d, "c")],
            ..Default::default()
        };
        assert!(kept(&pol, &f, &Spec::default(), &added).is_err(), "{d:?}");
    }
    // names that merely contain dots are names
    for d in ["/a/.b", "/a/b..c", "/a/...", "/..a/b", "/a//b", "/a/b/"] {
        allowed(mounts(vec![Edit::Set(mount(d))]));
    }
}

#[test]
fn nothing_is_mounted_under_a_mount_that_may_hold_links() {
    let (pol, mut f) = (Policy::default(), facts());
    f.link_holders = vec!["/vol".into()];
    fn v(f: &Facts, adj: Adjustment) -> Option<Rule> {
        verdict(Policy::default(), f, adj).err().map(|r| r.rule)
    }
    // under a volume of the container, the one of a plugin, a device too
    assert_eq!(
        v(&f, mounts(vec![Edit::Set(mount("/vol/l/m2"))])),
        Some(Rule::MountUnderMount)
    );
    assert_eq!(
        v(
            &f,
            mounts(vec![Edit::Set(mount("/a")), Edit::Set(mount("/a/l/m2"))])
        ),
        Some(Rule::MountUnderMount)
    );
    assert_eq!(
        v(
            &f,
            Adjustment {
                devices: vec![Edit::Set(dev("/vol/d", "c"))],
                ..Default::default()
            }
        ),
        Some(Rule::MountUnderMount)
    );
    // and at or under a link the runtime makes in /dev
    for d in ["/dev/fd/3", "/dev/stdout", "/dev/ptmx", "/dev/core"] {
        assert_eq!(
            v(&f, mounts(vec![Edit::Set(mount(d))])),
            Some(Rule::MountUnderMount),
            "{d}"
        );
    }
    // not at it, not beside it, not under a fresh tmpfs or the standard
    // places, and the order of the entries does not matter
    assert_eq!(v(&f, mounts(vec![Edit::Set(mount("/vol"))])), None);
    assert_eq!(v(&f, mounts(vec![Edit::Set(mount("/volume/x"))])), None);
    let tmpfs = Mount {
        kind: "tmpfs".into(),
        source: "tmpfs".into(),
        options: vec![],
        ..mount("/t")
    };
    assert_eq!(
        v(&f, mounts(vec![Edit::Set(tmpfs), Edit::Set(mount("/t/x"))])),
        None
    );
    assert_eq!(v(&f, mounts(vec![Edit::Set(mount("/dev/nri0"))])), None);
    // the result: the same, for what CDI added, whatever the order
    let before = Spec {
        mounts: vec![mount("/vol"), mount("/proc")],
        ..Default::default()
    };
    let with = |m: Mount| Spec {
        mounts: [before.mounts.clone(), vec![m]].concat(),
        ..before.clone()
    };
    assert!(kept(&pol, &f, &before, &with(mount("/vol/l/m2"))).is_err());
    let mut reordered = with(mount("/vol/l/m2"));
    reordered.mounts.rotate_right(1);
    assert!(kept(&pol, &f, &before, &reordered).is_err());
    assert!(kept(&pol, &f, &before, &with(mount("/other/m2"))).is_ok());
    let mut node = before.clone();
    node.devices.push(dev("/vol/l/d", "c"));
    assert!(kept(&pol, &f, &before, &node).is_err());
    // (a volume the container had under another is not the plugin's)
    let nested = Spec {
        mounts: vec![mount("/vol"), mount("/vol/sub")],
        ..Default::default()
    };
    assert!(kept(&pol, &f, &nested, &nested).is_ok());
}

/// The container's own mounts, as the runtime makes them, and a bind of a
/// host directory in place of one of them (the directory holds links the
/// runtime follows).
fn standard_spec() -> Spec {
    let fresh = |dest: &str, kind: &str| Mount {
        destination: dest.into(),
        kind: kind.into(),
        source: kind.into(),
        options: vec![],
    };
    Spec {
        mounts: vec![
            fresh("/proc", "proc"),
            fresh("/dev", "tmpfs"),
            fresh("/dev/pts", "devpts"),
            fresh("/dev/shm", "tmpfs"),
            fresh("/dev/mqueue", "mqueue"),
            fresh("/sys", "sysfs"),
            mount("/vol"),
        ],
        devices: vec![dev("/dev/null", "c")],
        ..Default::default()
    }
}

#[test]
fn a_bind_at_a_standard_place_is_a_mount_that_holds_links() {
    let mut f = facts();
    f.privileged = true;
    let before = standard_spec();
    f.link_holders = vec!["/vol".into(), "/dev/shm".into()];
    f.placed = before
        .mounts
        .iter()
        .map(|m| m.destination.clone())
        .collect();
    // the fresh mounts of the runtime do not hold links, but what is at
    // /dev/shm does (the engine makes it a bind of the pod's shared memory)
    for m in &before.mounts {
        let want = matches!(m.destination.as_str(), "/dev/shm" | "/vol");
        assert_eq!(holds_links(m), want, "{}", m.destination);
    }
    for dest in [
        "/dev",
        "/dev/shm",
        "/dev/pts",
        "/dev/mqueue",
        "/proc",
        "/sys",
        "/dev//shm/",
        "/dev/./pts",
    ] {
        let clean = velarx_nri_core::path::clean(dest);
        let bind = mount(dest);
        assert!(holds_links(&bind), "{dest}");
        let under = format!("{clean}/l/m2");
        // as a request: the bind and, under it, a mount or a device
        for adj in [
            mounts(vec![Edit::Set(bind.clone()), Edit::Set(mount(&under))]),
            Adjustment {
                mounts: vec![Edit::Set(bind.clone())],
                devices: vec![Edit::Set(dev(&format!("{clean}/d"), "c"))],
                ..Default::default()
            },
        ] {
            let at = dest.contains("..") || dest.contains("/./");
            let v = verdict(Policy::default(), &f, adj).err().map(|r| r.rule);
            // (a path with a dot component is refused for that)
            assert!(
                v == Some(Rule::MountUnderMount) || (at && v == Some(Rule::MountDestination)),
                "{dest}: {v:?}"
            );
        }
        // as a result: what was there, a bind in its place, and a mount or
        // a device under it
        let mut after = before.clone();
        after.mounts.retain(|m| m.destination != clean);
        after.mounts.push(Mount {
            destination: dest.into(),
            ..bind.clone()
        });
        let mut with_mount = after.clone();
        with_mount.mounts.push(mount(&under));
        let mut with_device = after.clone();
        with_device.devices.push(dev(&format!("{clean}/d"), "c"));
        for (what, a) in [("mount", with_mount), ("device", with_device)] {
            assert!(
                kept(&Policy::default(), &f, &before, &a).is_err(),
                "{dest}: a {what} under the bind"
            );
        }
    }
    // a tmpfs a plugin puts at /dev/shm holds links as well: it becomes the
    // bind of the pod's shared memory after the policy
    let tmpfs = |dest: &str| Mount {
        kind: "tmpfs".into(),
        source: "tmpfs".into(),
        options: vec![],
        ..mount(dest)
    };
    assert!(holds_links(&tmpfs("/dev//shm")));
    assert!(!holds_links(&tmpfs("/dev/pts")));
    assert_eq!(
        verdict(
            Policy::default(),
            &f,
            mounts(vec![
                Edit::Set(tmpfs("/dev/shm")),
                Edit::Set(mount("/dev/shm/x"))
            ])
        )
        .err()
        .map(|r| r.rule),
        Some(Rule::MountUnderMount)
    );
    // (the type that is fresh but with the option `bind` is a bind)
    let mut optioned = tmpfs("/dev/pts");
    optioned.options = vec!["rbind".into()];
    assert!(holds_links(&optioned));
}

#[test]
fn a_mount_the_container_has_is_not_put_under_a_mount_a_plugin_adds() {
    let (pol, mut f) = (Policy::default(), facts());
    let before = Spec {
        mounts: vec![mount("/data/cache")],
        devices: vec![dev("/data/dev0", "c")],
        ..Default::default()
    };
    f.placed = vec!["/data/cache".into(), "/data/dev0".into()];
    // a bind at /data, whose own /data/cache is a link the runtime follows
    // (it makes the shallower mount first)
    let over = mounts(vec![Edit::Set(mount("/data"))]);
    assert_eq!(
        verdict(Policy::default(), &f, over).err().map(|r| r.rule),
        Some(Rule::MountUnderMount)
    );
    let mut after = before.clone();
    after.mounts.push(mount("/data"));
    assert!(kept(&pol, &f, &before, &after).is_err());
    // the device node the container has, too
    let mut node = Spec {
        devices: before.devices.clone(),
        ..Default::default()
    };
    node.mounts.push(mount("/data"));
    assert!(kept(&pol, &f, &node, &node).is_ok(), "(its own)");
    assert!(kept(
        &pol,
        &f,
        &Spec {
            devices: node.devices.clone(),
            ..Default::default()
        },
        &node
    )
    .is_err());
    // a mount that holds no links does not; one beside, or over (not under)
    // does not either
    let tmpfs = Mount {
        kind: "tmpfs".into(),
        source: "tmpfs".into(),
        options: vec![],
        ..mount("/data")
    };
    after.mounts.pop();
    after.mounts.push(tmpfs);
    assert!(kept(&pol, &f, &before, &after).is_ok());
    let mut beside = before.clone();
    beside.mounts.push(mount("/data2"));
    assert!(kept(&pol, &f, &before, &beside).is_ok());
    let mut above = before.clone();
    above.mounts.push(mount("/data/cache/sub"));
    assert!(kept(&pol, &f, &before, &above).is_err(), "under a volume");
    // what the container had stays where it was, with or without the holder
    assert!(kept(&pol, &f, &before, &before).is_ok());
}

#[test]
fn an_adjustment_has_a_number_of_mounts_and_devices_a_check_can_afford() {
    let f = facts();
    let many = |n: usize| Adjustment {
        mounts: (0..n)
            .map(|i| Edit::Set(mount(&format!("/m{i}"))))
            .collect(),
        devices: vec![Edit::Set(dev("/dev/d", "c"))],
        ..Default::default()
    };
    let v = |adj| verdict(Policy::default(), &f, adj).err().map(|r| r.rule);
    assert_eq!(v(many(4095)), None);
    assert_eq!(v(many(4096)), Some(Rule::TooMany));
    assert!(
        velarx_nri_core::policy::check_size(&merged(&[("10-p", many(4096))]).unwrap()).is_err()
    );
    assert!(velarx_nri_core::policy::check_size(&merged(&[("10-p", many(4095))]).unwrap()).is_ok());
    // exactly 4096 mounts are accepted, and 4097 are not (devices count too)
    let only = |n: usize| Adjustment {
        mounts: (0..n)
            .map(|i| Edit::Set(mount(&format!("/m{i}"))))
            .collect(),
        ..Default::default()
    };
    assert_eq!(v(only(4096)), None);
    assert_eq!(v(only(4097)), Some(Rule::TooMany));
    let both = |m: usize, d: usize| Adjustment {
        devices: (0..d)
            .map(|i| Edit::Set(dev(&format!("/dev/d{i}"), "c")))
            .collect(),
        ..only(m)
    };
    assert_eq!(v(both(2048, 2048)), None);
    assert_eq!(v(both(2048, 2049)), Some(Rule::TooMany));
    let m4096 = merged(&[("10-p", only(4096))]).unwrap();
    assert!(velarx_nri_core::policy::check_size(&m4096).is_ok());
    let m4097 = merged(&[("10-p", only(4097))]).unwrap();
    assert!(velarx_nri_core::policy::check_size(&m4097).is_err());
    // the result of too many (a CDI device adds them) is refused too
    let after = Spec {
        mounts: (0..4097).map(|i| mount(&format!("/m{i}"))).collect(),
        ..Default::default()
    };
    assert!(kept(&Policy::default(), &f, &Spec::default(), &after).is_err());
    // and the application of that many is quick (linear)
    let mut spec = Spec::default();
    let t = std::time::Instant::now();
    velarx_nri_core::apply(&mut spec, &many(4095));
    assert_eq!(spec.mounts.len(), 4095);
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn schemata_are_not_written_when_the_groups_are_not_known() {
    let (pol, mut f) = (Policy::default(), facts());
    f.resctrl_unknown = true;
    let edit = |schemata: bool| Adjustment {
        rdt: Some(RdtEdit {
            clos_id: Some("gold".into()),
            schemata: schemata.then(|| vec!["L3:0=f".to_string()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        verdict(pol, &f, edit(true)).err().map(|r| r.rule),
        Some(Rule::RdtClosId)
    );
    assert!(verdict(pol, &f, edit(false)).is_ok());
    let rdt = |schemata: bool| Spec {
        rdt: Some(Rdt {
            clos_id: Some("gold".into()),
            schemata: schemata.then(|| vec!["L3:0=f".to_string()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(kept(&pol, &f, &Spec::default(), &rdt(true)).is_err());
    assert!(kept(&pol, &f, &Spec::default(), &rdt(false)).is_ok());
    // a name the engine can extend with the id of a container
    f.resctrl_unknown = false;
    let long = |n: usize| Adjustment {
        rdt: Some(RdtEdit {
            clos_id: Some("g".repeat(n)),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(verdict(pol, &f, long(128)).is_ok());
    assert!(verdict(pol, &f, long(129)).is_err());
}

#[test]
fn the_supplementary_groups_of_a_cdi_device_are_not_a_plugins_to_add() {
    let (pol, f) = (Policy::default(), facts());
    let groups = |g: &[u32]| Spec {
        additional_gids: g.to_vec(),
        ..Default::default()
    };
    assert!(kept(&pol, &f, &groups(&[5]), &groups(&[5])).is_ok());
    assert!(kept(&pol, &f, &groups(&[5, 6]), &groups(&[6])).is_ok());
    assert!(kept(&pol, &f, &groups(&[]), &groups(&[44])).is_err());
    assert!(kept(&pol, &f, &groups(&[5]), &groups(&[5, 44])).is_err());
}

#[test]
fn schemata_are_written_to_a_new_group_of_a_plain_name_only() {
    let (pol, mut f) = (Policy::default(), facts());
    f.resctrl_groups = vec!["shared".into(), "mon_groups".into()];
    let rdt = |id: Option<&str>, schemata: bool, l3: bool| Spec {
        rdt: Some(Rdt {
            clos_id: id.map(str::to_string),
            schemata: schemata.then(|| vec!["L3:0=f".to_string()]),
            l3_cache_schema: l3.then(|| "L3:0=f".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let none = Spec::default();
    // the names of resctrl and the groups that exist, with schemata
    for id in [
        "info",
        "mon_groups",
        "tasks",
        "schemata",
        "shared",
        "/",
        "a/b",
    ] {
        for (s, l3) in [(true, false), (false, true)] {
            assert!(
                kept(&pol, &f, &none, &rdt(Some(id), s, l3)).is_err(),
                "{id}"
            );
        }
    }
    // the same names, without schemata, are for the names of resctrl only
    assert!(kept(&pol, &f, &none, &rdt(Some("shared"), false, false)).is_ok());
    assert!(kept(&pol, &f, &none, &rdt(Some("info"), false, false)).is_err());
    // a new group, and one with no name (the engine names it), are fine
    assert!(kept(&pol, &f, &none, &rdt(Some("gold"), true, true)).is_ok());
    assert!(kept(&pol, &f, &none, &rdt(None, true, false)).is_ok());
    // the group of the pod's own CDI device is `/`: a plugin changing
    // anything of the group with schemata in it is refused, though it did
    // not change the name; the group left alone is not the plugin's
    let pod = rdt(Some("/"), true, false);
    assert!(kept(&pol, &f, &pod, &pod).is_ok());
    let mut changed = pod.clone();
    changed.rdt.as_mut().unwrap().schemata = Some(vec!["L3:0=1".into()]);
    assert!(kept(&pol, &f, &pod, &changed).is_err());
    let mut monitored = pod.clone();
    monitored.rdt.as_mut().unwrap().enable_monitoring = Some(true);
    assert!(kept(&pol, &f, &pod, &monitored).is_err());
    // the check of the adjustment: the name of the group named with schemata
    let edit = |id: &str| Adjustment {
        rdt: Some(RdtEdit {
            clos_id: Some(id.into()),
            schemata: Some(vec!["L3:0=f".into()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    for id in ["info", "shared"] {
        let e = verdict(pol, &f, edit(id)).unwrap_err();
        assert_eq!(e.rule, Rule::RdtClosId, "{id}");
    }
    assert!(verdict(pol, &f, edit("gold")).is_ok());
}

#[test]
fn a_mount_that_goes_leaves_nothing_under_it_in_the_image() {
    let (pol, f) = (Policy::default(), facts());
    let tmpfs = |d: &str| Mount {
        kind: "tmpfs".into(),
        source: "tmpfs".into(),
        options: vec![],
        ..mount(d)
    };
    let before = Spec {
        mounts: vec![tmpfs("/dev"), tmpfs("/dev/shm"), mount("/data")],
        devices: vec![dev("/dev/null", "c")],
        ..Default::default()
    };
    let without = |dest: &str| Spec {
        mounts: before
            .mounts
            .iter()
            .filter(|m| m.destination != dest)
            .cloned()
            .collect(),
        ..before.clone()
    };
    let why = |after: &Spec| kept(&pol, &f, &before, after).err().map(|v| v.0);
    // /dev goes, with /dev/shm and a node under it: they would be made in
    // the /dev of the image, in the links of which the checks did not look
    assert_eq!(
        why(&without("/dev")),
        Some("a mount went that mounts or devices of the container are under")
    );
    // a mount with nothing under it goes
    assert_eq!(why(&without("/dev/shm")), None);
    assert_eq!(why(&without("/data")), None);
    // one that is replaced by another stays a mount
    let mut replaced = without("/dev");
    replaced.mounts.push(Mount {
        options: vec!["nosuid".into()],
        ..tmpfs("/dev")
    });
    assert_eq!(why(&replaced), None);
    // a device under it, with nothing else of the container there
    let mut under = without("/dev");
    under.mounts = vec![mount("/data")];
    under.devices = vec![dev("/dev/zero", "c")];
    assert!(kept(&pol, &f, &before, &under).is_err());
    // nothing is under a /dev that has nothing under it
    let alone = Spec {
        mounts: vec![tmpfs("/dev")],
        ..Default::default()
    };
    assert!(kept(&pol, &f, &alone, &Spec::default()).is_ok());
}
