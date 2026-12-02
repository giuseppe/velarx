// SPDX-License-Identifier: Apache-2.0
//! The application of an adjustment: the order and the rules of nri's
//! `generate.Adjust`, field by field.

mod common;

use common::*;
use velarx_nri_core::*;

fn applied(spec: Spec, adj: Adjustment) -> Spec {
    let mut s = spec;
    apply(&mut s, &adj);
    s
}

fn dests(s: &Spec) -> Vec<&str> {
    s.mounts.iter().map(|m| m.destination.as_str()).collect()
}

#[test]
fn the_empty_adjustment_changes_nothing() {
    let spec = Spec {
        annotations: [("a".to_string(), "b".to_string())].into(),
        env: vec!["A=1".into(), "noequals".into()],
        args: vec!["x".into()],
        mounts: vec![mount("/z"), mount("/a")],
        rlimits: vec![Rlimit {
            kind: "nofile".into(),
            hard: 1,
            soft: 1,
        }],
        devices: vec![dev("/dev/x", "c")],
        cgroups_path: "/p".into(),
        oom_score_adj: Some(5),
        seccomp: Seccomp::Engine,
        ..Default::default()
    };
    assert_eq!(applied(spec.clone(), Adjustment::default()), spec);
}

#[test]
fn annotations_are_set_and_removed() {
    let mut spec = Spec::default();
    spec.annotations.insert("keep".into(), "1".into());
    spec.annotations.insert("drop".into(), "1".into());
    let adj = Adjustment {
        annotations: vec![
            set("new", "2"),
            set("keep", "3"),
            gone("drop"),
            gone("absent"),
        ],
        ..Default::default()
    };
    let got = applied(spec, adj);
    let want: std::collections::BTreeMap<String, String> = [
        ("keep".to_string(), "3".to_string()),
        ("new".to_string(), "2".to_string()),
    ]
    .into();
    assert_eq!(got.annotations, want);
}

#[test]
fn an_environment_variable_is_replaced_where_it_is_and_new_ones_come_last() {
    let spec = Spec {
        env: vec!["A=1".into(), "B=2".into(), "C=3".into()],
        ..Default::default()
    };
    let adj = Adjustment {
        env: vec![set("Z", "9"), set("B", "20"), gone("C"), set("Y", "8")],
        ..Default::default()
    };
    assert_eq!(applied(spec, adj).env, ["A=1", "B=20", "Z=9", "Y=8"]);
}

#[test]
fn an_entry_of_the_environment_without_an_equal_sign_is_kept() {
    // nri's generator drops it when it changes anything
    let spec = Spec {
        env: vec!["odd".into(), "A=1".into()],
        ..Default::default()
    };
    let adj = Adjustment {
        env: vec![set("A", "2")],
        ..Default::default()
    };
    assert_eq!(applied(spec, adj).env, ["odd", "A=2"]);
}

#[test]
fn a_value_with_an_equal_sign_and_an_empty_value_are_kept_whole() {
    let spec = Spec {
        env: vec!["A=x=y".into(), "E=".into()],
        ..Default::default()
    };
    let adj = Adjustment {
        env: vec![set("B", "p=q")],
        ..Default::default()
    };
    assert_eq!(applied(spec, adj).env, ["A=x=y", "E=", "B=p=q"]);
}

#[test]
fn a_variable_that_is_twice_in_the_environment_is_once_after_a_change_to_it() {
    let spec = Spec {
        env: vec!["A=1".into(), "B=1".into(), "A=2".into()],
        ..Default::default()
    };
    let adj = Adjustment {
        env: vec![set("A", "3")],
        ..Default::default()
    };
    assert_eq!(applied(spec, adj).env, ["A=3", "B=1"]);
}

#[test]
fn arguments_are_replaced_and_an_empty_list_is_no_change() {
    let spec = Spec {
        args: vec!["a".into()],
        ..Default::default()
    };
    let args = |v: &[&str]| Adjustment {
        args: Some(Args {
            replace: false,
            args: v.iter().map(|s| s.to_string()).collect(),
        }),
        ..Default::default()
    };
    assert_eq!(applied(spec.clone(), args(&["x", "y"])).args, ["x", "y"]);
    assert_eq!(applied(spec, args(&[])).args, ["a"]);
}

#[test]
fn hooks_are_added_after_the_hooks_there() {
    let hook = |p: &str| Hook {
        path: p.into(),
        ..Default::default()
    };
    let mut spec = Spec::default();
    spec.hooks.poststop = vec![hook("/old")];
    let mut adj = Adjustment::default();
    adj.hooks.poststop = vec![hook("/new")];
    adj.hooks.create_runtime = vec![hook("/cr")];
    let got = applied(spec, adj);
    assert_eq!(
        got.hooks
            .poststop
            .iter()
            .map(|h| h.path.as_str())
            .collect::<Vec<_>>(),
        ["/old", "/new"]
    );
    assert_eq!(got.hooks.create_runtime.len(), 1);
}

#[test]
fn mounts_replace_by_destination_and_are_sorted_by_depth() {
    let spec = spec_with_mounts(&["/z", "/a/b/c", "/proc"]);
    let mut replaced = mount("/z");
    replaced.source = "/other".into();
    let adj = Adjustment {
        mounts: vec![Edit::Set(replaced), Edit::Set(mount("/a/b")), gone("/proc")],
        ..Default::default()
    };
    let got = applied(spec, adj);
    assert_eq!(dests(&got), ["/z", "/a/b", "/a/b/c"]);
    assert_eq!(got.mounts[0].source, "/other");
}

#[test]
fn the_mounts_are_left_in_their_order_when_nothing_is_adjusted() {
    let spec = spec_with_mounts(&["/z", "/a"]);
    let got = applied(spec, annotation("a", "b"));
    assert_eq!(dests(&got), ["/z", "/a"]);
}

#[test]
fn the_depth_of_a_mount_is_that_of_its_clean_destination() {
    let spec = spec_with_mounts(&["/x//y", "/q"]);
    let adj = Adjustment {
        mounts: vec![Edit::Set(mount("/a/./b/../c"))],
        ..Default::default()
    };
    // /x//y and /a/./b/../c are two deep, /q is one; the new one is written
    // clean, and the two of one depth keep their order
    assert_eq!(dests(&applied(spec, adj)), ["/q", "/x//y", "/a/c"]);
}

#[test]
fn mounts_of_one_depth_keep_their_order() {
    let spec = spec_with_mounts(&["/z", "/m", "/a"]);
    let adj = Adjustment {
        mounts: vec![Edit::Set(mount("/k")), Edit::Set(mount("/b/c"))],
        ..Default::default()
    };
    assert_eq!(dests(&applied(spec, adj)), ["/z", "/m", "/a", "/k", "/b/c"]);
}

#[test]
fn a_mount_set_with_an_unclean_destination_replaces_the_one_there() {
    let spec = spec_with_mounts(&["/dev/pts", "/data"]);
    let mut pts = mount("/dev/pts/");
    pts.source = "/other".into();
    let adj = Adjustment {
        mounts: vec![Edit::Set(pts), Edit::Set(mount("/data//")), gone("/data/")],
        ..Default::default()
    };
    let got = applied(spec, adj);
    assert_eq!(dests(&got), ["/dev/pts"]);
    assert_eq!(got.mounts[0].source, "/other");
}

#[test]
fn the_last_edit_of_a_destination_counts_whatever_its_spelling() {
    let adj = Adjustment {
        mounts: vec![Edit::Set(mount("/data//")), Edit::Set(mount("/data"))],
        ..Default::default()
    };
    assert_eq!(dests(&applied(Spec::default(), adj)), ["/data"]);
}

#[test]
fn a_device_is_added_with_a_cgroup_rule_for_its_numbers_only() {
    let adj = Adjustment {
        devices: vec![Edit::Set(dev("/dev/c", "c")), Edit::Set(dev("/dev/b", "b"))],
        ..Default::default()
    };
    let got = applied(Spec::default(), adj);
    assert_eq!(got.devices.len(), 2);
    let rules = &got.resources.devices;
    assert_eq!(rules.len(), 2);
    for r in rules {
        assert_eq!((r.allow, r.major, r.minor), (true, Some(1), Some(3)));
    }
    assert_eq!(
        (rules[0].kind.as_str(), rules[0].access.as_str()),
        ("c", "rw")
    );
    assert_eq!(
        (rules[1].kind.as_str(), rules[1].access.as_str()),
        ("b", "rwm")
    );
}

#[test]
fn a_device_is_replaced_and_removed_by_its_path() {
    let spec = Spec {
        devices: vec![dev("/dev/a", "c"), dev("/dev/b", "c")],
        ..Default::default()
    };
    let mut newer = dev("/dev/a", "b");
    newer.minor = 9;
    let adj = Adjustment {
        devices: vec![Edit::Set(newer), gone("/dev/b")],
        ..Default::default()
    };
    let got = applied(spec, adj);
    assert_eq!(got.devices.len(), 1);
    assert_eq!(
        (got.devices[0].kind.as_str(), got.devices[0].minor),
        ("b", 9)
    );
}

#[test]
fn namespaces_are_added_replaced_and_removed_by_type() {
    let ns = |k: &str, p: &str| Namespace {
        kind: k.into(),
        path: p.into(),
    };
    let spec = Spec {
        namespaces: vec![ns("pid", ""), ns("network", "/n"), ns("ipc", "")],
        ..Default::default()
    };
    let adj = Adjustment {
        namespaces: vec![
            Edit::Set(ns("network", "/m")),
            gone("ipc"),
            Edit::Set(ns("uts", "")),
        ],
        ..Default::default()
    };
    assert_eq!(
        applied(spec, adj).namespaces,
        vec![ns("pid", ""), ns("network", "/m"), ns("uts", "")]
    );
}

#[test]
fn sysctls_and_net_devices_are_set_and_removed() {
    let mut spec = Spec::default();
    spec.sysctl.insert("a".into(), "1".into());
    spec.net_devices.insert("eth9".into(), "x".into());
    let adj = Adjustment {
        sysctl: vec![set("b", "2"), gone("a")],
        net_devices: vec![
            Edit::Set(NetDevice {
                host: "eth1".into(),
                name: "n".into(),
            }),
            gone("eth9"),
        ],
        ..Default::default()
    };
    let got = applied(spec, adj);
    assert_eq!(got.sysctl.keys().collect::<Vec<_>>(), ["b"]);
    assert_eq!(got.net_devices["eth1"], "n");
    assert_eq!(got.net_devices.len(), 1);
}

#[test]
fn a_limit_of_a_type_replaces_the_one_there_whichever_way_it_is_spelled() {
    let r = |k: &str, hard| Rlimit {
        kind: k.into(),
        hard,
        soft: 0,
    };
    let spec = Spec {
        rlimits: vec![r("RLIMIT_NOFILE", 1), r("RLIMIT_CORE", 1)],
        ..Default::default()
    };
    let adj = Adjustment {
        rlimits: vec![r("nofile", 5), r("RLIMIT_NPROC", 7)],
        ..Default::default()
    };
    let got = applied(spec, adj);
    assert_eq!(
        got.rlimits,
        vec![r("nofile", 5), r("RLIMIT_CORE", 1), r("RLIMIT_NPROC", 7)]
    );
}

#[test]
fn scalar_fields_are_set_when_they_are_given() {
    let adj = Adjustment {
        cgroups_path: "/p".into(),
        oom_score_adj: Some(-5),
        io_priority: Some(IoPriority {
            class: 2,
            priority: 4,
        }),
        scheduler: Some(Scheduler {
            policy: 1,
            ..Default::default()
        }),
        memory_policy: Some(MemoryPolicy {
            mode: 2,
            nodes: "0".into(),
            flags: vec![],
        }),
        ..Default::default()
    };
    let got = applied(Spec::default(), adj);
    assert_eq!(got.cgroups_path, "/p");
    assert_eq!(got.oom_score_adj, Some(-5));
    assert_eq!(
        got.io_priority,
        Some(IoPriority {
            class: 2,
            priority: 4
        })
    );
    assert_eq!(got.scheduler.unwrap().policy, 1);
    assert_eq!(got.memory_policy.unwrap().nodes, "0");
}

#[test]
fn a_seccomp_policy_replaces_the_filter() {
    let p = SeccompPolicy {
        default_action: "SCMP_ACT_ERRNO".into(),
        ..Default::default()
    };
    let adj = Adjustment {
        seccomp_policy: Some(p.clone()),
        ..Default::default()
    };
    let spec = Spec {
        seccomp: Seccomp::Engine,
        ..Default::default()
    };
    assert_eq!(applied(spec, adj).seccomp, Seccomp::Policy(p));
}

#[test]
fn rdt_is_removed_then_set() {
    let spec = Spec {
        rdt: Some(Rdt {
            clos_id: Some("old".into()),
            schemata: Some(vec!["s".into()]),
            enable_monitoring: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };
    let rdt = |remove, clos: Option<&str>| Adjustment {
        rdt: Some(RdtEdit {
            remove,
            clos_id: clos.map(str::to_string),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(applied(spec.clone(), rdt(true, None)).rdt, None);
    let got = applied(spec.clone(), rdt(true, Some("new"))).rdt.unwrap();
    assert_eq!((got.clos_id.as_deref(), got.schemata), (Some("new"), None));
    let got = applied(spec, rdt(false, Some("new"))).rdt.unwrap();
    assert_eq!(got.clos_id.as_deref(), Some("new"));
    assert_eq!(got.schemata, Some(vec!["s".to_string()]));
    assert!(applied(Spec::default(), rdt(true, None)).rdt.is_none());
}

#[test]
fn applying_what_is_a_set_twice_is_applying_it_once() {
    let adj = Adjustment {
        annotations: vec![set("a", "1")],
        env: vec![set("E", "1")],
        mounts: vec![Edit::Set(mount("/m/n")), Edit::Set(mount("/o"))],
        devices: vec![Edit::Set(dev("/dev/q", "c"))],
        sysctl: vec![set("s", "1")],
        rlimits: vec![Rlimit {
            kind: "nofile".into(),
            hard: 2,
            soft: 1,
        }],
        namespaces: vec![Edit::Set(Namespace {
            kind: "pid".into(),
            path: "/p".into(),
        })],
        ..Default::default()
    };
    let once = applied(Spec::default(), adj.clone());
    let mut twice = once.clone();
    apply(&mut twice, &adj);
    // the cgroup rule of the device is the one thing that is added again
    twice.resources.devices.dedup();
    assert_eq!(twice, once);
}

// the resources: of a creation and of an update, the same

fn res(f: impl FnOnce(&mut Resources)) -> Resources {
    let mut r = Resources::default();
    f(&mut r);
    r
}

#[test]
fn a_memory_limit_sets_the_swap_limit_to_the_same_unless_it_is_given() {
    let mut r = Resources::default();
    r.apply(&res(|r| r.memory.limit = Some(100)));
    assert_eq!((r.memory.limit, r.memory.swap), (Some(100), Some(100)));
    r.apply(&res(|r| {
        r.memory.limit = Some(200);
        r.memory.swap = Some(400);
    }));
    assert_eq!((r.memory.limit, r.memory.swap), (Some(200), Some(400)));
    r.apply(&res(|r| r.memory.swap = Some(500)));
    assert_eq!((r.memory.limit, r.memory.swap), (Some(200), Some(500)));
}

#[test]
fn a_memory_limit_of_zero_is_no_change() {
    let mut r = res(|r| r.memory.limit = Some(7));
    r.apply(&res(|r| r.memory.limit = Some(0)));
    assert_eq!((r.memory.limit, r.memory.swap), (Some(7), None));
}

#[test]
fn the_other_fields_of_memory_and_cpu_are_set_when_given() {
    let mut r = res(|r| r.cpu.cpus = "0-1".into());
    r.apply(&res(|r| {
        r.memory.reservation = Some(1);
        r.memory.kernel = Some(2);
        r.memory.kernel_tcp = Some(3);
        r.memory.swappiness = Some(4);
        r.memory.disable_oom_killer = Some(true);
        r.memory.use_hierarchy = Some(false);
        r.cpu.shares = Some(5);
        r.cpu.quota = Some(6);
        r.cpu.period = Some(7);
        r.cpu.realtime_runtime = Some(8);
        r.cpu.realtime_period = Some(9);
        r.cpu.mems = "1".into();
    }));
    assert_eq!(r.cpu.cpus, "0-1");
    assert_eq!(r.cpu.mems, "1");
    assert_eq!(
        (
            r.memory.reservation,
            r.memory.kernel,
            r.memory.kernel_tcp,
            r.memory.swappiness
        ),
        (Some(1), Some(2), Some(3), Some(4))
    );
    assert_eq!(
        (r.memory.disable_oom_killer, r.memory.use_hierarchy),
        (Some(true), Some(false))
    );
    assert_eq!(
        (
            r.cpu.shares,
            r.cpu.quota,
            r.cpu.period,
            r.cpu.realtime_runtime,
            r.cpu.realtime_period
        ),
        (Some(5), Some(6), Some(7), Some(8), Some(9))
    );
}

#[test]
fn a_pids_limit_of_minus_one_removes_the_limit_and_one_under_it_is_ignored() {
    let mut r = res(|r| r.pids = Some(100));
    r.apply(&res(|r| r.pids = Some(-5)));
    assert_eq!(r.pids, Some(100));
    r.apply(&res(|r| r.pids = Some(-1)));
    assert_eq!(r.pids, None);
    r.apply(&res(|r| r.pids = Some(0)));
    assert_eq!(r.pids, Some(0));
}

#[test]
fn hugepage_limits_replace_by_page_size_and_cgroup_files_are_added() {
    let hp = |s: &str, l| Hugepage {
        page_size: s.into(),
        limit: l,
    };
    let mut r = res(|r| {
        r.hugepage_limits = vec![hp("2MB", 1)];
        r.unified.insert("cpu.weight".into(), "1".into());
    });
    r.apply(&res(|r| {
        r.hugepage_limits = vec![hp("2MB", 5), hp("1GB", 2)];
        r.unified.insert("io.weight".into(), "2".into());
        r.unified.insert("cpu.weight".into(), "3".into());
    }));
    assert_eq!(r.hugepage_limits, vec![hp("2MB", 5), hp("1GB", 2)]);
    assert_eq!(r.unified["cpu.weight"], "3");
    assert_eq!(r.unified["io.weight"], "2");
}

#[test]
fn the_classes_are_not_applied() {
    let mut r = Resources::default();
    r.apply(&res(|r| {
        r.blockio_class = Some("gold".into());
        r.rdt_class = Some("gold".into());
    }));
    assert_eq!(r, Resources::default());
}

#[test]
fn an_adjustment_applies_its_resources_as_an_update_does() {
    let adj = Adjustment {
        resources: res(|r| {
            r.memory.limit = Some(9);
            r.pids = Some(-1);
        }),
        ..Default::default()
    };
    let spec = Spec {
        resources: res(|r| r.pids = Some(5)),
        ..Default::default()
    };
    let got = applied(spec, adj);
    assert_eq!(
        (got.resources.memory.limit, got.resources.memory.swap),
        (Some(9), Some(9))
    );
    assert_eq!(got.resources.pids, None);
}
