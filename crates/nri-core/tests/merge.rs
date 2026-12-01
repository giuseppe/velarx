// SPDX-License-Identifier: Apache-2.0
//! The merge of the answers of the plugins: the cases of nri's
//! `TestPluginContainerCreationAdjustments` and `rlimit_adjust_test.go`, and
//! one test for each rule of the header of `owners`.

mod common;

use common::*;
use velarx_nri_core::*;

#[test]
fn plugins_that_set_different_keys_merge_and_own_what_they_set() {
    let m = merged(&[
        ("10-a", annotation("k1", "v1")),
        ("20-b", annotation("k2", "v2")),
    ])
    .unwrap();
    let adj = m.adjustment();
    assert_eq!(adj.annotations, vec![set("k1", "v1"), set("k2", "v2")]);
    let o = m.owners();
    assert_eq!(o.of(Field::Annotations, Some("k1")), Some("10-a"));
    assert_eq!(o.of(Field::Annotations, Some("k2")), Some("20-b"));
    assert_eq!(o.of(Field::Annotations, Some("k3")), None);
}

#[test]
fn two_plugins_that_set_one_key_conflict_in_the_words_of_go() {
    let e = conflict(&[
        ("10-a", annotation("k", "1")),
        ("20-b", annotation("k", "2")),
    ]);
    assert_eq!(
        e,
        r#"plugins "20-b" and "10-a" both tried to set Annotations k"#
    );
}

#[test]
fn a_plugin_that_sets_a_key_twice_conflicts_with_itself() {
    let a = Adjustment {
        mounts: vec![Edit::Set(mount("/m")), Edit::Set(mount("/m"))],
        ..Default::default()
    };
    let e = merged(&[("10-a", a)]).unwrap_err();
    assert_eq!((e.plugin.as_str(), e.other.as_str()), ("10-a", "10-a"));
    assert_eq!(e.field, Field::Mounts);
}

#[test]
fn a_plugin_that_removes_and_sets_a_key_takes_it_from_the_one_before() {
    let b = Adjustment {
        annotations: vec![gone("k"), set("k", "2")],
        ..Default::default()
    };
    let m = merged(&[("10-a", annotation("k", "1")), ("20-b", b)]).unwrap();
    assert_eq!(m.adjustment().annotations, vec![set("k", "2")]);
    assert_eq!(m.owners().of(Field::Annotations, Some("k")), Some("20-b"));
}

#[test]
fn the_order_of_a_removal_and_a_setting_in_one_answer_does_not_matter() {
    let b = Adjustment {
        annotations: vec![set("k", "2"), gone("k")],
        ..Default::default()
    };
    let m = merged(&[("10-a", annotation("k", "1")), ("20-b", b)]).unwrap();
    assert_eq!(m.adjustment().annotations, vec![set("k", "2")]);
}

#[test]
fn a_plugin_that_removes_what_another_set_owns_the_removal() {
    let rm = Adjustment {
        annotations: vec![gone("k")],
        ..Default::default()
    };
    let m = merged(&[("10-a", annotation("k", "1")), ("20-b", rm.clone())]).unwrap();
    assert_eq!(
        m.adjustment().annotations,
        vec![Edit::Remove("k".to_string())]
    );
    assert_eq!(m.owners().compound[&1]["k"], "-20-b");
    assert_eq!(m.owners().of(Field::Annotations, Some("k")), Some("20-b"));
    // a third plugin may not set it, the remover may
    let e = conflict(&[
        ("10-a", annotation("k", "1")),
        ("20-b", rm.clone()),
        ("30-c", annotation("k", "3")),
    ]);
    assert_eq!(
        e,
        r#"plugins "30-c" and "20-b" both tried to set Annotations k"#
    );
    let m = merged(&[
        ("10-a", annotation("k", "1")),
        ("20-b", rm.clone()),
        ("20-b", annotation("k", "2")),
    ])
    .unwrap();
    assert_eq!(m.adjustment().annotations, vec![set("k", "2")]);
}

#[test]
fn a_removal_of_what_nobody_set_is_kept_and_has_no_owner() {
    // the entry is one of the container the engine generated
    let rm = Adjustment {
        env: vec![gone("PATH")],
        devices: vec![gone("/dev/old")],
        mounts: vec![gone("/old")],
        ..Default::default()
    };
    let m = merged(&[("10-a", rm)]).unwrap();
    let adj = m.adjustment();
    assert_eq!(adj.env, vec![Edit::Remove("PATH".to_string())]);
    assert_eq!(adj.devices, vec![Edit::Remove("/dev/old".to_string())]);
    assert_eq!(adj.mounts, vec![Edit::Remove("/old".to_string())]);
    assert!(m.owners().compound.is_empty());
    // and a later plugin may set it, which is a replacement
    let later = Adjustment {
        env: vec![set("PATH", "/x")],
        ..Default::default()
    };
    let m = merged(&[
        (
            "10-a",
            Adjustment {
                env: vec![gone("PATH")],
                ..Default::default()
            },
        ),
        ("20-b", later),
    ])
    .unwrap();
    assert_eq!(m.adjustment().env, vec![set("PATH", "/x")]);
}

#[test]
fn the_environment_is_in_the_order_of_the_settings() {
    let a = Adjustment {
        env: vec![set("B", "1"), set("A", "1")],
        ..Default::default()
    };
    let b = Adjustment {
        env: vec![set("C", "1")],
        ..Default::default()
    };
    let m = merged(&[("10-a", a), ("20-b", b)]).unwrap();
    let keys: Vec<_> = m
        .adjustment()
        .env
        .iter()
        .map(|e| match e {
            Edit::Set(kv) => kv.key.clone(),
            Edit::Remove(k) => k.clone(),
        })
        .collect();
    assert_eq!(keys, ["B", "A", "C"]);
}

#[test]
fn hooks_accumulate_in_the_order_of_the_plugins_and_never_conflict() {
    let h = |p: &str| Adjustment {
        hooks: Hooks {
            prestart: vec![Hook {
                path: p.into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let m = merged(&[("10-a", h("/a")), ("20-b", h("/b")), ("30-c", h("/c"))]).unwrap();
    let paths: Vec<_> = m
        .adjustment()
        .hooks
        .prestart
        .iter()
        .map(|h| h.path.clone())
        .collect();
    assert_eq!(paths, ["/a", "/b", "/c"]);
    assert_eq!(m.owners().simple[&3], "10-a,20-b,30-c");
}

#[test]
fn arguments_belong_to_one_plugin_unless_another_begins_with_an_empty_one() {
    let args = |replace, a: &[&str]| Adjustment {
        args: Some(Args {
            replace,
            args: a.iter().map(|s| s.to_string()).collect(),
        }),
        ..Default::default()
    };
    assert_eq!(
        conflict(&[("10-a", args(false, &["x"])), ("20-b", args(false, &["y"]))]),
        r#"plugins "20-b" and "10-a" both tried to set Args "#.trim_end()
    );
    let m = merged(&[("10-a", args(false, &["x"])), ("20-b", args(true, &["y"]))]).unwrap();
    assert_eq!(m.adjustment().args.unwrap().args, ["y"]);
    assert_eq!(m.owners().of(Field::Args, None), Some("20-b"));
    // no arguments and no replacement is nothing
    let m = merged(&[("10-a", args(false, &[])), ("20-b", args(false, &["y"]))]).unwrap();
    assert_eq!(m.owners().of(Field::Args, None), Some("20-b"));
}

#[test]
fn a_limit_of_a_type_is_one_whichever_way_it_is_spelled() {
    let r = |k: &str| Adjustment {
        rlimits: vec![Rlimit {
            kind: k.into(),
            hard: 2,
            soft: 1,
        }],
        ..Default::default()
    };
    assert!(
        conflict(&[("10-a", r("nofile")), ("20-b", r("RLIMIT_NOFILE"))])
            .ends_with("both tried to set Rlimits NOFILE")
    );
    let twice = Adjustment {
        rlimits: r("core")
            .rlimits
            .into_iter()
            .chain(r("RLIMIT_CORE").rlimits)
            .collect(),
        ..Default::default()
    };
    assert!(merged(&[("10-a", twice)]).is_err());
    assert!(merged(&[("10-a", r("nofile")), ("20-b", r("core"))]).is_ok());
}

#[test]
fn hugepage_limits_and_cgroup_files_conflict_by_key() {
    let h = |size: &str| Adjustment {
        resources: Resources {
            hugepage_limits: vec![Hugepage {
                page_size: size.into(),
                limit: 1,
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(merged(&[("10-a", h("2MB")), ("20-b", h("1GB"))]).is_ok());
    assert!(conflict(&[("10-a", h("2MB")), ("20-b", h("2MB"))]).ends_with("HugepageLimits 2MB"));
    let u = |k: &str| Adjustment {
        resources: Resources {
            unified: [(k.to_string(), "1".to_string())].into(),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(merged(&[("10-a", u("cpu.max")), ("20-b", u("io.max"))]).is_ok());
    assert!(conflict(&[("10-a", u("cpu.max")), ("20-b", u("cpu.max"))])
        .ends_with("CgroupsUnified cpu.max"));
}

/// Each field that is not keyed has one owner, and the conflict names it.
#[test]
fn every_scalar_field_has_one_owner() {
    type Set = fn(&mut Adjustment);
    let cases: Vec<(Field, Set)> = vec![
        (Field::MemLimit, |a| a.resources.memory.limit = Some(1)),
        (Field::MemReservation, |a| {
            a.resources.memory.reservation = Some(1)
        }),
        (Field::MemSwapLimit, |a| a.resources.memory.swap = Some(1)),
        (Field::MemKernelLimit, |a| {
            a.resources.memory.kernel = Some(1)
        }),
        (Field::MemTCPLimit, |a| {
            a.resources.memory.kernel_tcp = Some(1)
        }),
        (Field::MemSwappiness, |a| {
            a.resources.memory.swappiness = Some(1)
        }),
        (Field::MemDisableOomKiller, |a| {
            a.resources.memory.disable_oom_killer = Some(true)
        }),
        (Field::MemUseHierarchy, |a| {
            a.resources.memory.use_hierarchy = Some(true)
        }),
        (Field::CPUShares, |a| a.resources.cpu.shares = Some(1)),
        (Field::CPUQuota, |a| a.resources.cpu.quota = Some(1)),
        (Field::CPUPeriod, |a| a.resources.cpu.period = Some(1)),
        (Field::CPURealtimeRuntime, |a| {
            a.resources.cpu.realtime_runtime = Some(1)
        }),
        (Field::CPURealtimePeriod, |a| {
            a.resources.cpu.realtime_period = Some(1)
        }),
        (Field::CPUSetCPUs, |a| a.resources.cpu.cpus = "0".into()),
        (Field::CPUSetMems, |a| a.resources.cpu.mems = "0".into()),
        (Field::PidsLimit, |a| a.resources.pids = Some(1)),
        (Field::BlockioClass, |a| {
            a.resources.blockio_class = Some("c".into())
        }),
        (Field::RdtClass, |a| {
            a.resources.rdt_class = Some("c".into())
        }),
        (Field::CgroupsPath, |a| a.cgroups_path = "/p".into()),
        (Field::OomScoreAdj, |a| a.oom_score_adj = Some(1)),
        (Field::IoPriority, |a| {
            a.io_priority = Some(IoPriority::default())
        }),
        (Field::SeccompPolicy, |a| {
            a.seccomp_policy = Some(SeccompPolicy::default())
        }),
        (Field::LinuxSched, |a| {
            a.scheduler = Some(Scheduler::default())
        }),
        (Field::MemoryPolicy, |a| {
            a.memory_policy = Some(MemoryPolicy::default())
        }),
        (Field::RdtClosID, |a| {
            a.rdt = Some(RdtEdit {
                clos_id: Some("c".into()),
                ..Default::default()
            })
        }),
        (Field::RdtSchemata, |a| {
            a.rdt = Some(RdtEdit {
                schemata: Some(vec![]),
                ..Default::default()
            })
        }),
        (Field::RdtEnableMonitoring, |a| {
            a.rdt = Some(RdtEdit {
                enable_monitoring: Some(true),
                ..Default::default()
            })
        }),
    ];
    assert_eq!(cases.len(), 27);
    for (field, set_it) in cases {
        let (mut a, mut b, mut other) = (
            Adjustment::default(),
            Adjustment::default(),
            Adjustment::default(),
        );
        set_it(&mut a);
        set_it(&mut b);
        // another field, which does not conflict
        other.annotations = vec![set("x", "y")];
        let ok = merged(&[("10-a", a.clone()), ("20-b", other)]);
        assert!(ok.is_ok(), "{field:?}");
        let e = merged(&[("10-a", a.clone()), ("20-b", b)]).unwrap_err();
        assert_eq!(
            (e.field, e.plugin.as_str(), e.other.as_str(), e.key),
            (field, "20-b", "10-a", None),
            "{field:?}"
        );
        let m = merged(&[("10-a", a)]).unwrap();
        assert_eq!(m.owners().of(field, None), Some("10-a"), "{field:?}");
    }
}

#[test]
fn a_namespace_is_claimed_by_its_removal_as_by_its_setting() {
    let ns = |e: Edit<Namespace>| Adjustment {
        namespaces: vec![e],
        ..Default::default()
    };
    let set_pid = Edit::Set(Namespace {
        kind: "pid".into(),
        path: "/p".into(),
    });
    assert!(
        conflict(&[("10-a", ns(gone("pid"))), ("20-b", ns(gone("pid")))])
            .ends_with("Namespace pid")
    );
    assert!(
        conflict(&[("10-a", ns(set_pid.clone())), ("20-b", ns(gone("pid")))])
            .ends_with("Namespace pid")
    );
    let m = merged(&[("10-a", ns(gone("pid"))), ("20-b", ns(set_pid.clone()))]);
    assert!(m.is_err());
    let m = merged(&[("10-a", ns(gone("pid"))), ("20-b", ns(gone("network")))]).unwrap();
    assert_eq!(m.adjustment().namespaces.len(), 2);
    assert_eq!(m.owners().of(Field::Namespace, Some("pid")), Some("10-a"));
}

#[test]
fn the_rdt_group_is_taken_over_by_removing_it() {
    let rdt = |remove, clos: Option<&str>| Adjustment {
        rdt: Some(RdtEdit {
            remove,
            clos_id: clos.map(str::to_string),
            ..Default::default()
        }),
        ..Default::default()
    };
    // the second takes the group of the first, and sets its own
    let m = merged(&[
        ("10-a", rdt(false, Some("a"))),
        ("20-b", rdt(true, Some("b"))),
    ])
    .unwrap();
    let r = m.adjustment().rdt.unwrap();
    assert_eq!((r.remove, r.clos_id.as_deref()), (false, Some("b")));
    assert_eq!(m.owners().of(Field::RdtClosID, None), Some("20-b"));
    // a removal alone is kept, and leaves the three fields to the remover
    let m = merged(&[("10-a", rdt(true, None))]).unwrap();
    assert!(m.adjustment().rdt.unwrap().remove);
    let e = conflict(&[("10-a", rdt(true, None)), ("20-b", rdt(false, Some("b")))]);
    assert!(e.ends_with("RdtClosID"), "{e}");
    assert!(merged(&[
        ("10-a", rdt(false, Some("a"))),
        ("20-b", rdt(false, Some("b")))
    ])
    .is_err());
}

#[test]
fn an_answer_that_conflicts_is_not_merged_at_all() {
    let a = annotation("k", "1");
    let b = Adjustment {
        annotations: vec![set("fresh", "x"), set("k", "2")],
        env: vec![set("E", "1")],
        cgroups_path: "/p".into(),
        ..Default::default()
    };
    let mut m = merged(&[("10-a", a)]).unwrap();
    let before = m.clone();
    assert!(m.merge("20-b", &b).is_err());
    assert_eq!(m, before);
    assert_eq!(m.owners().of(Field::Annotations, Some("fresh")), None);
}

#[test]
fn what_is_merged_merges_again_to_itself() {
    let a = Adjustment {
        annotations: vec![set("a", "1"), gone("b")],
        mounts: vec![Edit::Set(mount("/m")), gone("/n")],
        env: vec![set("E", "1")],
        ..Default::default()
    };
    let m = merged(&[("10-a", a)]).unwrap();
    let again = merged(&[("x", m.adjustment())]).unwrap();
    assert_eq!(again.adjustment(), m.adjustment());
}

// the updates of other containers

fn update(container: &str, set_it: impl FnOnce(&mut Resources), ignore_failure: bool) -> Update {
    let mut u = Update {
        container: container.into(),
        ignore_failure,
        ..Default::default()
    };
    set_it(&mut u.resources);
    u
}

#[test]
fn a_plugin_may_not_update_the_container_being_created() {
    let mut u = Updates::new(Some("c1"));
    let e = u
        .merge("10-a", &[update("c1", |r| r.cpu.shares = Some(1), false)])
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        r#"plugin "10-a" asked update of "c1" during creation"#
    );
    // not even with ignore_failure
    assert!(u.merge("10-a", &[update("c1", |_| {}, true)]).is_err());
    assert!(u
        .merge("10-a", &[update("c2", |r| r.cpu.shares = Some(1), false)])
        .is_ok());
}

#[test]
fn updates_of_one_container_merge_by_field_and_conflict_by_field() {
    let mut u = Updates::new(None);
    u.merge("10-a", &[update("c", |r| r.cpu.shares = Some(2), false)])
        .unwrap();
    u.merge("20-b", &[update("c", |r| r.cpu.quota = Some(5), false)])
        .unwrap();
    let e = u
        .merge("30-c", &[update("c", |r| r.cpu.shares = Some(3), false)])
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        r#"plugins "30-c" and "10-a" both tried to set CPUShares"#
    );
    let all = u.updates();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].resources.cpu.shares, Some(2));
    assert_eq!(all[0].resources.cpu.quota, Some(5));
    assert_eq!(u.owners()["c"].of(Field::CPUQuota, None), Some("20-b"));
    // the same field of another container is another field
    u.merge("30-c", &[update("d", |r| r.cpu.shares = Some(3), false)])
        .unwrap();
    assert_eq!(
        u.updates()
            .iter()
            .map(|x| x.container.as_str())
            .collect::<Vec<_>>(),
        ["c", "d"]
    );
}

#[test]
fn an_update_that_ignores_failure_is_skipped_whole_and_the_flag_is_an_and() {
    let mut u = Updates::new(None);
    u.merge("10-a", &[update("c", |r| r.cpu.shares = Some(2), true)])
        .unwrap();
    let both = update(
        "c",
        |r| {
            r.cpu.shares = Some(9);
            r.cpu.quota = Some(9);
        },
        true,
    );
    u.merge("20-b", &[both]).unwrap();
    let got = &u.updates()[0];
    // it conflicted on the shares, so its quota was not merged either
    assert_eq!(
        (got.resources.cpu.shares, got.resources.cpu.quota),
        (Some(2), None)
    );
    assert!(got.ignore_failure);
    u.merge("30-c", &[update("c", |r| r.cpu.period = Some(1), false)])
        .unwrap();
    assert!(!u.updates()[0].ignore_failure);
}

#[test]
fn the_pids_limit_of_an_update_is_the_one_the_update_sets() {
    // nri v0.12.5 read it from the container being updated, so that a plugin
    // that did not set it claimed it and two plugins conflicted
    let mut u = Updates::new(None);
    u.merge("10-a", &[update("c", |r| r.pids = Some(10), false)])
        .unwrap();
    u.merge("20-b", &[update("c", |r| r.cpu.shares = Some(1), false)])
        .unwrap();
    assert_eq!(u.updates()[0].resources.pids, Some(10));
    assert!(u
        .merge("30-c", &[update("c", |r| r.pids = Some(20), false)])
        .is_err());
}
