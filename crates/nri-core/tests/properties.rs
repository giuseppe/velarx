// SPDX-License-Identifier: Apache-2.0
//! The rules of the merge on every small case and on many random ones.

mod common;

use std::collections::BTreeMap;

use common::*;
use rand::{Rng, SeedableRng};
use velarx_nri_core::fuzzing::{apply_checked, merge};
use velarx_nri_core::policy::{check, kept};
use velarx_nri_core::*;

/// What a plugin does to one key of a keyed field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Nothing,
    Set,
    Remove,
    Replace,
}

const OPS: [Op; 4] = [Op::Nothing, Op::Set, Op::Remove, Op::Replace];
const KEYS: [&str; 3] = ["k0", "k1", "k2"];

fn answer(ops: &[Op; 3]) -> Adjustment {
    let mut edits = Vec::new();
    for (k, op) in KEYS.iter().zip(ops) {
        match op {
            Op::Nothing => {}
            Op::Set => edits.push(set(k, "v")),
            Op::Remove => edits.push(gone(k)),
            Op::Replace => {
                edits.push(gone(k));
                edits.push(set(k, "v"));
            }
        }
    }
    Adjustment {
        annotations: edits,
        ..Default::default()
    }
}

/// The state of a key: set by a plugin, or removed (by a plugin that took
/// back what another set, or by none).
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Set(usize),
    Removed(Option<usize>),
}

/// The rules of the header of `owners`, written as plainly as they can be,
/// for the plugins `0, 1, ...` in order.  `None` is a conflict.
fn reference(plugins: &[[Op; 3]]) -> Option<[Option<State>; 3]> {
    let mut state: [Option<State>; 3] = [None, None, None];
    for (p, ops) in plugins.iter().enumerate() {
        for (k, op) in ops.iter().enumerate() {
            if matches!(op, Op::Remove | Op::Replace) {
                state[k] = match state[k].clone() {
                    Some(State::Set(_)) => Some(State::Removed(Some(p))),
                    Some(removed) => Some(removed),
                    None => Some(State::Removed(None)),
                };
            }
        }
        for (k, op) in ops.iter().enumerate() {
            if matches!(op, Op::Set | Op::Replace) {
                match state[k] {
                    Some(State::Set(_)) => return None,
                    Some(State::Removed(Some(q))) if q != p => return None,
                    _ => state[k] = Some(State::Set(p)),
                }
            }
        }
    }
    Some(state)
}

fn names() -> [&'static str; 3] {
    ["10-a", "20-b", "30-c"]
}

fn check_against_reference(plugins: &[[Op; 3]]) {
    let mut m = Merged::new();
    let mut failed = false;
    for (p, ops) in plugins.iter().enumerate() {
        let before = m.clone();
        if m.merge(names()[p], &answer(ops)).is_err() {
            assert_eq!(m, before);
            failed = true;
            break;
        }
    }
    let want = reference(plugins);
    assert_eq!(failed, want.is_none(), "{plugins:?}");
    let Some(want) = want else { return };
    let adj = m.adjustment();
    let owners = m.owners();
    for (k, state) in want.iter().enumerate() {
        let key = KEYS[k];
        let edit = adj.annotations.iter().find(|e| match e {
            Edit::Set(kv) => kv.key == key,
            Edit::Remove(r) => r == key,
        });
        match state {
            None => {
                assert!(edit.is_none(), "{plugins:?}");
                assert_eq!(owners.of(Field::Annotations, Some(key)), None);
            }
            Some(State::Set(p)) => {
                assert_eq!(edit, Some(&set(key, "v")), "{plugins:?}");
                assert_eq!(owners.of(Field::Annotations, Some(key)), Some(names()[*p]));
            }
            Some(State::Removed(by)) => {
                assert_eq!(edit, Some(&Edit::Remove(key.to_string())), "{plugins:?}");
                assert_eq!(
                    owners.of(Field::Annotations, Some(key)),
                    by.map(|p| names()[p]),
                    "{plugins:?}"
                );
            }
        }
    }
    assert_eq!(adj.annotations.len(), want.iter().flatten().count());
}

/// Every answer of one plugin and of two and three, on three keys, against
/// the rules.
#[test]
fn the_merge_is_the_rules_for_every_answer_of_up_to_three_plugins_on_three_keys() {
    let all: Vec<[Op; 3]> = OPS
        .iter()
        .flat_map(|a| {
            OPS.iter()
                .flat_map(move |b| OPS.iter().map(move |c| [*a, *b, *c]))
        })
        .collect();
    assert_eq!(all.len(), 64);
    for a in &all {
        check_against_reference(&[*a]);
        for b in &all {
            check_against_reference(&[*a, *b]);
        }
    }
    // three plugins: every third answer after the pairs that merge
    for a in &all {
        for b in &all {
            for c in all.iter().step_by(3) {
                check_against_reference(&[*a, *b, *c]);
            }
        }
    }
}

/// A conflict is exactly: two plugins (or one twice) that set one key.
#[test]
fn two_plugins_conflict_exactly_when_both_set_one_key() {
    let sets_of = |ops: &[Op; 3]| -> Vec<usize> {
        (0..3)
            .filter(|k| matches!(ops[*k], Op::Set))
            .collect::<Vec<_>>()
    };
    let all: Vec<[Op; 3]> = [Op::Nothing, Op::Set]
        .iter()
        .flat_map(|a| {
            [Op::Nothing, Op::Set]
                .iter()
                .flat_map(move |b| [Op::Nothing, Op::Set].iter().map(move |c| [*a, *b, *c]))
        })
        .collect();
    for a in &all {
        for b in &all {
            let shared = sets_of(a).iter().any(|k| sets_of(b).contains(k));
            let r = merged(&[("10-a", answer(a)), ("20-b", answer(b))]);
            assert_eq!(r.is_err(), shared, "{a:?} {b:?}");
        }
    }
}

// the plugins that own different fields

fn disjoint(p: usize, g: &mut rand::rngs::StdRng) -> Adjustment {
    let name = |what: &str, n: u32| format!("{what}{p}-{n}");
    let mut a = Adjustment::default();
    for n in 0..g.gen_range(0..3) {
        a.annotations.push(set(&name("a", n), "1"));
    }
    for n in 0..g.gen_range(0..3) {
        a.env.push(if g.gen() {
            set(&name("E", n), "1")
        } else {
            gone(&name("E", n))
        });
    }
    for n in 0..g.gen_range(0..3) {
        a.mounts.push(Edit::Set(mount(&format!("/m{p}/{n}"))));
    }
    for n in 0..g.gen_range(0..2) {
        a.devices
            .push(Edit::Set(dev(&format!("/dev/d{p}{n}"), "c")));
    }
    for n in 0..g.gen_range(0..2) {
        a.sysctl.push(set(&name("s", n), "1"));
    }
    if g.gen() {
        a.rlimits.push(Rlimit {
            kind: ["core", "nofile"][p].into(),
            hard: 1,
            soft: 1,
        });
    }
    if g.gen() {
        a.cdi_devices.push(format!("v/c=d{p}"));
    }
    if g.gen() {
        a.resources.unified.insert(format!("cpu.f{p}"), "1".into());
    }
    if g.gen() {
        a.resources.hugepage_limits.push(Hugepage {
            page_size: ["2MB", "1GB"][p].into(),
            limit: 1,
        });
    }
    if g.gen() {
        if p == 0 {
            a.resources.memory.limit = Some(1);
        } else {
            a.resources.cpu.shares = Some(1);
        }
    }
    if g.gen() {
        a.net_devices.push(Edit::Set(NetDevice {
            host: format!("eth{p}"),
            name: "n".into(),
        }));
    }
    if g.gen() {
        a.namespaces.push(gone(["pid", "network"][p]));
    }
    a
}

/// The edits of a list in a fixed order: the order of the settings of one
/// plugin before the other is the one thing the order of the plugins changes.
fn normal(mut a: Adjustment) -> Adjustment {
    fn key<V: std::fmt::Debug>(e: &Edit<V>) -> String {
        format!("{e:?}")
    }
    a.annotations.sort_by_key(key);
    a.mounts.sort_by_key(key);
    a.env.sort_by_key(key);
    a.devices.sort_by_key(key);
    a.sysctl.sort_by_key(key);
    a.net_devices.sort_by_key(key);
    a.namespaces.sort_by_key(key);
    a.rlimits.sort_by_key(|r| r.kind.clone());
    a.cdi_devices.sort();
    a.resources
        .hugepage_limits
        .sort_by_key(|h| h.page_size.clone());
    a
}

#[test]
fn the_order_of_two_plugins_that_own_different_keys_does_not_change_the_merge() {
    let mut g = rand::rngs::StdRng::seed_from_u64(7);
    for _ in 0..3000 {
        let (a, b) = (disjoint(0, &mut g), disjoint(1, &mut g));
        let ab = merged(&[("10-a", a.clone()), ("20-b", b.clone())]).unwrap();
        let ba = merged(&[("20-b", b), ("10-a", a)]).unwrap();
        assert_eq!(normal(ab.adjustment()), normal(ba.adjustment()));
        assert_eq!(ab.owners(), ba.owners());
    }
}

#[test]
fn the_hooks_of_two_plugins_are_in_the_order_of_the_plugins() {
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
    let ab = merged(&[("10-a", h("/a")), ("20-b", h("/b"))]).unwrap();
    let ba = merged(&[("20-b", h("/b")), ("10-a", h("/a"))]).unwrap();
    assert_ne!(ab.adjustment().hooks, ba.adjustment().hooks);
}

// many random cases

fn random_bytes(seed: u64, n: usize, max: usize) -> impl Iterator<Item = Vec<u8>> {
    let mut g = rand::rngs::StdRng::seed_from_u64(seed);
    (0..n).map(move |_| {
        let len = g.gen_range(0..max);
        (0..len).map(|_| g.gen()).collect()
    })
}

#[test]
fn a_merge_of_random_answers_never_panics_and_is_a_fixed_point() {
    for d in random_bytes(1, 20_000, 300) {
        merge(&d);
    }
}

#[test]
fn what_passes_the_check_keeps_the_rules_when_applied() {
    for d in random_bytes(2, 20_000, 300) {
        apply_checked(&d);
    }
}

/// The check passes often enough in the random cases for the property above
/// to be a test of something.
#[test]
fn the_random_cases_include_many_that_pass_and_many_that_do_not() {
    use velarx_nri_core::fuzzing::Gen;
    let (mut passed, mut refused, mut changed) = (0, 0, 0);
    for d in random_bytes(3, 4000, 300) {
        let mut g = Gen::new(&d);
        let (spec, facts, pol) = (g.spec(), g.facts(), g.policy());
        let mut m = Merged::new();
        for (p, a) in g.answers() {
            let _ = m.merge(&p, &a);
        }
        match check(&pol, &facts, &m) {
            Ok(()) => {
                passed += 1;
                let mut after = spec.clone();
                apply(&mut after, &m.adjustment());
                changed += usize::from(after != spec);
                assert!(kept(&pol, &facts, &spec, &after).is_ok());
            }
            Err(_) => refused += 1,
        }
    }
    assert!(
        passed > 200 && refused > 200 && changed > 100,
        "{passed} {refused} {changed}"
    );
}

/// The rules of `kept` are not empty: an adjustment that is not checked
/// breaks them.
#[test]
fn what_the_check_refuses_does_break_the_rules_when_applied_anyway() {
    use velarx_nri_core::fuzzing::Gen;
    let mut broke: BTreeMap<&str, usize> = BTreeMap::new();
    for d in random_bytes(4, 6000, 300) {
        let mut g = Gen::new(&d);
        let (spec, facts, pol) = (g.spec(), g.facts(), g.policy());
        let mut m = Merged::new();
        for (p, a) in g.answers() {
            let _ = m.merge(&p, &a);
        }
        let mut after = spec.clone();
        apply(&mut after, &m.adjustment());
        if let Err(v) = kept(&pol, &facts, &spec, &after) {
            assert!(check(&pol, &facts, &m).is_err(), "{}", v.0);
            *broke.entry(v.0).or_default() += 1;
        }
    }
    for what in [
        "the namespaces changed",
        "the cgroups path changed",
        "a mount is where none may be",
        "a rule of the device cgroup is a wildcard",
        "a reserved annotation was set",
        "a cgroup file that may not be set was set",
        "hooks were added",
        "a mount is under a mount that holds links",
    ] {
        assert!(
            broke.contains_key(what),
            "no case breaks `{what}`: {broke:?}"
        );
    }
}

/// A path with a `.` or `..` component, wherever it is and whatever the
/// links of the image lead (the runtime follows a link before it applies a
/// `..`), is refused for a mount or a device, as a result and as a
/// request; one without is judged by the rest of the rules only.
#[test]
fn a_path_with_a_dot_or_dot_dot_component_is_never_where_a_plugin_may_put_something() {
    const NAMES: [&str; 8] = ["a", "l", "img", "proc", "..", ".", "x", ""];
    let mut g = rand::rngs::StdRng::seed_from_u64(7);
    let facts = Facts {
        image_mounts: vec!["/img".into()],
        resolved: BTreeMap::from([("/l".to_string(), "/img/sub".to_string())]),
        ..Default::default()
    };
    let pol = Policy::default();
    let mut dotted = 0;
    for _ in 0..20_000 {
        let n = g.gen_range(1..6);
        let path: String = (0..n)
            .map(|_| format!("/{}", NAMES[g.gen_range(0..NAMES.len())]))
            .collect();
        let dots = path.split('/').any(|c| c == "." || c == "..");
        dotted += usize::from(dots);
        let adj = Adjustment {
            mounts: vec![Edit::Set(mount(&path)), Edit::Remove(path.clone())],
            devices: vec![Edit::Set(dev(&path, "c"))],
            ..Default::default()
        };
        let m = merged(&[("10-p", adj)]).unwrap();
        let as_request = check(&pol, &facts, &m);
        let added = Spec {
            mounts: vec![mount(&path)],
            devices: vec![dev(&path, "c")],
            ..Default::default()
        };
        let as_result = kept(&pol, &facts, &Spec::default(), &added);
        if dots {
            assert!(as_request.is_err() && as_result.is_err(), "{path}");
        }
        // (and the other way: a refusal of a request is one of the result)
        if as_request.is_ok() {
            assert!(as_result.is_ok(), "{path}");
        }
    }
    assert!(dotted > 2000, "{dotted}");
}
