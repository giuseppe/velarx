// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::collections::BTreeSet;

fn keys(names: &[&str]) -> Vec<Key> {
    let mut v: Vec<Key> = names.iter().map(|n| n.as_bytes().to_vec()).collect();
    v.sort();
    v.dedup();
    v
}

fn tenant(keep: &[&str], live: &[&str], journal: &[&str]) -> Tenant {
    Tenant {
        keep: keys(keep),
        live: keys(live),
        journal: keys(journal),
    }
}

#[test]
fn bytes_compare_as_the_first_difference_and_a_prefix_is_less() {
    assert_eq!(compare(b"", b""), Order::Equal);
    assert_eq!(compare(b"a", b"ab"), Order::Less);
    assert_eq!(compare(b"ab", b"a"), Order::Greater);
    assert_eq!(compare(b"ab", b"b"), Order::Less);
    assert_eq!(compare(b"\xff", b"a"), Order::Greater);
    assert!(is_set(&keys(&["a", "b", "c"])));
    assert!(!is_set(&[b"b".to_vec(), b"a".to_vec()]));
    assert!(!is_set(&[b"a".to_vec(), b"a".to_vec()]));
}

/// The shell makes its lists sets with `sort` and `dedup`, so `compare` has to be the order of
/// `Vec<u8>`.
#[test]
fn compare_is_the_order_the_shell_sorts_by() {
    let mut level: Vec<Key> = vec![Vec::new()];
    let mut all = level.clone();
    for _ in 0..3 {
        level = level
            .iter()
            .flat_map(|k| [0u8, 1, 255].map(|b| [k.as_slice(), &[b]].concat()))
            .collect();
        all.extend(level.clone());
    }
    for a in &all {
        for b in &all {
            let want = match a.cmp(b) {
                std::cmp::Ordering::Less => Order::Less,
                std::cmp::Ordering::Equal => Order::Equal,
                std::cmp::Ordering::Greater => Order::Greater,
            };
            assert_eq!(compare(a, b), want);
        }
    }
    let mut twice: Vec<Key> = all.iter().rev().chain(all.iter()).cloned().collect();
    twice.sort_unstable();
    twice.dedup();
    assert!(is_set(&twice));
    assert_eq!(twice, {
        let mut once = all;
        once.sort_unstable();
        once
    });
}

#[test]
fn a_key_one_tenant_retains_is_not_removable() {
    let tenants = [tenant(&["k1"], &["f1"], &[]), tenant(&[], &["f2"], &["f3"])];
    let held = keys(&["f1", "f2", "f3", "f4", "k1", "k9"]);
    assert_eq!(removable(&held, &tenants), keys(&["f4", "k9"]));
    assert_eq!(removable(&held, &[]), held);
}

#[test]
fn a_declaration_ends_the_journal_and_changes_nothing_else() {
    let t = tenant(&["k1"], &["f1"], &["f2"]);
    let kept = declare_keep(&t, keys(&["k2"]));
    assert_eq!(kept, tenant(&["k2"], &["f1"], &[]));
    let swept = declare_live(&t, keys(&["f9"]));
    assert_eq!(swept, tenant(&["k1"], &["f9"], &[]));
}

#[test]
fn forgetting_files_drops_them_from_the_rows_and_the_journal() {
    let t = tenant(&["k1"], &["f1", "f2"], &["f2", "f3"]);
    assert_eq!(
        forget(&t, &keys(&["f2", "k1"])),
        tenant(&["k1"], &["f1"], &["f3"])
    );
}

#[test]
fn replacing_a_tenant_leaves_the_others_and_a_missing_place_changes_nothing() {
    let all = [tenant(&["a"], &[], &[]), tenant(&["b"], &[], &[])];
    let one = replace(&all, 1, tenant(&["c"], &[], &[]));
    assert_eq!(one[0], all[0]);
    assert_eq!(one[1], tenant(&["c"], &[], &[]));
    assert_eq!(replace(&all, 2, Tenant::default()), all.to_vec());
}

#[test]
fn the_verdict_of_a_store_the_engine_wrote_to() {
    let seen = Recorded {
        store: b"s1".to_vec(),
        generation: 5,
    };
    assert_eq!(verdict(None, b"s1", 0), Verdict::Fresh);
    assert_eq!(verdict(Some(&seen), b"s1", 5), Verdict::Same);
    assert_eq!(verdict(Some(&seen), b"s1", 9), Verdict::Same);
    assert_eq!(verdict(Some(&seen), b"s1", 4), Verdict::StoreBehind);
    assert_eq!(verdict(Some(&seen), b"s2", 9), Verdict::OtherStore);
    assert_eq!(verdict(Some(&seen), b"s2", 0), Verdict::OtherStore);
    assert_eq!(record(5, 3), 5);
    assert_eq!(record(5, 8), 8);
}

#[test]
fn the_layers_a_store_lacks_are_the_places_of_its_no() {
    assert_eq!(missing(&[true, false, true, false]), vec![1, 3]);
    assert_eq!(missing(&[]), Vec::<usize>::new());
}

/// A generator of numbers: the same histories at every run.
struct Walk(u64);

impl Walk {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn some(&mut self, universe: &[Key]) -> Vec<Key> {
        let mut v: Vec<Key> = universe
            .iter()
            .filter(|_| self.below(3) == 0)
            .cloned()
            .collect();
        v.sort();
        v
    }
}

fn universe() -> Vec<Key> {
    let mut v: Vec<Key> = (0..12u8).map(|n| vec![b'k', n]).collect();
    v.push(b"k".to_vec());
    v.push(Vec::new());
    v.sort();
    v
}

/// The sets of the model: what each tenant declared, by plain `BTreeSet`s.
#[derive(Clone, Default)]
struct Model {
    keep: BTreeSet<Key>,
    live: BTreeSet<Key>,
    journal: BTreeSet<Key>,
}

fn of(set: &BTreeSet<Key>) -> Vec<Key> {
    set.iter().cloned().collect()
}

/// A random history of declarations, puts and removals by four tenants: after
/// every step the sets are those of a model made of `BTreeSet`s, no
/// tenant's declaration moves another's, a put stays until its tenant
/// declares, and a key is removable exactly when no tenant retains it.
#[test]
fn the_sets_of_ten_thousand_histories_are_those_of_the_model() {
    let all = universe();
    for seed in 1..=10_000u64 {
        let mut walk = Walk(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut real = vec![Tenant::default(); 4];
        let mut model = vec![Model::default(); 4];
        for _ in 0..20 {
            let at = walk.below(4) as usize;
            let before = real.clone();
            let chosen = walk.some(&all);
            let chosen_set: BTreeSet<Key> = chosen.iter().cloned().collect();
            let m = &mut model[at];
            let next = match walk.below(4) {
                0 => {
                    m.keep = chosen_set;
                    m.journal.clear();
                    declare_keep(&real[at], chosen)
                }
                1 => {
                    m.live = chosen_set;
                    m.journal.clear();
                    declare_live(&real[at], chosen)
                }
                2 => {
                    m.journal.extend(chosen_set);
                    put(&real[at], &chosen)
                }
                _ => {
                    m.live = m.live.difference(&chosen_set).cloned().collect();
                    m.journal = m.journal.difference(&chosen_set).cloned().collect();
                    forget(&real[at], &chosen)
                }
            };
            real = replace(&real, at, next);
            for (u, t) in real.iter().enumerate() {
                assert!(is_set(&t.keep) && is_set(&t.live) && is_set(&t.journal));
                assert_eq!(of(&model[u].keep), t.keep, "{seed}");
                assert_eq!(of(&model[u].live), t.live, "{seed}");
                assert_eq!(of(&model[u].journal), t.journal, "{seed}");
                if u != at {
                    assert_eq!(before[u], *t, "{seed}: a declaration moved a tenant");
                    assert_eq!(retained(&before[u]), retained(t));
                }
            }
            let mut retained_by: BTreeSet<Key> = BTreeSet::new();
            for m in &model {
                for k in m.keep.iter().chain(&m.live).chain(&m.journal) {
                    retained_by.insert(k.clone());
                }
            }
            assert_eq!(retained_by_any(&real), of(&retained_by), "{seed}");
            let removable = removable(&all, &real);
            for k in &all {
                assert_eq!(removable.contains(k), !retained_by.contains(k), "{seed}");
            }
            for k in &model[at].journal {
                assert!(!removable.contains(k), "{seed}: a put was removable");
            }
        }
    }
}

/// An engine and a store that only moves forward are never behind; a
/// store that went back, with the same id, always is; another id never is.
#[test]
fn a_store_is_behind_exactly_when_it_went_back() {
    for seed in 1..=10_000u64 {
        let mut walk = Walk(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) | 1);
        let (mut store, mut recorded) = (0u64, 0u64);
        let mut seen = None::<Recorded>;
        for _ in 0..30 {
            if walk.below(3) == 0 {
                store += 1 + walk.below(3);
            }
            let found = verdict(seen.as_ref(), b"s", store);
            assert_ne!(found, Verdict::StoreBehind, "{seed}");
            if walk.below(2) == 0 {
                recorded = record(recorded, store);
                seen = Some(Recorded {
                    store: b"s".to_vec(),
                    generation: recorded,
                });
            }
            if walk.below(10) == 0 && store > 0 {
                store -= 1 + walk.below(store);
                let exact = seen.as_ref().is_some_and(|r| store < r.generation);
                let found = verdict(seen.as_ref(), b"s", store);
                assert_eq!(found == Verdict::StoreBehind, exact, "{seed}");
                assert_eq!(
                    verdict(seen.as_ref(), b"t", store) == Verdict::OtherStore,
                    seen.is_some()
                );
                break;
            }
        }
    }
}

#[test]
fn the_missing_layers_are_the_ones_the_store_does_not_have() {
    for seed in 1..=10_000u64 {
        let mut walk = Walk(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let has: Vec<bool> = (0..walk.below(12)).map(|_| walk.below(2) == 0).collect();
        let lacks = missing(&has);
        let expected: Vec<usize> = (0..has.len()).filter(|i| !has[*i]).collect();
        assert_eq!(lacks, expected);
    }
}
