// SPDX-License-Identifier: Apache-2.0
//! The rules of the crate on every small input, against a plain statement
//! of each (the Lean claims of tools/verify/answer-core are the same rules
//! for every input).

use super::*;

const VERITIES: [Verity; 3] = [Verity::None, Verity::Kernel, Verity::OnOpen];
const IDMAPS: [Idmap; 3] = [Idmap::None, Idmap::Applied, Idmap::Mount];
const BOOLS: [bool; 2] = [false, true];

fn d(b: u8) -> Vec<u8> {
    vec![b]
}

/// Every list of up to `n` digests among `a` and `b` (`[]`, `a`, `b`, `aa`..).
fn lists(n: usize) -> Vec<Vec<Vec<u8>>> {
    let mut all = vec![vec![]];
    let mut last = vec![vec![]];
    for _ in 0..n {
        last = last
            .iter()
            .flat_map(|l: &Vec<Vec<u8>>| {
                (*b"ab").map(|x| {
                    let mut l = l.clone();
                    l.push(d(x));
                    l
                })
            })
            .collect();
        all.extend(last.clone());
    }
    all
}

#[test]
fn the_digests_are_accepted_exactly_when_the_rules_say() {
    let measured_all = lists(3);
    // what a layer accepts: nothing, a, b, or both
    let accepts_all = lists(2);
    let mut accepted_all: Vec<Vec<Vec<Vec<u8>>>> = vec![vec![]];
    for _ in 0..3 {
        let mut next = Vec::new();
        for a in &accepted_all {
            for l in &accepts_all {
                let mut a = a.clone();
                a.push(l.clone());
                next.push(a);
            }
        }
        accepted_all.extend(next);
        accepted_all.sort();
        accepted_all.dedup();
    }
    let mut n = 0;
    for accepted in &accepted_all {
        for measured in &measured_all {
            for done in VERITIES {
                for fd in BOOLS {
                    for server in BOOLS {
                        for lease in BOOLS {
                            for enforce in BOOLS {
                                let got = check_verity(
                                    enforce,
                                    accepted,
                                    done,
                                    measured,
                                    (fd, server, lease),
                                );
                                let followers = !((server || lease) && !fd);
                                let positions = measured.len() == accepted.len()
                                    && measured.iter().zip(accepted).all(|(m, a)| a.contains(m));
                                let ok = followers
                                    && if enforce {
                                        done != Verity::None
                                            && (done != Verity::OnOpen || server)
                                            && positions
                                    } else {
                                        done == Verity::None && measured.is_empty()
                                    };
                                assert_eq!(got.is_ok(), ok, "{accepted:?} {measured:?} {done:?}");
                                if let Err(VerityRefused::Unaccepted(i)) = got {
                                    assert!(!accepted[i].contains(&measured[i]));
                                    assert!((0..i).all(|j| accepted[j].contains(&measured[j])));
                                }
                                n += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(n > 10_000);
}

#[test]
fn a_digest_is_accepted_for_its_own_layer_only() {
    let accepted = vec![vec![d(1)], vec![d(2)]];
    let ok =
        |m: Vec<Vec<u8>>| check_verity(true, &accepted, Verity::Kernel, &m, (true, false, false));
    assert_eq!(ok(vec![d(1), d(2)]), Ok(()));
    assert_eq!(ok(vec![d(2), d(1)]), Err(VerityRefused::Unaccepted(0)));
    assert_eq!(ok(vec![d(1)]), Err(VerityRefused::Count));
    // a longer digest that starts with an accepted one is another digest
    assert_eq!(
        ok(vec![vec![1, 1], d(2)]),
        Err(VerityRefused::Unaccepted(0))
    );
}

#[test]
fn the_mapping_is_accepted_exactly_when_the_rules_say() {
    for mapped in BOOLS {
        for idmap_mount in BOOLS {
            for label in BOOLS {
                for plan_maps in BOOLS {
                    for idmap in IDMAPS {
                        for labelled in BOOLS {
                            let ask = AskedIds {
                                mapped,
                                idmap_mount,
                                label,
                            };
                            let ok = (!labelled || label)
                                && match idmap {
                                    Idmap::Mount => idmap_mount && plan_maps,
                                    Idmap::None => !mapped && !plan_maps,
                                    Idmap::Applied => mapped && !plan_maps,
                                };
                            assert_eq!(
                                check_idmap(ask, plan_maps, idmap, labelled).is_ok(),
                                ok,
                                "{ask:?} {plan_maps} {idmap:?} {labelled}"
                            );
                        }
                    }
                }
            }
        }
    }
    for idmap in IDMAPS {
        assert_eq!(plan_idmap(idmap), idmap == Idmap::Mount);
    }
    assert!(label_missing(true, false));
    assert!(!label_missing(true, true) && !label_missing(false, false));
}

#[test]
fn the_way_follows_what_enforces() {
    for v in VERITIES {
        let w = way_of(v);
        assert_eq!(w.kernel_verity, v != Verity::None);
        assert_eq!(w.on_open, v == Verity::OnOpen);
    }
    assert!(server_missing(true, false));
    assert!(!server_missing(true, true) && !server_missing(false, false));
}

#[test]
fn a_range_that_wraps_does_not_fit() {
    for index in [
        0,
        1,
        46,
        47,
        48,
        1 << 31,
        u32::MAX - 2,
        u32::MAX - 1,
        u32::MAX,
    ] {
        for server in BOOLS {
            for lease in BOOLS {
                let end = u64::from(index) + u64::from(width(server, lease));
                assert_eq!(fits(index, server, lease, 48), end <= 48, "{index}");
                assert_eq!(
                    fits(index, server, lease, u32::MAX),
                    end <= u64::from(u32::MAX)
                );
            }
        }
    }
    assert!(!fits(u32::MAX, true, true, u32::MAX));
    assert!(followers(u32::MAX, true, true, u32::MAX).is_none());
}

fn shapes(n: usize) -> Vec<Vec<Shape>> {
    let one = [(false, false), (true, false), (false, true), (true, true)]
        .map(|(server, lease)| Shape { server, lease });
    let mut all = vec![vec![]];
    let mut last: Vec<Vec<Shape>> = vec![vec![]];
    for _ in 0..n {
        last = last
            .iter()
            .flat_map(|l| {
                one.map(|s| {
                    let mut l = l.clone();
                    l.push(s);
                    l
                })
            })
            .collect();
        all.extend(last.clone());
    }
    all
}

#[test]
fn the_places_are_consecutive_and_disjoint() {
    for first in [0, 1, 2, 3, 40] {
        for max in [4, 16, 48] {
            for list in shapes(5) {
                let mut want = Vec::new();
                let mut at = first;
                let mut bad = None;
                for (i, s) in list.iter().enumerate() {
                    if u64::from(at) + u64::from(width(s.server, s.lease)) > u64::from(max) {
                        bad = Some(i);
                        break;
                    }
                    want.push(at);
                    at += width(s.server, s.lease);
                }
                match (places(first, &list, max), bad) {
                    (Ok(got), None) => {
                        assert_eq!(got, want);
                        let ranges: Vec<_> = got
                            .iter()
                            .zip(&list)
                            .map(|(&index, s)| Range {
                                index,
                                server: s.server,
                                lease: s.lease,
                            })
                            .collect();
                        assert_eq!(first_clash(&ranges), None);
                        assert!(got
                            .iter()
                            .zip(&list)
                            .all(|(&i, s)| fits(i, s.server, s.lease, max)));
                    }
                    (Err(i), Some(j)) => assert_eq!(i, j),
                    (got, bad) => panic!("{got:?} {bad:?}"),
                }
            }
        }
    }
}

#[test]
fn a_clash_is_two_ranges_with_a_descriptor_in_common() {
    let ranges = |l: &[(u32, bool, bool)]| -> Vec<Range> {
        l.iter()
            .map(|&(index, server, lease)| Range {
                index,
                server,
                lease,
            })
            .collect()
    };
    // a root with a server at 0 has 0 and 1; a mount at 1 starts elsewhere
    // and still has the root's pidfd
    let r = ranges(&[(0, true, false), (1, false, false)]);
    assert_eq!(
        first_clash(&r),
        Some(Clash {
            earlier: 0,
            later: 1
        })
    );
    // the same start is a clash as well
    let r = ranges(&[(0, false, false), (0, false, false)]);
    assert_eq!(
        first_clash(&r),
        Some(Clash {
            earlier: 0,
            later: 1
        })
    );
    // touching ranges do not clash
    let r = ranges(&[(0, true, true), (3, false, false), (4, true, false)]);
    assert_eq!(first_clash(&r), None);
    let r = ranges(&[(4, false, false), (0, true, false), (3, true, true)]);
    assert_eq!(
        first_clash(&r),
        Some(Clash {
            earlier: 0,
            later: 2
        })
    );
    // brute force: every set of up to four mounts among eight places
    let mut n = 0;
    for a in 0..6u32 {
        for b in 0..6u32 {
            for c in 0..6u32 {
                for sh in 0..64u32 {
                    let r = ranges(&[
                        (a, sh & 1 != 0, sh & 2 != 0),
                        (b, sh & 4 != 0, sh & 8 != 0),
                        (c, sh & 16 != 0, sh & 32 != 0),
                    ]);
                    let want = (1..3).find_map(|later| {
                        (0..later)
                            .find(|&e| overlap(r[e], r[later]))
                            .map(|earlier| Clash { earlier, later })
                    });
                    assert_eq!(first_clash(&r), want);
                    let share = |x: Range, y: Range| {
                        let set = |z: Range| {
                            (z.index..z.index + width(z.server, z.lease)).collect::<Vec<_>>()
                        };
                        set(x).iter().any(|p| set(y).contains(p))
                    };
                    assert_eq!(overlap(r[0], r[1]), share(r[0], r[1]));
                    n += 1;
                }
            }
        }
    }
    assert_eq!(n, 6 * 6 * 6 * 64);
}

#[test]
fn what_follows_a_mount_is_in_the_order_the_engine_passes_it() {
    for index in 0..48 {
        for server in BOOLS {
            for lease in BOOLS {
                let got = followers(index, server, lease, 48);
                if !fits(index, server, lease, 48) {
                    assert!(got.is_none());
                    continue;
                }
                let f = got.unwrap();
                // the mount, then the server, then the lease, one place each
                let mut order = vec![index];
                order.extend(f.server);
                order.extend(f.lease);
                assert_eq!(
                    order,
                    (index..index + width(server, lease)).collect::<Vec<_>>()
                );
                assert_eq!(f.server.is_some(), server);
                assert_eq!(f.lease.is_some(), lease);
            }
        }
    }
}
