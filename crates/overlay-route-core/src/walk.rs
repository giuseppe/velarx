// SPDX-License-Identifier: Apache-2.0
//! The small world, every series of it: three peers and the node itself,
//! three subnets, every claim and every departure, in series of up to four
//! changes (the checks of `rules` after each).

use super::rules::*;
use super::*;

fn changes() -> Vec<(Option<(u64, u32)>, u64)> {
    let mut all = Vec::new();
    for peer in 0..4 {
        for subnet in SUBNETS {
            all.push((Some((peer, subnet)), peer));
        }
        all.push((None, peer));
    }
    all
}

fn series(depth: usize, claims: &[Claim], model: &Model, runs: &mut usize) {
    if depth == 0 {
        *runs += 1;
        return;
    }
    for (change, peer) in changes() {
        let (mut claims, mut model) = (claims.to_vec(), model.clone());
        step(&mut claims, &mut model, change, peer);
        series(depth - 1, &claims, &model, runs);
    }
}

#[test]
fn every_series_of_changes_satisfies_the_rules() {
    // (the node claims the first subnet from the start)
    let claims = vec![Claim {
        peer: LOCAL,
        subnet: SUBNETS[0],
    }];
    let model: Model = [(LOCAL, SUBNETS[0])].into();
    let mut runs = 0;
    series(4, &claims, &model, &mut runs);
    assert_eq!(runs, 16 * 16 * 16 * 16);
}

#[test]
fn the_packets_and_the_ranges_satisfy_the_rules() {
    check_frames();
    check_inbound();
    check_arp();
    check_subnet();
}

/// A bigger world and longer series than the walk above reaches: nine
/// peers and the node, five subnets (so most are contested now and then),
/// series of 80 changes drawn at random.  After each change the answer
/// is exactly the change of the routes (`step`), a peer is never in both
/// lists, none is listed twice, and the node never is.
#[test]
fn long_series_in_a_wide_world_answer_exactly_the_change_of_the_routes() {
    let subnets: Vec<u32> = (1..=5).map(|k| 0x0ac8_0000 + k * 256).collect();
    // (a small generator: the crate has no dependency)
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    for _ in 0..2000 {
        let mut claims = vec![Claim {
            peer: LOCAL,
            subnet: subnets[0],
        }];
        let mut model: Model = [(LOCAL, subnets[0])].into();
        for _ in 0..80 {
            let peer = next(10);
            let before = routed_peers(&model);
            let routed = if next(3) == 0 {
                if peer != LOCAL {
                    model.remove(&peer);
                }
                remove(&mut claims, LOCAL, peer)
            } else {
                let subnet = subnets[next(5) as usize];
                if peer != LOCAL {
                    model.insert(peer, subnet);
                }
                claim(&mut claims, LOCAL, peer, subnet)
            };
            let after = routed_peers(&model);
            assert_eq!(model_of(&claims), model);
            let mut withdrawn = routed.withdrawn.clone();
            let mut restored = routed.restored.clone();
            withdrawn.sort();
            restored.sort();
            let lost: Vec<u64> = before
                .iter()
                .filter(|p| !after.contains(p))
                .copied()
                .collect();
            let got: Vec<u64> = after
                .iter()
                .filter(|p| !before.contains(p))
                .copied()
                .collect();
            // (equal to the model's lists: no peer twice, none that kept its route)
            assert_eq!(withdrawn, lost);
            assert_eq!(restored, got);
            assert!(withdrawn.iter().all(|p| !restored.contains(p)));
            assert!(!withdrawn.contains(&LOCAL) && !restored.contains(&LOCAL));
            // and the routes of every peer are those of the model
            for p in 0..10 {
                assert_eq!(has_route(&claims, LOCAL, p), after.contains(&p));
            }
        }
    }
}
