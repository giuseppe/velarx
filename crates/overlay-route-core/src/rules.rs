// SPDX-License-Identifier: Apache-2.0
//! The rules of the crate (see the header of lib.rs), each as a check
//! against a model written the plain way (a map from peer to subnet) and
//! against the bytes of the packet.

use super::*;
use std::collections::BTreeMap;

pub const LOCAL: u64 = 0;

/// The model: the claim of every peer.
pub type Model = BTreeMap<u64, u32>;

/// The peers that have a route, by the definition: the only peer that
/// claims its subnet, other than the node itself.
pub fn routed_peers(model: &Model) -> Vec<u64> {
    model
        .iter()
        .filter(|(peer, subnet)| {
            **peer != LOCAL && model.values().filter(|s| s == subnet).count() == 1
        })
        .map(|(peer, _)| *peer)
        .collect()
}

pub fn holder_of(model: &Model, subnet: u32) -> Option<u64> {
    let claimants: Vec<u64> = model
        .iter()
        .filter(|(_, s)| **s == subnet)
        .map(|(p, _)| *p)
        .collect();
    match claimants[..] {
        [peer] if peer != LOCAL => Some(peer),
        _ => None,
    }
}

/// The claims of the table, as a model (one entry per peer is rule 2).
pub fn model_of(claims: &[Claim]) -> Model {
    let model: Model = claims.iter().map(|c| (c.peer, c.subnet)).collect();
    assert_eq!(model.len(), claims.len(), "a peer has one claim at most");
    model
}

/// One change, applied to the table and to the model, and the rules checked.
pub fn step(claims: &mut Vec<Claim>, model: &mut Model, change: Option<(u64, u32)>, peer: u64) {
    match change {
        Some((peer, subnet)) => {
            if peer != LOCAL {
                model.insert(peer, subnet);
            }
            claim(claims, LOCAL, peer, subnet);
        }
        None => {
            if peer != LOCAL {
                model.remove(&peer);
            }
            remove(claims, LOCAL, peer);
        }
    }
    assert_eq!(model_of(claims), *model);
    // the claims that have a route are those of the peers the model routes
    let routed = routes(claims, LOCAL);
    let mut peers: Vec<u64> = routed.iter().map(|c| c.peer).collect();
    peers.sort();
    assert_eq!(peers, routed_peers(model), "one claim for each routed peer");
    for c in &routed {
        assert_eq!(model.get(&c.peer), Some(&c.subnet));
    }
    for subnet in SUBNETS {
        assert_eq!(holder(claims, LOCAL, subnet), holder_of(model, subnet));
    }
}

/// Every list of up to five records of a name, against the definition.
pub fn check_settle() {
    for len in 0..=5usize {
        for bits in 0..(4u32.pow(len as u32)) {
            let claims: Vec<NameClaim> = (0..len)
                .map(|k| NameClaim {
                    owners: (bits >> (2 * k)) & 1 == 1,
                    answers: (bits >> (2 * k)) & 2 == 2,
                })
                .collect();
            let owned = claims.iter().any(|c| c.owners);
            let want = claims
                .iter()
                .position(|c| c.answers && (c.owners || !owned));
            assert_eq!(settle(&claims), want);
            if let Some(i) = settle(&claims) {
                assert!(claims[i].answers, "only a record that answers");
                assert!(!owned || claims[i].owners, "the owner's, when it has one");
            }
        }
    }
}

pub const SUBNETS: [u32; 3] = [0x0ac8_0100, 0x0ac8_0200, 0x0ac8_0300];

pub fn check_frames() {
    let own = 0x0ac8_0105u32;
    let node = 0x0ac8_0101u32;
    let mut frame = vec![0u8; 14 + 20];
    frame[14 + 12..14 + 16].copy_from_slice(&own.to_be_bytes());
    frame[14 + 16..14 + 20].copy_from_slice(&0x0ac8_0207u32.to_be_bytes());
    assert_eq!(outbound(&frame, own, node), Some(0x0ac8_0207));
    assert_eq!(outbound(&frame, own + 1, node), None, "another source");
    assert_eq!(outbound(&frame, own, 0x0ac8_0207), None, "for the node");
    // every cut of a frame returns, and only a whole header goes
    for cut in 0..frame.len() {
        assert_eq!(outbound(&frame[..cut], own, node), None);
    }
}

pub fn check_inbound() {
    let claims = [
        Claim {
            peer: LOCAL,
            subnet: SUBNETS[0],
        },
        Claim {
            peer: 2,
            subnet: SUBNETS[1],
        },
        Claim {
            peer: 3,
            subnet: SUBNETS[2],
        },
        Claim {
            peer: 4,
            subnet: SUBNETS[2],
        },
    ];
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[12..16].copy_from_slice(&0x0ac8_0205u32.to_be_bytes());
    packet[16..20].copy_from_slice(&0x0ac8_0107u32.to_be_bytes());
    assert_eq!(inbound(&claims, LOCAL, 2, &packet), Some(0x0ac8_0107));
    assert_eq!(
        inbound(&claims, LOCAL, 3, &packet),
        None,
        "another peer's subnet"
    );
    packet[12..16].copy_from_slice(&0x0ac8_0305u32.to_be_bytes());
    assert_eq!(inbound(&claims, LOCAL, 3, &packet), None, "contested");
    packet[12..16].copy_from_slice(&0x0ac8_0105u32.to_be_bytes());
    assert_eq!(
        inbound(&claims, LOCAL, 2, &packet),
        None,
        "the node's subnet"
    );
    packet[12..16].copy_from_slice(&0x0ac8_0905u32.to_be_bytes());
    assert_eq!(inbound(&claims, LOCAL, 2, &packet), None, "no route");
    packet[12..16].copy_from_slice(&0x0ac8_0205u32.to_be_bytes());
    packet[0] = 0x65;
    assert_eq!(inbound(&claims, LOCAL, 2, &packet), None, "not IPv4");
    for cut in 0..20 {
        assert_eq!(inbound(&claims, LOCAL, 2, &packet[..cut]), None);
    }
}

pub fn check_arp() {
    let mac = [2, 0, 0, 0, 0, 9];
    let node = 0x0ac8_0101u32;
    let mut frame = vec![0u8; 14 + 28];
    frame[12..14].copy_from_slice(&[8, 6]);
    frame[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    frame[22..28].copy_from_slice(&[2, 0, 0, 0, 0, 5]);
    frame[28..32].copy_from_slice(&0x0ac8_0105u32.to_be_bytes());
    frame[38..42].copy_from_slice(&node.to_be_bytes());
    let reply = arp_reply(&frame, node, mac).expect("a reply");
    assert_eq!(reply[..6], [2, 0, 0, 0, 0, 5]);
    assert_eq!(reply[6..12], mac);
    assert_eq!(reply[20..22], [0, 2]);
    assert_eq!(reply[22..28], mac);
    assert_eq!(reply[28..32], node.to_be_bytes());
    assert_eq!(reply[32..38], [2, 0, 0, 0, 0, 5]);
    assert_eq!(reply[38..42], 0x0ac8_0105u32.to_be_bytes());
    assert_eq!(arp_reply(&frame, node + 1, mac), None, "not for the node");
    for at in 14..22 {
        let mut other = frame.clone();
        other[at] ^= 0x80;
        assert_eq!(arp_reply(&other, node, mac), None, "byte {at}");
    }
    for cut in 0..frame.len() {
        assert_eq!(arp_reply(&frame[..cut], node, mac), None);
    }
}

pub fn check_subnet() {
    for prefix in 8..=16u32 {
        let base = 0x0a00_0000u32 | (0x00c8_0000 & !(u32::MAX >> prefix));
        for hash in [0, 1, 0x7fff_ffff, 0x8000_0000, 0xdead_beef, u32::MAX] {
            let network = subnet_network(base, prefix, hash);
            assert_eq!(network & 0xff, 0);
            assert_eq!(
                network & !(u32::MAX >> prefix),
                base & !(u32::MAX >> prefix)
            );
        }
    }
    // (nothing panics for a prefix of any length)
    for prefix in [0, 24, 25, 32, 33, u32::MAX] {
        let _ = subnet_network(0, prefix, u32::MAX);
    }
}
