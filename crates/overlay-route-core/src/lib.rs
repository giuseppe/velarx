// SPDX-License-Identifier: Apache-2.0
//! Who owns which subnet of the container overlay of the peers, and which packets
//! cross it.  The containers of different nodes talk through a tunnel of
//! packets; what keeps a node from sending as a container of another, and a
//! peer from sending as a container of a peer that is not its own, are the
//! checks here.  The shell keeps the peers (a peer is a number it gives
//! each peer id, 0 for the node itself) and reads the packets and the
//! frames from the containers and from the tunnel.
//!
//! A SUBNET is a /24 of the overlay range, the number of its first
//! address.  Every peer, this node too, CLAIMS one subnet at most; the
//! subnet is routed to the one peer that claims it, unless that is this
//! node.  A subnet that two peers claim is routed to none of them.  The
//! rules, for every table and every series of claims and departures:
//!
//! 1. Nothing panics, whatever the numbers and the bytes.
//! 2. A peer has at most one claim; `claim` replaces its previous one.
//! 3. [`holder`] is the peer of the routes: the one peer that claims the
//!    subnet, if it is not this node.
//! 4. `claim` and `remove` answer the peers that lost their route
//!    (`withdrawn`) and those that got one (`restored`): exactly those
//!    whose route differs before and after (a peer that moved from one
//!    routed subnet to another is in neither).
//! 5. [`subnet_network`] is a /24 inside the range, for a prefix of 8 to
//!    16 bits.
//! 6. A frame of a container is forwarded only if it is IPv4 of at least
//!    20 bytes and its source is the address of the container; one for the
//!    node itself is not forwarded ([`outbound`]).
//! 7. A packet of a peer is delivered only if it is IPv4 of at least 20
//!    bytes and its source is in a subnet that is routed to that peer
//!    ([`inbound`]).
//! 8. An ARP answer is made only for a request for the address of the node
//!    and is 42 bytes ([`arp_reply`]).
//!
//! Written to be translated (tools/verify): plain integers, structs and
//! vectors, index loops, no closure, no iterator adapter.  The work is
//! linear (quadratic for a change) in the peers.

/// A subnet and the peer that claims it.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct Claim {
    pub peer: u64,
    pub subnet: u32,
}

/// The peers whose route a change took or gave back.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Routed {
    pub withdrawn: Vec<u64>,
    pub restored: Vec<u64>,
}

/// The first address of the /24 that `hash` (the first four bytes of the
/// digest of the peer id and the attempt) picks in the range that starts at
/// `base` (a network address) and has `prefix` bits: the high bits of the
/// hash say which of the 2^(24-prefix) subnets.  The range is aligned (its
/// low bits are 0) and has 8 to 16 bits; the hash adds under them.
#[allow(clippy::implicit_saturating_sub)] // (`saturating_sub` is a library call the proofs would model)
pub fn subnet_network(base: u32, prefix: u32, hash: u32) -> u32 {
    let free = if prefix < 24 { 24 - prefix } else { 0 };
    let index = if free == 0 { 0 } else { hash >> (32 - free) };
    base + (index << 8)
}

/// The subnet of an address: its /24.
pub fn subnet_of(address: u32) -> u32 {
    address / 256 * 256
}

/// The subnet `peer` claims.
pub fn claimed(claims: &[Claim], peer: u64) -> Option<u32> {
    let mut i = 0;
    while i < claims.len() {
        if claims[i].peer == peer {
            return Some(claims[i].subnet);
        }
        i += 1;
    }
    None
}

/// The peer the packets for `subnet` go to: the one peer that claims it,
/// unless that is `local`.
pub fn holder(claims: &[Claim], local: u64, subnet: u32) -> Option<u64> {
    let mut found = None;
    let mut many = false;
    let mut i = 0;
    while i < claims.len() {
        if claims[i].subnet == subnet {
            if found.is_some() {
                many = true;
            }
            found = Some(claims[i].peer);
        }
        i += 1;
    }
    match found {
        Some(peer) if !many && peer != local => Some(peer),
        _ => None,
    }
}

/// Whether `peer` has a route: the subnet it claims is routed to it.
pub fn has_route(claims: &[Claim], local: u64, peer: u64) -> bool {
    match claimed(claims, peer) {
        Some(subnet) => holder(claims, local, subnet) == Some(peer),
        None => false,
    }
}

/// The peers other than `peer` that claim `subnet`.
pub fn others(claims: &[Claim], peer: u64, subnet: u32) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < claims.len() {
        if claims[i].subnet == subnet && claims[i].peer != peer {
            out.push(claims[i].peer);
        }
        i += 1;
    }
    out
}

/// No peer changed.
fn nothing() -> Routed {
    Routed {
        withdrawn: Vec::new(),
        restored: Vec::new(),
    }
}

/// The holders (see [`holder`]) of the subnets `subnets`: those that have
/// one.
fn holders(claims: &[Claim], local: u64, subnets: &[u32]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < subnets.len() {
        if let Some(peer) = holder(claims, local, subnets[i]) {
            out.push(peer);
        }
        i += 1;
    }
    out
}

/// The peers of `peers` that are not in `others`.
fn missing(peers: &[u64], others: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < peers.len() {
        if !contains(others, peers[i]) {
            out.push(peers[i]);
        }
        i += 1;
    }
    out
}

fn contains(peers: &[u64], peer: u64) -> bool {
    let mut i = 0;
    while i < peers.len() {
        if peers[i] == peer {
            return true;
        }
        i += 1;
    }
    false
}

/// The claims of `claims` that are not `peer`'s.
fn without(claims: &[Claim], peer: u64) -> Vec<Claim> {
    let mut kept = Vec::new();
    let mut i = 0;
    while i < claims.len() {
        if claims[i].peer != peer {
            kept.push(claims[i]);
        }
        i += 1;
    }
    kept
}

/// `peer` claims `subnet`, in place of the one it claimed before: the
/// claim of `local` is never changed.  The routes that change are those of
/// the two subnets the change touches (the one given up and the new one),
/// so the peers that lost a route are the holders of them before and not
/// after, and those that got one the holders after and not before.
pub fn claim(claims: &mut Vec<Claim>, local: u64, peer: u64, subnet: u32) -> Routed {
    if peer == local {
        return nothing();
    }
    let mut touched = vec![subnet];
    if let Some(old) = claimed(claims, peer) {
        if old != subnet {
            touched.push(old);
        }
    }
    let before = holders(claims, local, &touched);
    let mut next = without(claims, peer);
    next.push(Claim { peer, subnet });
    *claims = next;
    let after = holders(claims, local, &touched);
    Routed {
        withdrawn: missing(&before, &after),
        restored: missing(&after, &before),
    }
}

/// `peer` is gone: its claim goes (never that of `local`).
pub fn remove(claims: &mut Vec<Claim>, local: u64, peer: u64) -> Routed {
    if peer == local {
        return nothing();
    }
    let mut touched = Vec::new();
    if let Some(subnet) = claimed(claims, peer) {
        touched.push(subnet);
    }
    let before = holders(claims, local, &touched);
    *claims = without(claims, peer);
    let after = holders(claims, local, &touched);
    Routed {
        withdrawn: missing(&before, &after),
        restored: missing(&after, &before),
    }
}

/// The four bytes of `bytes` from `at`, first byte first, as one number.
fn word(bytes: &[u8], at: usize) -> u32 {
    (bytes[at] as u32) * 16_777_216
        + (bytes[at + 1] as u32) * 65_536
        + (bytes[at + 2] as u32) * 256
        + bytes[at + 3] as u32
}

/// The two bytes of `bytes` from `at`, first byte first, as one number.
fn half(bytes: &[u8], at: usize) -> u16 {
    (bytes[at] as u16) * 256 + bytes[at + 1] as u16
}

/// An Ethernet frame of the container whose address is `own`, whose ethertype
/// says IPv4: the address its packet goes to, when the packet is to be sent
/// on.  A packet shorter than an IPv4 header, from another address than the
/// container's, or for the node itself (`node`: the kernel's) is not.
pub fn outbound(frame: &[u8], own: u32, node: u32) -> Option<u32> {
    if frame.len() < 14 + 20 {
        return None;
    }
    if word(frame, 14 + 12) != own {
        return None;
    }
    let dest = word(frame, 14 + 16);
    if dest == node {
        return None;
    }
    Some(dest)
}

/// An IP packet that the peer `peer` sent: the address it goes to, when the
/// packet is to be delivered.  It is IPv4 with a whole header, and the
/// subnet of its source is routed to `peer` ([`holder`]): a peer sends from
/// the containers of its own subnet only.
pub fn inbound(claims: &[Claim], local: u64, peer: u64, ip_packet: &[u8]) -> Option<u32> {
    if ip_packet.len() < 20 || ip_packet[0] / 16 != 4 {
        return None;
    }
    match holder(claims, local, subnet_of(word(ip_packet, 12))) {
        Some(holder) if holder == peer => Some(word(ip_packet, 16)),
        _ => None,
    }
}

/// The ARP answer to the frame `frame`, when it asks (Ethernet, IPv4, a
/// request) who has `node`: 42 bytes from `mac`, to the sender.  The
/// frame is the sender's hardware address at 22, its address at 28; the
/// answer is the Ethernet header (to the sender, from us, ARP), then the
/// ARP packet (Ethernet, IPv4, a reply, us, the sender).
pub fn arp_reply(frame: &[u8], node: u32, mac: [u8; 6]) -> Option<[u8; 42]> {
    if frame.len() < 14 + 28 {
        return None;
    }
    // Ethernet, IPv4, addresses of 6 and 4 bytes, a request, for `node`
    if half(frame, 14) != 1
        || half(frame, 16) != 0x0800
        || half(frame, 18) != 0x0604
        || half(frame, 20) != 1
        || word(frame, 14 + 24) != node
    {
        return None;
    }
    #[rustfmt::skip]
    let reply = [
        // to the sender, from us, ARP
        frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        0x08, 0x06,
        // Ethernet, IPv4, 6 and 4 bytes of address, a reply
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02,
        // us
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        (node / 16_777_216) as u8, (node / 65_536) as u8, (node / 256) as u8, node as u8,
        // the sender
        frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
        frame[28], frame[29], frame[30], frame[31],
    ];
    Some(reply)
}

#[cfg(test)]
mod rules;

#[cfg(test)]
mod walk;
