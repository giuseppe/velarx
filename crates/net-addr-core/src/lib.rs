// SPDX-License-Identifier: Apache-2.0
//! The address arithmetic of the bridge networks, on numbers: an IPv4
//! address is a number below 2^32 (`bits` = 32), an IPv6 address one below
//! 2^128 (`bits` = 128).  A SUBNET is an address and a prefix length: the
//! BLOCK of the addresses that begin with the same `prefix` bits.
//!
//! The rules, for every input in the contract of each function (see
//! tools/verify/net-addr-core):
//!
//! 1. Two subnets overlap exactly when some address is in both.
//! 2. A host address of a subnet is in it and is neither its first
//!    address (the network address) nor, for IPv4, its last (the
//!    broadcast address).
//! 3. The IPAM gives a free address of the span it was given, never one
//!    that is used or excluded (the gateway), and finds one whenever there
//!    is one.  It goes round: the address after the last one given comes
//!    first, and an address comes back only after all the others.
//! 4. A subnet of a pool is a block of the pool of the size asked, in the
//!    order of the pool, that overlaps no subnet in use.
//!
//! Written to be translated (tools/verify): plain integers and slices,
//! index loops, no closure, no iterator adapter, no library call.

/// How many IPv6 addresses an allocation looks at, at most.
pub const IP6_SCAN: u128 = 1 << 20;

/// How many subnets of a pool a search looks at, at most.
pub const POOL_SCAN: u128 = 1 << 16;

/// The bits of an address of `bits` bits that a subnet of `prefix` bits
/// leaves free, as a number: `2^(bits - prefix) - 1`.
fn host_mask(bits: u8, prefix: u8) -> u128 {
    if prefix >= bits {
        0
    } else {
        u128::MAX >> (128 - (bits - prefix))
    }
}

/// The first address of the block of `net`, the network address.
pub fn first(bits: u8, net: u128, prefix: u8) -> u128 {
    net & !host_mask(bits, prefix)
}

/// The last address of the block of `net`, the broadcast address of an
/// IPv4 subnet.
pub fn last(bits: u8, net: u128, prefix: u8) -> u128 {
    net | host_mask(bits, prefix)
}

/// Whether `ip` is in the block of `net`.
pub fn in_block(bits: u8, net: u128, prefix: u8, ip: u128) -> bool {
    (ip ^ net) & !host_mask(bits, prefix) == 0
}

/// Whether the blocks of `a` and `b` have an address in common.  Two blocks
/// are either nested or apart, so one of them has the first address of the
/// other.
pub fn overlaps(bits: u8, a: u128, a_prefix: u8, b: u128, b_prefix: u8) -> bool {
    in_block(bits, a, a_prefix, b) || in_block(bits, b, b_prefix, a)
}

/// Whether an IPv4 address can be given to a container: in the subnet,
/// neither the network nor the broadcast address.
pub fn is_host_v4(net: u128, prefix: u8, ip: u128) -> bool {
    in_block(32, net, prefix, ip) && ip != first(32, net, prefix) && ip != last(32, net, prefix)
}

/// Whether an IPv6 address can be given to a container: in the subnet, not
/// the subnet-router anycast address (the network address).
pub fn is_host_v6(net: u128, prefix: u8, ip: u128) -> bool {
    in_block(128, net, prefix, ip) && ip != first(128, net, prefix)
}

/// The addresses of an IPv4 subnet the IPAM may give, from the first to the
/// last, within `lo..=hi` (the range of the network): the host addresses.
/// A subnet with no host (a prefix over 30) has an empty span, `first` after
/// `last`.
pub fn span_v4(net: u128, prefix: u8, lo: u128, hi: u128) -> (u128, u128) {
    if prefix > 30 {
        return (1, 0);
    }
    let mut from = first(32, net, prefix) + 1;
    if from < lo {
        from = lo;
    }
    let mut to = last(32, net, prefix) - 1;
    if to > hi {
        to = hi;
    }
    (from, to)
}

/// The addresses of an IPv6 subnet the IPAM may give: every one but the
/// network address, the first `IP6_SCAN` of them at most.  A subnet of one
/// address (a prefix of 128) has an empty span.
pub fn span_v6(net: u128, prefix: u8) -> (u128, u128) {
    if prefix > 127 {
        return (1, 0);
    }
    let from = first(128, net, prefix) + 1;
    let to = last(128, net, prefix);
    if to - from >= IP6_SCAN {
        (from, from + IP6_SCAN - 1)
    } else {
        (from, to)
    }
}

/// Whether `x` is one of `list`.
fn has(list: &[u128], x: u128) -> bool {
    let mut i = 0;
    while i < list.len() {
        if list[i] == x {
            return true;
        }
        i += 1;
    }
    false
}

/// The address the IPAM gives from `first..=last` (at most 2^64 of them):
/// the first one that is neither in `used` nor in `excluded`, from the one
/// after `after` (the last one given; when it is not in the span, or is its
/// last address, from `first`) up to `last`, then from `first` up to
/// `after`: an address comes back only after all the others.  None when
/// there is no such address.
pub fn pick(
    first: u128,
    last: u128,
    after: Option<u128>,
    used: &[u128],
    excluded: &[u128],
) -> Option<u128> {
    if first > last {
        return None;
    }
    let count = last - first + 1;
    let mut start = 0;
    if let Some(a) = after {
        if first <= a && a < last {
            start = a + 1 - first;
        }
    }
    let mut k = 0;
    while k < count {
        let mut at = start + k;
        if at >= count {
            at -= count;
        }
        let ip = first + at;
        if !has(used, ip) && !has(excluded, ip) {
            return Some(ip);
        }
        k += 1;
    }
    None
}

/// Whether the block of `cand` of `size` bits overlaps one of the subnets
/// `used` (an IPv4 network address and its prefix each).
fn overlaps_one(cand: u128, size: u8, used: &[(u128, u8)]) -> bool {
    let mut i = 0;
    while i < used.len() {
        if overlaps(32, cand, size, used[i].0, used[i].1) {
            return true;
        }
        i += 1;
    }
    false
}

/// The first subnet of `size` bits of the pool `base`/`base_prefix` (IPv4)
/// that overlaps none of `used`: the blocks of the pool in order of address,
/// the first `POOL_SCAN` of them at most.  None when a pool is smaller than
/// its subnets, or its subnets have no host (over 30 bits), or each block
/// looked at overlaps one in use.
pub fn pick_subnet(base: u128, base_prefix: u8, size: u8, used: &[(u128, u8)]) -> Option<u128> {
    if size < base_prefix || size > 30 {
        return None;
    }
    let step = 1u128 << (32 - size);
    let count = 1u128 << (size - base_prefix);
    let limit = if count < POOL_SCAN { count } else { POOL_SCAN };
    let from = first(32, base, base_prefix);
    let mut i = 0;
    while i < limit {
        let cand = from + i * step;
        if !overlaps_one(cand, size, used) {
            return Some(cand);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every block of a space of `bits` bits: (a number, a prefix).
    fn blocks(bits: u8) -> Vec<(u128, u8)> {
        let mut all = Vec::new();
        for prefix in 0..=bits {
            for net in 0..1u128 << bits {
                all.push((net, prefix));
            }
        }
        all
    }

    #[test]
    fn a_block_is_the_addresses_that_share_the_prefix() {
        for bits in [1u8, 4, 6] {
            for (net, prefix) in blocks(bits) {
                let h = bits - prefix;
                let (f, l) = (first(bits, net, prefix), last(bits, net, prefix));
                assert_eq!(f, net >> h << h, "{bits} {net} {prefix}");
                assert_eq!(l, f + (1 << h) - 1);
                for ip in 0..1u128 << bits {
                    assert_eq!(in_block(bits, net, prefix, ip), f <= ip && ip <= l);
                }
            }
        }
    }

    #[test]
    fn two_subnets_overlap_when_an_address_is_in_both() {
        for bits in [1u8, 3, 5] {
            let all = blocks(bits);
            for &(a, ap) in &all {
                for &(b, bp) in &all {
                    let shared = (0..1u128 << bits)
                        .any(|x| in_block(bits, a, ap, x) && in_block(bits, b, bp, x));
                    assert_eq!(overlaps(bits, a, ap, b, bp), shared, "{a}/{ap} {b}/{bp}");
                }
            }
        }
    }

    #[test]
    fn the_masks_of_the_real_sizes() {
        assert_eq!(first(32, 0x0a01_0203, 8), 0x0a00_0000);
        assert_eq!(last(32, 0x0a01_0203, 8), 0x0aff_ffff);
        assert_eq!(first(32, 5, 0), 0);
        assert_eq!(last(32, 5, 0), u128::from(u32::MAX));
        assert_eq!(first(32, 5, 32), 5);
        assert_eq!(last(32, 5, 32), 5);
        assert_eq!(last(128, 0, 0), u128::MAX);
        assert_eq!(first(128, u128::MAX, 0), 0);
        assert_eq!(last(128, 1 << 127, 1), u128::MAX);
        assert_eq!(first(128, u128::MAX, 128), u128::MAX);
        assert!(in_block(128, 0, 0, u128::MAX));
        assert!(!in_block(32, 0x0a00_0000, 8, 0x0b00_0000));
    }

    #[test]
    fn a_host_is_not_the_network_nor_the_broadcast_address() {
        let net = 0x0a00_0100;
        assert!(!is_host_v4(net, 24, net));
        assert!(is_host_v4(net, 24, net + 1));
        assert!(is_host_v4(net, 24, net + 254));
        assert!(!is_host_v4(net, 24, net + 255));
        assert!(!is_host_v4(net, 24, net + 256));
        assert!(!is_host_v4(net, 24, net - 1));
        assert!(!is_host_v4(net, 31, net + 1));
        let net6 = 0xfd00_u128 << 112;
        assert!(!is_host_v6(net6, 64, net6));
        assert!(is_host_v6(net6, 64, net6 + 1));
        assert!(is_host_v6(net6, 64, last(128, net6, 64)));
        assert!(!is_host_v6(net6, 64, last(128, net6, 64) + 1));
    }

    #[test]
    fn the_span_has_the_hosts_only() {
        let net = 0x0a00_0100;
        assert_eq!(span_v4(net, 24, 0, u128::MAX), (net + 1, net + 254));
        assert_eq!(span_v4(net, 30, 0, u128::MAX), (net + 1, net + 2));
        // (a range of the network narrows it, and cannot widen it)
        assert_eq!(span_v4(net, 24, net + 10, net + 20), (net + 10, net + 20));
        assert_eq!(span_v4(net, 24, 0, net + 20), (net + 1, net + 20));
        assert_eq!(span_v4(net, 24, 0, net + 9999).1, net + 254);
        assert_eq!(span_v4(net, 31, 0, u128::MAX), (1, 0));
        assert_eq!(span_v4(0, 32, 0, u128::MAX), (1, 0));
        assert_eq!(span_v4(0, 0, 0, u128::MAX), (1, u128::from(u32::MAX) - 1));
        let net6 = 0xfd00_u128 << 112;
        assert_eq!(span_v6(net6, 126), (net6 + 1, net6 + 3));
        assert_eq!(span_v6(net6, 127), (net6 + 1, net6 + 1));
        assert_eq!(span_v6(net6, 128), (1, 0));
        assert_eq!(span_v6(net6, 64), (net6 + 1, net6 + IP6_SCAN));
        assert_eq!(span_v6(0, 0), (1, IP6_SCAN));
        // (exactly IP6_SCAN addresses, or all there are)
        assert_eq!(span_v6(net6, 107), (net6 + 1, net6 + IP6_SCAN));
        assert_eq!(span_v6(net6, 108), (net6 + 1, net6 + IP6_SCAN - 1));
    }

    #[test]
    fn the_ipam_goes_round() {
        let used = [12, 14];
        let gateway = [11];
        // after 10: 11 is the gateway, 12 is used, 13 is free
        assert_eq!(pick(11, 15, Some(10), &used, &gateway), Some(13));
        // the first after the last one given
        assert_eq!(pick(11, 15, Some(13), &used, &gateway), Some(15));
        // past the end: back to the beginning, the gateway still left out
        assert_eq!(pick(11, 15, Some(15), &used, &gateway), Some(13));
        assert_eq!(pick(11, 15, None, &used, &gateway), Some(13));
        // the last of the span, as `after`, is the whole span again
        assert_eq!(pick(11, 15, Some(14), &[], &[]), Some(15));
        assert_eq!(pick(11, 15, Some(15), &[], &[]), Some(11));
        // an `after` outside the span is no `after`
        assert_eq!(pick(11, 15, Some(3), &[], &[]), Some(11));
        assert_eq!(pick(11, 15, Some(99), &[], &[]), Some(11));
        // the one address left, behind `after`
        assert_eq!(pick(11, 15, Some(12), &[11, 13, 14, 15], &[]), Some(12));
        assert_eq!(pick(11, 15, Some(12), &[11, 12, 13, 14, 15], &[]), None);
        assert_eq!(pick(11, 15, Some(12), &[11, 12, 13, 14], &[15]), None);
        // an empty span, a span of one address
        assert_eq!(pick(2, 1, None, &[], &[]), None);
        assert_eq!(pick(7, 7, Some(7), &[], &[]), Some(7));
        assert_eq!(pick(7, 7, None, &[7], &[]), None);
    }

    #[test]
    fn the_ipam_finds_a_free_address_whenever_there_is_one() {
        // every set of used and excluded addresses of a span of 5
        for blocked in 0u32..1 << 5 {
            let list: Vec<u128> = (0..5).filter(|i| blocked >> i & 1 == 1).collect();
            let (used, excluded) = list.split_at(list.len() / 2);
            for after in [None, Some(0), Some(2), Some(4), Some(5)] {
                let got = pick(0, 4, after, used, excluded);
                let start = match after {
                    Some(a) if a < 4 => a + 1,
                    _ => 0,
                };
                let order = (start..5).chain(0..start);
                let want = order.into_iter().find(|x| !list.contains(x));
                assert_eq!(got, want, "{list:?} {after:?}");
            }
        }
    }

    #[test]
    fn a_subnet_of_a_pool_overlaps_none_in_use() {
        let b = 0x0a5a_0000;
        let used = [(b, 24), (b + 256, 24), (b + 512, 25)];
        assert_eq!(pick_subnet(b, 16, 24, &used), Some(b + 768));
        assert_eq!(pick_subnet(b, 16, 24, &[]), Some(b));
        // the whole pool is in use
        assert_eq!(pick_subnet(b, 16, 24, &[(b, 16)]), None);
        // a smaller subnet fits in what is left of a block
        assert_eq!(pick_subnet(b, 16, 26, &[(b, 25)]), Some(b + 128));
        // a pool larger than a subnet, and a pool of one subnet
        assert_eq!(pick_subnet(b, 24, 24, &[]), Some(b));
        assert_eq!(pick_subnet(b, 24, 24, &[(b + 77, 32)]), None);
        // a size smaller than the pool, or with no host
        assert_eq!(pick_subnet(b, 24, 16, &[]), None);
        assert_eq!(pick_subnet(b, 16, 31, &[]), None);
        // a base that is not the first of its block is the block
        assert_eq!(pick_subnet(b + 5, 16, 24, &[(b, 24)]), Some(b + 256));
        // a pool is looked at up to POOL_SCAN subnets: of the 131072 /25 of
        // a /8 the first 65536 are in use, and the others are not looked at
        let wide = 0x0a00_0000;
        assert_eq!(pick_subnet(wide, 8, 25, &[(wide, 9)]), None);
        assert_eq!(
            pick_subnet(wide, 8, 25, &[(wide, 10)]),
            Some(wide + (1 << 22))
        );
    }
}
