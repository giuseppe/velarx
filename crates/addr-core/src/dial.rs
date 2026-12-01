// SPDX-License-Identifier: Apache-2.0
//! Which addresses a node does not dial.  The addresses a peer tells (its
//! listen addresses, the peers it names) may be loopback, link-local,
//! multicast or reserved: no node of a swarm is reached there.  The shell
//! (the dial filter of the service of the peers) gives the bytes of an address and
//! gets the class it is refused for, or `PUBLIC` when it is not refused.
//!
//! This is not the table of `local_v4`: private networks (10/8, 172.16/12,
//! 192.168/16, 100.64/10, `fc00::/7`, and the deprecated `fec0::/10`) are
//! not refused here, clusters live there, and the documentation, benchmarking
//! and Teredo ranges are not either.  What is refused is an address of one
//! of these classes (every address refused here is local for `local_v4` and
//! `local_v6`):
//!
//! 1. `LOOPBACK`: 127/8, `::1`.  `UNSPECIFIED`: 0/8, `::`.  `LINK_LOCAL`:
//!    169.254/16, `fe80::/10`.  `MULTICAST`: 224/4, `ff00::/8`.  `RESERVED`:
//!    240/4 (and the broadcast address).
//! 2. An IPv6 address that carries an IPv4 one (the forms of `EMBEDDED` in
//!    lib.rs: compatible, mapped, translated, NAT64, 6to4) is judged by the
//!    IPv4 address inside, in the table of rule 1: a translator or a tunnel
//!    on the path delivers to that address.  So `::ffff:127.0.0.1`,
//!    `::127.0.0.1`, `64:ff9b::7f00:1` and `2002:7f00:1::` are loopback, and
//!    `::ffff:10.0.0.1` is not refused.  (`::1` is loopback, not the
//!    unspecified class of the compatible 0.0.0.1.)
//! 3. Nothing panics, whatever the bytes.
//!
//! Written to be translated (tools/verify): plain integers, no closure, no
//! loop beyond the reading of the bytes.

/// Not refused.
pub const PUBLIC: u8 = 0;
pub const LOOPBACK: u8 = 1;
pub const UNSPECIFIED: u8 = 2;
pub const LINK_LOCAL: u8 = 3;
pub const MULTICAST: u8 = 4;
pub const RESERVED: u8 = 5;

/// The class of the IPv4 address `a`.
pub fn dial_class_v4(a: [u8; 4]) -> u8 {
    class_number_v4(super::v4_number(a))
}

fn class_number_v4(n: u32) -> u8 {
    if (n ^ 0x7f00_0000) >> 24 == 0 {
        LOOPBACK
    } else if n >> 24 == 0 {
        UNSPECIFIED
    } else if (n ^ 0xa9fe_0000) >> 16 == 0 {
        LINK_LOCAL
    } else if (n ^ 0xe000_0000) >> 28 == 0 {
        MULTICAST
    } else if (n ^ 0xf000_0000) >> 28 == 0 {
        RESERVED
    } else {
        PUBLIC
    }
}

/// The class of the IPv6 address `a`.
pub fn dial_class_v6(a: [u8; 16]) -> u8 {
    class_number_v6(super::v6_number(a))
}

fn class_number_v6(n: u128) -> u8 {
    if n == 1 {
        LOOPBACK
    } else if n == 0 {
        UNSPECIFIED
    } else if (n ^ 0xfe80_0000_0000_0000_0000_0000_0000_0000) >> 118 == 0 {
        LINK_LOCAL
    } else if n >> 120 == 0xff {
        MULTICAST
    } else if n >> 32 == 0
        || n >> 32 == 0xffff
        || n >> 32 == 0xffff_0000
        || n >> 32 == 0x0064_ff9b_0000_0000_0000_0000
    {
        // (compatible, mapped, translated, NAT64: the last 32 bits)
        class_number_v4(n as u32)
    } else if n >> 112 == 0x2002 {
        // (6to4: the 32 bits after the first 16)
        class_number_v4((n >> 80) as u32)
    } else {
        PUBLIC
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::*;
    use crate::{local_v4, local_v6};

    /// The classes of the IPv4 prefixes, as the table of the head says.
    fn table_v4() -> Vec<([u8; 4], usize, u8)> {
        vec![
            ([127, 0, 0, 0], 8, LOOPBACK),
            ([0, 0, 0, 0], 8, UNSPECIFIED),
            ([169, 254, 0, 0], 16, LINK_LOCAL),
            ([224, 0, 0, 0], 4, MULTICAST),
            ([240, 0, 0, 0], 4, RESERVED),
        ]
    }

    fn reference_v4(a: [u8; 4]) -> u8 {
        table_v4()
            .iter()
            .find(|(p, len, _)| in_prefix(&a, p, *len))
            .map_or(PUBLIC, |t| t.2)
    }

    /// The statement of `dial_class_v6`: the direct classes, then the
    /// class of the IPv4 address inside.
    fn reference_v6(a: [u8; 16]) -> u8 {
        let direct = [
            (v6([0, 0, 0, 0, 0, 0, 0, 1]), 128, LOOPBACK),
            (v6([0, 0, 0, 0, 0, 0, 0, 0]), 128, UNSPECIFIED),
            (v6([0xfe80, 0, 0, 0, 0, 0, 0, 0]), 10, LINK_LOCAL),
            (v6([0xff00, 0, 0, 0, 0, 0, 0, 0]), 8, MULTICAST),
        ];
        if let Some(t) = direct.iter().find(|(p, len, _)| in_prefix(&a, p, *len)) {
            return t.2;
        }
        embedded_prefixes()
            .iter()
            .find(|(p, len, _)| in_prefix(&a, p, *len))
            .map_or(PUBLIC, |(_, _, at)| {
                reference_v4(a[*at..*at + 4].try_into().unwrap())
            })
    }

    #[test]
    fn every_v4_address_of_a_16_has_the_class_of_the_table() {
        for hi in 0..=255u8 {
            for lo in 0..=255u8 {
                for (c, d) in [(0, 0), (0, 255), (1, 0), (128, 7), (255, 254), (255, 255)] {
                    let a = [hi, lo, c, d];
                    assert_eq!(dial_class_v4(a), reference_v4(a), "{a:?}");
                }
            }
        }
    }

    #[test]
    fn the_edges_of_every_v4_class() {
        for (p, len, class) in table_v4() {
            let first = u32::from_be_bytes(p);
            let last = first | u32::MAX.checked_shr(len as u32).unwrap_or(0);
            assert_eq!(dial_class_v4(first.to_be_bytes()), class);
            assert_eq!(dial_class_v4(last.to_be_bytes()), class);
            for outside in [first.wrapping_sub(1), last.wrapping_add(1)] {
                let a = outside.to_be_bytes();
                assert_eq!(dial_class_v4(a), reference_v4(a), "{a:?}");
            }
        }
    }

    #[test]
    fn private_and_documentation_ranges_are_not_refused() {
        for a in [
            [10, 0, 0, 1],
            [172, 16, 0, 1],
            [192, 168, 1, 1],
            [100, 64, 0, 1],
            [192, 0, 2, 1],
            [198, 18, 0, 1],
            [8, 8, 8, 8],
        ] {
            assert_eq!(dial_class_v4(a), PUBLIC, "{a:?}");
        }
        for fill in [
            v6([0xfc00, 0, 0, 0, 0, 0, 0, 1]),
            v6([0xfec0, 0, 0, 0, 0, 0, 0, 1]),
        ] {
            assert_eq!(dial_class_v6(fill), PUBLIC);
        }
    }

    #[test]
    fn an_address_that_embeds_an_ipv4_one_has_its_class_in_every_form() {
        let mut v4: Vec<[u8; 4]> = vec![[8, 8, 8, 8], [10, 0, 0, 1], [127, 0, 0, 1]];
        for (p, len, _) in table_v4() {
            let first = u32::from_be_bytes(p);
            let last = first | u32::MAX.checked_shr(len as u32).unwrap_or(0);
            v4.extend(
                [first, last, first.wrapping_sub(1), last.wrapping_add(1)].map(u32::to_be_bytes),
            );
        }
        for (prefix, len, at) in embedded_prefixes() {
            for a in &v4 {
                for fill in [0x00, 0xff] {
                    let e = embed(prefix, len, at, *a, fill);
                    assert_eq!(dial_class_v6(e), reference_v6(e), "{e:x?}");
                    assert!(dial_class_v6(e) == PUBLIC || local_v6(e), "{e:x?}");
                    // (::1 is loopback, and not the compatible 0.0.0.1)
                    if e != v6([0, 0, 0, 0, 0, 0, 0, 1]) {
                        assert_eq!(dial_class_v6(e), dial_class_v4(*a), "{e:x?} embeds {a:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_direct_classes_of_ipv6() {
        for (a, class) in [
            (v6([0, 0, 0, 0, 0, 0, 0, 1]), LOOPBACK),
            (v6([0, 0, 0, 0, 0, 0, 0, 0]), UNSPECIFIED),
            (v6([0xfe80, 0, 0, 0, 0, 0, 0, 1]), LINK_LOCAL),
            (v6([0xfebf, 0xffff, 0, 0, 0, 0, 0, 1]), LINK_LOCAL),
            (v6([0xfec0, 0, 0, 0, 0, 0, 0, 1]), PUBLIC),
            (v6([0xff02, 0, 0, 0, 0, 0, 0, 1]), MULTICAST),
            (v6([0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888]), PUBLIC),
            (v6([0x64, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe]), LINK_LOCAL),
            (v6([0x2002, 0x7f00, 1, 0, 0, 0, 0, 1]), LOOPBACK),
            (v6([0, 0, 0, 0, 0, 0, 0x7f00, 1]), LOOPBACK),
            (v6([0, 0, 0, 0, 0xffff, 0, 0x7f00, 1]), LOOPBACK),
            (v6([0, 0, 0, 0, 0, 0xffff, 0x0a00, 1]), PUBLIC),
        ] {
            assert_eq!(dial_class_v6(a), class, "{a:x?}");
        }
    }

    #[test]
    fn a_refused_address_is_local() {
        for hi in 0..=255u8 {
            let a = [hi, 0, 0, 1];
            assert!(dial_class_v4(a) == PUBLIC || local_v4(a));
            let b = [hi; 16];
            assert!(dial_class_v6(b) == PUBLIC || local_v6(b));
        }
    }

    #[test]
    fn nothing_panics() {
        for hi in 0..=255u8 {
            dial_class_v4([hi; 4]);
            dial_class_v6([hi; 16]);
        }
    }
}
