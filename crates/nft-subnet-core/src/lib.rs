// SPDX-License-Identifier: Apache-2.0
//! What nftables compares for `ip daddr NET/LEN` (`ip saddr`, `ip6 ...`):
//! the first `LEN` bits of the address of a packet against those of NET.
//! A prefix of whole bytes loads and compares those bytes; any other prefix
//! (it ends inside a byte, or is `/0`) loads the whole address, masks it and
//! compares it with NET masked.  A `LEN` longer than the address is the whole
//! address.  The shell (`velarx-netkernel`, firewall.rs) turns the answer
//! into the expressions of the rule and chooses the offset of the load.
//!
//! Written to be translated (tools/verify): plain enums and loops over the
//! bytes, no closure, no iterator adapter.  That the answer is the prefix of
//! NET, for every NET and every `LEN`, is proved in Lean
//! (tools/verify/nft-subnet-core).

/// The comparison of a subnet.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Subnet {
    /// Load the first `n` bytes of the address and compare them with `data`.
    Bytes { n: usize, data: Vec<u8> },
    /// Load the whole address, `and` it with `mask` and compare it with
    /// `data`: both as long as the address.
    Masked { mask: Vec<u8>, data: Vec<u8> },
}

/// The comparison for the first `len` bits of `net`.
pub fn subnet(net: &[u8], len: usize) -> Subnet {
    let len = if len < net.len() * 8 {
        len
    } else {
        net.len() * 8
    };
    if len == 0 || len % 8 != 0 {
        return masked(net, len);
    }
    let n = len / 8;
    let mut data = Vec::new();
    let mut i = 0;
    while i < n {
        data.push(net[i]);
        i += 1;
    }
    Subnet::Bytes { n, data }
}

/// The whole address, masked: byte `i` of the mask has the bits of the
/// prefix `len` that fall in it set, from the most significant one.
fn masked(net: &[u8], len: usize) -> Subnet {
    let mut mask = Vec::new();
    let mut data = Vec::new();
    let mut i = 0;
    while i < net.len() {
        let from = i * 8;
        let bits = if len <= from {
            0
        } else if len - from < 8 {
            len - from
        } else {
            8
        };
        let m = (0xffu16 << (8 - bits)) as u8;
        mask.push(m);
        data.push(net[i] & m);
        i += 1;
    }
    Subnet::Masked { mask, data }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_bytes_are_compared_as_they_are() {
        assert_eq!(
            subnet(&[10, 88, 7, 0], 24),
            Subnet::Bytes {
                n: 3,
                data: vec![10, 88, 7]
            }
        );
    }

    #[test]
    fn a_prefix_inside_a_byte_is_masked() {
        assert_eq!(
            subnet(&[10, 88, 16, 0], 20),
            Subnet::Masked {
                mask: vec![255, 255, 240, 0],
                data: vec![10, 88, 16, 0]
            }
        );
    }

    #[test]
    fn the_host_bits_are_dropped() {
        assert_eq!(
            subnet(&[10, 88, 31, 9], 20),
            Subnet::Masked {
                mask: vec![255, 255, 240, 0],
                data: vec![10, 88, 16, 0]
            }
        );
    }

    #[test]
    fn a_prefix_of_no_bit_matches_everything() {
        assert_eq!(
            subnet(&[10, 88, 7, 0], 0),
            Subnet::Masked {
                mask: vec![0, 0, 0, 0],
                data: vec![0, 0, 0, 0]
            }
        );
    }

    #[test]
    fn a_prefix_longer_than_the_address_is_the_whole_address() {
        let net = [10u8, 88, 7, 0];
        assert_eq!(subnet(&net, 40), subnet(&net, 32));
        assert_eq!(
            subnet(&net, 32),
            Subnet::Bytes {
                n: 4,
                data: net.to_vec()
            }
        );
        assert_eq!(subnet(&net, usize::MAX), subnet(&net, 32));
    }
}
