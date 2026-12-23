// SPDX-License-Identifier: Apache-2.0
//! What the privileged helper of the peer overlay checks of a request.  The
//! helper keeps CAP_NET_ADMIN and does only what the service, which talks
//! to the network, asks of it; a service that is compromised may send
//! anything, so these checks are the boundary: an address outside the
//! overlay, the address of the node or of the subnet, a routing table or a
//! rule priority of the kernel's, or a container that takes the names or the
//! address of another must never reach the kernel.
//!
//! An IPv4 address is a number below 2^32 and a NET is an address and a
//! prefix length (`bits`, at most 32).  The address of a net may have its
//! host bits set (`10.0.0.5/24`): only its first `bits` bits count.
//!
//! The rules, for every input in the contract of each function (see
//! tools/verify/overlay-helper-core):
//!
//! 1. [`node_address`] accepts a node's subnet exactly when it is at most
//!    a /30 (so it has addresses for containers), no larger than the
//!    overlay and its network is in the overlay, and gives the node's
//!    address, the one after the network address.
//! 2. [`container_address`] accepts exactly the addresses of the node's
//!    subnet that are neither its network address, the node's address nor
//!    its broadcast address.
//! 3. [`may_make`] accepts a container exactly when no other one has its
//!    veth name or its address.
//!
//! ([`dns_routing`] refuses exactly the kernel's routing tables (0, 253,
//! 254, 255 and `u32::MAX`) and the rule priorities that are not 1 to
//! 32765: tested here, not proved.)
//!
//! Written to be translated (tools/verify): plain integers, an index loop,
//! no closure, no iterator adapter.  The arithmetic is on `u64`: the size of
//! a /0 is 2^32, and a shift by 32 of a `u32` is not defined.

/// An IPv4 subnet: the address (host bits may be set) and the prefix length.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct Net {
    pub address: u32,
    pub bits: u32,
}

/// What the helper made for a container: the 8 hexadecimal digits of its id
/// as a number (they name its veth pair) and its address.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct Made {
    pub name: u32,
    pub ip: u32,
}

/// How many addresses a block of `bits` bits holds: `2^(32 - bits)` (1 for
/// 32 or more).
fn size(bits: u32) -> u64 {
    if bits >= 32 {
        1
    } else {
        1u64 << (32 - bits)
    }
}

/// The first address of the block of `net`.
fn first(net: Net) -> u64 {
    let s = size(net.bits);
    (net.address as u64) / s * s
}

/// Whether `ip` is in the block of `net`.
fn holds(net: Net, ip: u64) -> bool {
    ip / size(net.bits) == (net.address as u64) / size(net.bits)
}

/// The node's address in `node`, a subnet of the overlay `all`: the address
/// after the network address, the containers' gateway.  None unless `node`
/// is at most a /30 and no larger than `all`, and its network address is in
/// `all`.
pub fn node_address(all: Net, node: Net) -> Option<u32> {
    if all.bits <= node.bits && node.bits <= 30 && holds(all, first(node)) {
        Some((first(node) + 1) as u32)
    } else {
        None
    }
}

/// Whether `ip` may be given to a container of the node's subnet `node`: in
/// it, and neither its network address, the node's (the one after) nor its
/// broadcast address.
pub fn container_address(node: Net, ip: u32) -> bool {
    let a = ip as u64;
    let f = first(node);
    holds(node, a) && a != f && a != f + 1 && a != f + size(node.bits) - 1
}

/// Whether `table` and `priority` may route the DNS of the containers: the
/// tables 0, 253 (default), 254 (main), 255 (local) and `u32::MAX` are the
/// kernel's, and a rule of priority 0 is the local table's and one of 32766
/// or more the main table's.
pub fn dns_routing(table: u32, priority: u32) -> bool {
    table != 0
        && table != 253
        && table != 254
        && table != 255
        && table != u32::MAX
        && priority > 0
        && priority < 32766
}

/// Whether a container whose veth pair is named by `name` and whose address
/// is `ip` may be made next to those in `made` (the others): none of them
/// has that name or that address.  Two ids that begin with the same 8
/// characters have one name; the helper deletes a veth by its name.
pub fn may_make(made: &[Made], name: u32, ip: u32) -> bool {
    let mut ok = true;
    let mut i = 0;
    while i < made.len() {
        if made[i].name == name || made[i].ip == ip {
            ok = false;
        }
        i += 1;
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(a: u32, bits: u32) -> Net {
        Net { address: a, bits }
    }
    const OVERLAY: Net = Net {
        address: 0x0ad5_0000,
        bits: 16,
    };

    #[test]
    fn the_subnet_of_a_node_is_in_the_overlay() {
        // 10.213.95.0/24: the node is 10.213.95.1
        assert_eq!(
            node_address(OVERLAY, net(0x0ad5_5f00, 24)),
            Some(0x0ad5_5f01)
        );
        // host bits set: the network counts
        assert_eq!(
            node_address(OVERLAY, net(0x0ad5_5f77, 24)),
            Some(0x0ad5_5f01)
        );
        assert_eq!(
            node_address(OVERLAY, net(0x0ad5_5f00, 30)),
            Some(0x0ad5_5f01)
        );
        assert_eq!(
            node_address(OVERLAY, net(0x0ad5_0000, 16)),
            Some(0x0ad5_0001)
        );
        // too small to hold a container, or no subnet of the overlay
        assert_eq!(node_address(OVERLAY, net(0x0ad5_5f00, 31)), None);
        assert_eq!(node_address(OVERLAY, net(0x0ad5_5f00, 32)), None);
        assert_eq!(node_address(OVERLAY, net(0x0ad5_5f00, 15)), None);
        assert_eq!(node_address(OVERLAY, net(0, 0)), None);
        assert_eq!(node_address(OVERLAY, net(0x0ad6_0000, 24)), None);
        assert_eq!(node_address(OVERLAY, net(0x0a00_0000, 24)), None);
        // an overlay of the whole space
        assert_eq!(
            node_address(net(0, 0), net(u32::MAX - 3, 30)),
            Some(u32::MAX - 2)
        );
    }

    #[test]
    fn a_container_has_none_of_the_three_addresses_of_the_node() {
        let node = net(0x0ad5_5f00, 24);
        assert!(container_address(node, 0x0ad5_5f02));
        assert!(container_address(node, 0x0ad5_5ffe));
        for ip in [
            0x0ad5_5f00,
            0x0ad5_5f01,
            0x0ad5_5fff,
            0x0ad5_5e02,
            0x0ad5_6002,
            0,
        ] {
            assert!(!container_address(node, ip), "{ip:#x}");
        }
        // a /30 holds one container, the last address of the space is no panic
        let small = net(u32::MAX - 3, 30);
        assert!(container_address(small, u32::MAX - 1));
        assert!(!container_address(small, u32::MAX));
        assert!(!container_address(net(0, 0), 0));
        assert!(!container_address(net(0, 0), 1));
        assert!(container_address(net(0, 0), 2));
        assert!(!container_address(net(0, 0), u32::MAX));
    }

    #[test]
    fn the_kernels_tables_and_priorities_are_refused() {
        assert!(dns_routing(53053, 5353));
        assert!(dns_routing(1, 1));
        assert!(dns_routing(252, 32765));
        assert!(dns_routing(256, 100));
        assert!(dns_routing(u32::MAX - 1, 100));
        for table in [0, 253, 254, 255, u32::MAX] {
            assert!(!dns_routing(table, 100), "{table}");
        }
        for priority in [0, 32766, 32767, u32::MAX] {
            assert!(!dns_routing(7, priority), "{priority}");
        }
    }

    #[test]
    fn a_container_takes_no_name_or_address_of_another() {
        let made = [Made { name: 1, ip: 10 }, Made { name: 2, ip: 11 }];
        assert!(may_make(&made, 3, 12));
        assert!(may_make(&[], 1, 10));
        assert!(!may_make(&made, 1, 12));
        assert!(!may_make(&made, 3, 11));
        assert!(!may_make(&made, 2, 10));
    }
}
