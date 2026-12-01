// SPDX-License-Identifier: Apache-2.0
//! The kernel and host side of the container networks: the network drivers
//! (`driver`: bridge, macvlan, pasta, CNI, and `remote`: a driver that is
//! a process of its own) and what they are made of.
//!
//! The engine attaches and detaches a container through the drivers; the
//! monitor of a container uses the very same code to release the network
//! when the container ends.  Nothing here reads the database or needs an
//! async runtime.

pub mod bridge;
pub mod cni;
#[cfg(any(test, feature = "test-support"))]
pub mod conformance;
pub mod dns;
pub mod dnsrec;
pub mod driver;
pub mod error;
pub mod firewall;
pub mod firewalld;
pub mod macvlan;
pub mod netlink;
pub mod netns;
pub mod nftnl;
pub mod pasta;
pub mod portfwd;
pub mod remote;
pub mod rootless_netns;
