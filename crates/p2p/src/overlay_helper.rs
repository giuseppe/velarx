// SPDX-License-Identifier: Apache-2.0
//! The privileged half of the P2P overlay network.
//!
//! The overlay needs CAP_NET_ADMIN (veth pairs, addresses, routes and
//! rules, sysctls), CAP_NET_RAW (the packet sockets of the containers'
//! veths, the DNS sockets bound to one and transparent),
//! CAP_NET_BIND_SERVICE (port 53 of the DNS sockets) and CAP_SYS_ADMIN (the
//! network namespaces of the containers); velarx-p2p, which talks to
//! the network, needs none of them once those exist.  The
//! helper is a process of its own that keeps them and does only this, on
//! the requests of the service over a socketpair:
//!
//! * `Init { node_subnet, dns_table, dns_rule_priority }`, once: the node's /24 of the overlay (the
//!   service learns it from its peer id), which must be in the overlay the
//!   helper was started with; the DNS of the node's address (the
//!   containers' gateway and name server) is routed to the host: two rules
//!   send the packets to its port 53, TCP and UDP, to a table where the
//!   address is local (`dns_routing`).  The address is no address of the
//!   host: a packet to any other port of it is not the host's, and no
//!   service of the host is reached through it.  The rules and the route go
//!   when the helper ends; what a helper that was killed left is removed by
//!   the next one;
//! * `Forwarding`: IPv4 forwarding on;
//! * `Prepare { id, ip }`: the veth pair of the container, `ip/32` on its
//!   side, the host side up with proxy ARP and the route to `ip`; the
//!   answer carries a packet socket bound to the host side (descriptor
//!   passed), on which the service reads and writes the frames;
//! * `Dns { id, tcp }`: a UDP or TCP (listening) socket on the node's
//!   address, port 53, bound to the host side of the veth of the container
//!   (it sees that container's packets only) and transparent (it binds to
//!   and sends from the address, which is not the host's), passed to the
//!   service, which answers on it: the kernel does the TCP and the reverse
//!   path of the UDP;
//! * `Started { id, default_route, ifname, name }`, with a descriptor of the container's
//!   network namespace: in it, the loopback and `eth0` up, the route
//!   through the node's address, no reverse path filter; the answer
//!   carries the address (MAC) of that `eth0`, which is how the service
//!   knows where to send the container's packets; last, the mark of the veth
//!   is written again with that address and the `name` (checked as a name
//!   of a container first);
//! * `Cleanup { id }`: the host side deleted;
//! * `Adopt`: the next veth that the helper before this one made for a
//!   container of the node (found at `Init`, by the `Mark` written as the
//!   alias of its host side), with a packet socket bound to it, or `Ok`
//!   when none is left.  A pair whose container's end is on the host has no
//!   container, and `Init` deletes it.  The mark is no secret and no proof:
//!   who may change the links of the host's namespace can write one, and
//!   a veth is taken over only if its name, address and mark agree with
//!   what `Prepare` would have made.  A service that took over from
//!   another (the one before had `Started` to a container with another
//!   name) can leave a name that is false until its container is
//!   connected again.
//!
//! Nothing else: no command and no path come from the service.  The names
//! of the veth pair derive from the container id (checked), and two
//! containers never have the same names or address.  The only other name
//! the service sends is the `ifname` of `Started`, which the kernel checks
//! when it renames the link.  The addresses must be in the node's subnet the
//! helper was started with.  `Started` touches only the veth the helper made
//! for that container (not the host's, nor another container's): when the
//! runtime moved it into the namespace, only if that namespace's `eth0` is
//! its peer; when it is still on the host, it is moved into the namespace
//! passed, whichever it is (the helper cannot tell whose it is: nothing of
//! the veth is there to check before the move), and only then checked
//! to be the veth's peer, the namespace being not the helper's own.  The
//! namespace is a descriptor, never a pid, so no other
//! process's namespace is touched when a pid is reused.  The helper
//! confines itself: no new privileges, only the
//! capabilities above, Landlock (`/proc` read, `/proc/sys/net` written),
//! seccomp (an allow-list: no exec, no mount; netlink and packet sockets,
//! and the IPv4 UDP and TCP sockets of the DNS, which it binds and does not
//! use).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use velarx_base::sync::Locked;
use velarx_netkernel::netlink::Netlink;
use velarx_overlay_helper_core as checks;
use velarx_sys::allow::{self, Allow};

/// The largest message either side sends.
const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// The node's subnet in the overlay (once, first): the containers'
    /// addresses, the first one being the node's.
    Init {
        node_subnet: String,
        /// The routing table of the DNS of the containers
        dns_table: u32,
        /// The priority of the rules that send the DNS to that table
        dns_rule_priority: u32,
    },
    Forwarding,
    Prepare {
        id: String,
        ip: Ipv4Addr,
    },
    /// With the descriptor of the container's network namespace.  The
    /// runtime moved the container's end of the veth as `eth0`, or it is
    /// still on the host (a container that exists already): the helper then
    /// moves it, and gives it `ifname`, else the first `ethN` the container
    /// has not.
    Started {
        id: String,
        default_route: bool,
        #[serde(default)]
        ifname: Option<String>,
        /// The name the container announces, written on the veth with its
        /// address (`Mark`)
        #[serde(default)]
        name: Option<String>,
    },
    /// A socket for the DNS of the container: UDP, or TCP and listening
    Dns {
        id: String,
        tcp: bool,
    },
    Cleanup {
        id: String,
    },
    /// The next veth of a container that ran through the restart of the
    /// service before this helper (found at `Init`), asked again until the
    /// answer is `Ok`: with a packet socket bound to its host side.
    Adopt,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Ok,
    /// With a packet socket bound to `veth_host`.
    Prepared {
        veth_host: String,
        veth_container: String,
        host_mac: [u8; 6],
    },
    /// The answer to `Adopt`, with a packet socket bound to `veth_host`:
    /// what the helper before it wrote on the veth of the container `id`,
    /// which has the address `ip`.  `mac` is that of the container's `eth0`
    /// and `name` the one it announced, when they were known.
    Adopted {
        id: String,
        ip: Ipv4Addr,
        veth_host: String,
        host_mac: [u8; 6],
        mac: Option<[u8; 6]>,
        name: Option<String>,
    },
    /// The answer to `Adopt` for a veth that could not be served (no
    /// descriptor, no memory): it stays the container's and keeps its
    /// address, and the service goes on to the next.
    NotAdopted {
        id: String,
        ip: Ipv4Addr,
        message: String,
    },
    /// `Started` is done; `mac` is the address of the container's `eth0`
    Started {
        mac: [u8; 6],
    },
    /// The answer to `Prepare` when the host already has a route to the
    /// address of another link (not the helper's): no veth is left, and the
    /// service tries another address.
    AddressInUse {
        ip: Ipv4Addr,
    },
    Error {
        message: String,
    },
}

/// The overlay the helper serves: the node's subnet (the containers'
/// addresses), its address (their gateway) and the whole overlay (the
/// route of containers that use another default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlay {
    pub node_subnet: ipnet::Ipv4Net,
    pub node_ip: Ipv4Addr,
    pub overlay: ipnet::Ipv4Net,
    pub dns: DnsRouting,
}

/// The names of the veth pair of the container ID: `vethXXXXXXXX` and
/// `vethXXXXXXXXc` (its first 8 characters, which must be hexadecimal).
pub fn veth_names(id: &str) -> io::Result<(String, String)> {
    let short = id
        .get(..8)
        .filter(|s| id.len() <= 128 && id.bytes().all(|b| b.is_ascii_hexdigit()) && s.len() == 8);
    match short {
        Some(s) => Ok((format!("veth{s}"), format!("veth{s}c"))),
        None => Err(invalid(format!("invalid container id `{}`", printable(id)))),
    }
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn printable(s: &str) -> String {
    s.chars().take(80).filter(|c| !c.is_control()).collect()
}

/// Send MSG (JSON) and FD, if any, on SOCK (a SOCK_SEQPACKET socket).
pub(crate) fn send(
    sock: BorrowedFd<'_>,
    msg: &impl Serialize,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
    let fds;
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if let Some(fd) = fd {
        fds = [fd];
        control.push(SendAncillaryMessage::ScmRights(&fds));
    }
    sendmsg(
        sock,
        &[io::IoSlice::new(&body)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

/// A message from SOCK and the descriptor that came with it; None at the
/// end of the stream.
pub(crate) fn recv<T: for<'a> Deserialize<'a>>(
    sock: BorrowedFd<'_>,
) -> io::Result<Option<(T, Option<OwnedFd>)>> {
    let mut buf = vec![0u8; MAX_MESSAGE];
    // (one descriptor at most; more are an error)
    let r = velarx_sys::scm::recv(sock, &mut buf, 1, rustix::net::RecvFlags::empty())?;
    if r.bytes == 0 {
        return Ok(None);
    }
    let msg = serde_json::from_slice(&buf[..r.bytes]).map_err(|e| invalid(e.to_string()))?;
    Ok(Some((msg, r.fds.into_iter().next())))
}

/// The word that opens the alias of a veth the helper made.
const MARK: &str = "velarx-overlay";
/// The most bytes the kernel takes for the alias of a link.
const ALIAS_MAX: usize = 255;

/// What the helper writes as the alias of the host's end of the veth of a
/// container: `velarx-overlay ID IP MAC NAME`, five words with one space
/// between them, `-` for a MAC or a name that is not known.  It is written
/// when the pair is made (`ID IP - -`) and again when the container has
/// started (all five), so that a helper that starts later finds what the one
/// before made for whom, and what the service told it.  Only who may change
/// the links of the host's network namespace can write one, and what is read
/// is checked as if it came from the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mark {
    pub id: String,
    pub ip: Ipv4Addr,
    pub mac: Option<[u8; 6]>,
    pub name: Option<String>,
}

impl Mark {
    /// The alias.  A name that does not fit in the 255 bytes (only one with
    /// dots can be so long) is left out: its reverse lookup is all that is
    /// lost with it.
    pub(crate) fn alias(&self) -> String {
        let word = |name: Option<&str>| {
            let mac = self.mac.map_or_else(
                || "-".to_string(),
                |m| m.map(|b| format!("{b:02x}")).join(":"),
            );
            format!(
                "{MARK} {} {} {mac} {}",
                self.id,
                self.ip,
                name.unwrap_or("-")
            )
        };
        let full = word(self.name.as_deref());
        if full.len() <= ALIAS_MAX {
            full
        } else {
            word(None)
        }
    }

    /// The mark of a link: a veth whose alias is exactly what `alias`
    /// writes, whose id `veth_names` accepts, and whose name is the one that
    /// id gives.
    pub(crate) fn of(link: &velarx_netkernel::netlink::Link) -> Option<Self> {
        if link.kind != "veth" {
            return None;
        }
        let words: Vec<&str> = link.alias.split(' ').collect();
        let [MARK, id, ip, mac, name] = words.as_slice() else {
            return None;
        };
        let (host, _) = veth_names(id).ok()?;
        let mark = Mark {
            id: (*id).to_string(),
            ip: ip.parse().ok()?,
            mac: match *mac {
                "-" => None,
                text => {
                    let parts: Vec<&str> = text.split(':').collect();
                    let bytes: Vec<u8> = parts
                        .iter()
                        .map(|p| u8::from_str_radix(p, 16).ok().filter(|_| p.len() == 2))
                        .collect::<Option<_>>()?;
                    Some(<[u8; 6]>::try_from(bytes).ok()?)
                }
            },
            name: match *name {
                "-" => None,
                text if crate::limits::valid_dns_name(text) => Some(text.to_string()),
                _ => return None,
            },
        };
        // (the canonical form only: what was not written by `alias` is no mark)
        (host == link.name && mark.alias() == link.alias).then_some(mark)
    }
}

/// What the helper made for a container.
struct Made {
    /// The 8 hexadecimal digits of the id, as a number: they name the pair
    name: u32,
    veth_host: String,
    veth_container: String,
    ip: Ipv4Addr,
    /// What the mark of an adopted veth says (a veth made by this helper
    /// has neither: it is read at `Started`)
    mac: Option<[u8; 6]>,
    announced: Option<String>,
}

/// The helper's side: answer the requests on SOCK until it closes.
pub fn serve(sock: OwnedFd, overlay: ipnet::Ipv4Net) -> io::Result<()> {
    let mut made: HashMap<String, Made> = HashMap::new();
    let mut left: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let mut node: Option<Overlay> = None;
    loop {
        let served = (|| {
            let Some((req, fd)) = recv::<Request>(sock.as_fd())? else {
                return Ok(false);
            };
            let mut packet = None;
            let reply = match handle(
                &req,
                fd,
                overlay,
                (&mut node, &mut made, &mut left),
                &mut packet,
            ) {
                Ok(r) => r,
                Err(e) => Reply::Error {
                    message: e.to_string(),
                },
            };
            send(sock.as_fd(), &reply, packet.as_ref().map(|f| f.as_fd()))?;
            Ok(true)
        })();
        if !matches!(served, Ok(true)) {
            // (the service is gone, or the socket failed: the routing of
            // the DNS goes with the helper)
            let removed = match node {
                Some(o) => Netlink::open()
                    .and_then(|mut nl| route(&mut nl, o.node_ip, o.dns, o.overlay, false)),
                None => Ok(()),
            };
            return served.and(removed);
        }
    }
}

/// Where the DNS of the containers is routed: the table where the node's
/// address is local (`Netlink::local_route`), and the priority of the rules
/// that send the packets to its port 53 there (before the main table's,
/// 32766).  Only the packets those rules choose are routed by the table.
/// Both are chosen by the settings, as the host may use the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsRouting {
    pub table: u32,
    pub rule_priority: u32,
}

impl DnsRouting {
    /// The table 53053 and the priority 5353: the defaults of the settings.
    pub const DEFAULT: DnsRouting = DnsRouting {
        table: 53053,
        rule_priority: 5353,
    };

    /// The tables 0, 253 (default), 254 (main), 255 (local) and `u32::MAX`
    /// are the kernel's; a rule of priority 0 is the local table's and one
    /// of 32766 or more the main table's.
    pub(crate) fn check(table: u32, rule_priority: u32) -> io::Result<DnsRouting> {
        if !checks::dns_routing(table, 1) {
            return Err(invalid(format!(
                "the routing table {table} is the kernel's"
            )));
        }
        if !checks::dns_routing(table, rule_priority) {
            return Err(invalid(format!(
                "the rule priority {rule_priority} is not between 1 and 32765"
            )));
        }
        Ok(DnsRouting {
            table,
            rule_priority,
        })
    }
}

/// The DNS of NODE_IP routed to the host (`add`), or no longer: the packets
/// to its port 53, TCP and UDP, to the table of ROUTING, where NODE_IP is
/// local.  What an earlier helper that was killed left for NODE_IP goes
/// first.
fn dns_routing(
    nl: &mut Netlink,
    node_ip: Ipv4Addr,
    routing: DnsRouting,
    add: bool,
) -> io::Result<()> {
    let DnsRouting {
        table,
        rule_priority,
    } = routing;
    let lo = nl
        .link("lo")?
        .ok_or_else(|| io::Error::other("no loopback interface"))?;
    let protocols = [libc::IPPROTO_TCP as u8, libc::IPPROTO_UDP as u8];
    for proto in protocols {
        nl.port_rule(false, rule_priority, node_ip, proto, 53, table)?;
    }
    nl.local_route(false, table, node_ip, lo.index)?;
    if add {
        nl.local_route(true, table, node_ip, lo.index)?;
        for proto in protocols {
            nl.port_rule(true, rule_priority, node_ip, proto, 53, table)?;
        }
    }
    Ok(())
}

/// What the helper routes, or no longer (`add`): the DNS of NODE_IP
/// ([`dns_routing`]), and the whole overlay `all` to nowhere.  The routes of
/// the containers are longer: only the packets for a container of this node
/// are forwarded by the kernel, the ones for another node's go through the
/// service's tunnel and the kernel drops its copy, not sends it out of the
/// default route in the clear.
fn route(
    nl: &mut Netlink,
    node_ip: Ipv4Addr,
    dns: DnsRouting,
    all: ipnet::Ipv4Net,
    add: bool,
) -> io::Result<()> {
    dns_routing(nl, node_ip, dns, add)?;
    // (the one an earlier helper that was killed left goes first)
    nl.blackhole_route(false, all.network(), all.prefix_len())?;
    if add {
        nl.blackhole_route(true, all.network(), all.prefix_len())?;
    }
    Ok(())
}

/// The numbers of a subnet, as the core reads them.
fn net_of(net: ipnet::Ipv4Net) -> checks::Net {
    checks::Net {
        address: u32::from(net.network()),
        bits: u32::from(net.prefix_len()),
    }
}

fn handle(
    req: &Request,
    fd: Option<OwnedFd>,
    all: ipnet::Ipv4Net,
    (node, made, left): (
        &mut Option<Overlay>,
        &mut HashMap<String, Made>,
        &mut std::collections::VecDeque<String>,
    ),
    packet: &mut Option<OwnedFd>,
) -> io::Result<Reply> {
    if let Request::Init {
        node_subnet,
        dns_table,
        dns_rule_priority,
    } = req
    {
        let dns = DnsRouting::check(*dns_table, *dns_rule_priority)?;
        let node_subnet: ipnet::Ipv4Net = node_subnet
            .parse()
            .map_err(|_| invalid(format!("invalid subnet `{}`", printable(node_subnet))))?;
        let node_subnet = &node_subnet;
        if node.is_some() {
            return Err(invalid("the node's subnet is set already".into()));
        }
        let node_ip = checks::node_address(net_of(all), net_of(*node_subnet))
            .map(Ipv4Addr::from)
            .ok_or_else(|| {
                invalid(format!(
                    "the subnet {node_subnet} is not one of the overlay {all}"
                ))
            })?;
        let mut nl = Netlink::open()?;
        if let Err(e) = route(&mut nl, node_ip, dns, all, true) {
            // (what was made of it goes)
            return Err(match route(&mut nl, node_ip, dns, all, false) {
                Ok(()) => e,
                Err(r) => io::Error::new(e.kind(), format!("{e}; removing it: {r}")),
            });
        }
        // (without the list, an address would be given twice: Init fails)
        if let Err(e) = find_leftovers(&mut nl, *node_subnet, made, left) {
            return Err(match route(&mut nl, node_ip, dns, all, false) {
                Ok(()) => e,
                Err(r) => io::Error::new(e.kind(), format!("{e}; removing it: {r}")),
            });
        }
        *node = Some(Overlay {
            node_subnet: *node_subnet,
            node_ip,
            overlay: all,
            dns,
        });
        return Ok(Reply::Ok);
    }
    let overlay = node.ok_or_else(|| invalid("no Init yet".into()))?;
    match req {
        Request::Init { .. } => Ok(Reply::Ok),
        Request::Forwarding => {
            std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
            Ok(Reply::Ok)
        }
        Request::Prepare { id, ip } => {
            let (veth_host, veth_container) = veth_names(id)?;
            if !checks::container_address(net_of(overlay.node_subnet), u32::from(*ip)) {
                return Err(invalid(format!(
                    "the address {ip} is not one of a container"
                )));
            }
            // (the names are the first 8 hexadecimal digits of the id: two
            // ids may have them, and the helper deletes a veth by its name)
            let name = u32::from_str_radix(&veth_host[4..], 16)
                .map_err(|_| invalid(format!("invalid container id `{}`", printable(id))))?;
            let others: Vec<checks::Made> = made
                .iter()
                .filter(|(other, _)| *other != id)
                .map(|(_, m)| checks::Made {
                    name: m.name,
                    ip: u32::from(m.ip),
                })
                .collect();
            if !checks::may_make(&others, name, u32::from(*ip)) {
                return Err(invalid(format!(
                    "the veth name or the address {ip} is of another container already"
                )));
            }
            let mut nl = Netlink::open()?;
            // A veth that is still ours for this id is a leftover (the runtime
            // asks for one operation at a time per container, and a
            // cleanup that failed or never came): it is replaced, not a
            // reason to refuse the container.
            // (the entry goes once its veth is gone: a failure keeps it for
            // the next try)
            if let Some(old) = made.get(id) {
                del_veth(&mut nl, &old.veth_host)?;
                made.remove(id);
            }
            nl.veth_pair_add(&veth_host, &veth_container)?;
            let in_use = std::cell::Cell::new(false);
            let setup = (|| -> io::Result<([u8; 6], OwnedFd)> {
                // (first: from here the pair is known for whom it is)
                let host = nl.link_index(&veth_host)?;
                let mark = Mark {
                    id: id.clone(),
                    ip: *ip,
                    mac: None,
                    name: None,
                };
                nl.link_set_alias(host, &mark.alias())?;
                // (what the container sends goes through a packet socket to
                // another node: its checksums are complete, not left to a
                // device that never comes)
                velarx_sys::packet::tx_checksum_off(&veth_container)?;
                let peer = nl.link_index(&veth_container)?;
                nl.link_up(host)?;
                nl.addr_add(peer, *ip, 32)?;
                nl.link_up(peer)?;
                nl.route_add(*ip, 32, None, host, false).inspect_err(|e| {
                    in_use.set(e.kind() == io::ErrorKind::AlreadyExists);
                })?;
                std::fs::write(
                    format!("/proc/sys/net/ipv4/conf/{veth_host}/proxy_arp"),
                    "1",
                )?;
                // (the kernel forwards between the containers of the node:
                // a packet that comes in on this veth with the address of
                // another container is not the container's.  The strict
                // filter needs `conf/all/rp_filter` of 0 or 1: the larger of
                // the two applies, and 2 is loose)
                std::fs::write(
                    format!("/proc/sys/net/ipv4/conf/{veth_host}/rp_filter"),
                    "1",
                )?;
                let mac = nl
                    .link(&veth_host)?
                    .and_then(|l| l.mac)
                    .ok_or_else(|| io::Error::other("the veth has no address"))?;
                // (a failure from here on removes the pair like the ones above)
                let sock = velarx_sys::packet::bound_socket(host)?;
                Ok((mac, sock))
            })();
            let (host_mac, sock) = match setup {
                Ok(r) => r,
                Err(e) => {
                    if let Ok(i) = nl.link_index(&veth_host) {
                        let _ = nl.link_del(i);
                    }
                    if in_use.get() {
                        return Ok(Reply::AddressInUse { ip: *ip });
                    }
                    return Err(e);
                }
            };
            *packet = Some(sock);
            made.insert(
                id.clone(),
                Made {
                    name,
                    veth_host: veth_host.clone(),
                    veth_container: veth_container.clone(),
                    ip: *ip,
                    mac: None,
                    announced: None,
                },
            );
            Ok(Reply::Prepared {
                veth_host,
                veth_container,
                host_mac,
            })
        }
        Request::Dns { id, tcp } => {
            let m = made
                .get(id)
                .ok_or_else(|| invalid("no veth for this container".into()))?;
            *packet = Some(dns_socket(&m.veth_host, overlay.node_ip, *tcp)?);
            Ok(Reply::Ok)
        }
        Request::Started {
            id,
            default_route,
            ifname,
            name,
        } => {
            let m = made
                .get(id)
                .ok_or_else(|| invalid("no veth for this container".into()))?;
            if let Some(name) = name {
                if !crate::limits::valid_dns_name(name) {
                    return Err(invalid(format!("invalid name `{}`", printable(name))));
                }
            }
            let netns = fd.ok_or_else(|| invalid("the network namespace is not passed".into()))?;
            let mac = started(m, netns.as_fd(), *default_route, ifname.as_deref(), overlay)?;
            // (last: a mark with a MAC is a container that is served)
            let mut nl = Netlink::open()?;
            let host = nl.link_index(&m.veth_host)?;
            let mark = Mark {
                id: id.clone(),
                ip: m.ip,
                mac: Some(mac),
                name: name.clone(),
            };
            nl.link_set_alias(host, &mark.alias())?;
            Ok(Reply::Started { mac })
        }
        Request::Adopt => {
            let mut nl = Netlink::open()?;
            while let Some(id) = left.pop_front() {
                let Some(m) = made.get(&id) else {
                    continue;
                };
                let (ip, veth_host) = (m.ip, m.veth_host.clone());
                // (read again: the container may have ended since; a veth
                // that cannot be read is that container's alone to lose)
                let link = match nl.link(&veth_host) {
                    Ok(link) => link.filter(|l| l.kind == "veth"),
                    Err(e) => {
                        return Ok(Reply::NotAdopted {
                            id,
                            ip,
                            message: e.to_string(),
                        })
                    }
                };
                let Some(link) = link else {
                    made.remove(&id);
                    continue;
                };
                let Some(host_mac) = link.mac else {
                    return Ok(Reply::NotAdopted {
                        id,
                        ip,
                        message: "the veth has no address".into(),
                    });
                };
                match velarx_sys::packet::bound_socket(link.index) {
                    Ok(sock) => {
                        *packet = Some(sock);
                        let m = &made[&id];
                        return Ok(Reply::Adopted {
                            id,
                            ip,
                            veth_host,
                            host_mac,
                            mac: m.mac,
                            name: m.announced.clone(),
                        });
                    }
                    // (the veth went between the two: its container is gone)
                    Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
                        made.remove(&id);
                    }
                    Err(e) => {
                        return Ok(Reply::NotAdopted {
                            id,
                            ip,
                            message: e.to_string(),
                        })
                    }
                }
            }
            Ok(Reply::Ok)
        }
        Request::Cleanup { id } => {
            if let Some(m) = made.get(id) {
                let mut nl = Netlink::open()?;
                del_veth(&mut nl, &m.veth_host)?;
                // (kept when the veth could not go: a later Prepare or
                // Cleanup tries again)
                made.remove(id);
            }
            Ok(Reply::Ok)
        }
    }
}

/// The veths of the host's namespace that the helper before this one made
/// for containers of this node (`Mark`), as `Init` finds them: a pair whose
/// other end is still on the host has no container and is deleted (what
/// cannot be deleted is kept, as a container's); the others are put in
/// `made`, in the order of the list of links, and in `left`, for `Adopt`.
/// A veth with no mark, with an address that is no container's of the
/// subnet (another node on the host, an identity of the past) or that
/// `may_make` refuses, is left alone.
fn find_leftovers(
    nl: &mut Netlink,
    node_subnet: ipnet::Ipv4Net,
    made: &mut HashMap<String, Made>,
    left: &mut std::collections::VecDeque<String>,
) -> io::Result<()> {
    let links = nl.links()?;
    for link in &links {
        let Some(mark) = Mark::of(link) else {
            continue;
        };
        if !checks::container_address(net_of(node_subnet), u32::from(mark.ip)) {
            eprintln!(
                "overlay helper: {} is marked with {}, which is no container's address of {node_subnet}: left alone",
                link.name, mark.ip
            );
            continue;
        }
        let Ok((veth_host, veth_container)) = veth_names(&mark.id) else {
            continue;
        };
        if pair_is_on_host(&links, link, &veth_container) {
            match nl.link_del(link.index) {
                Ok(()) => continue,
                Err(e) => eprintln!(
                    "overlay helper: cannot delete the pair {} that no container has: {e}",
                    link.name
                ),
            }
        }
        let Ok(name) = u32::from_str_radix(&veth_host[4..], 16) else {
            continue;
        };
        let others: Vec<checks::Made> = made
            .values()
            .map(|m| checks::Made {
                name: m.name,
                ip: u32::from(m.ip),
            })
            .collect();
        if !checks::may_make(&others, name, u32::from(mark.ip)) {
            eprintln!(
                "overlay helper: {} with the address {} is of another container already: left alone",
                link.name, mark.ip
            );
            continue;
        }
        left.push_back(mark.id.clone());
        made.insert(
            mark.id,
            Made {
                name,
                veth_host,
                veth_container,
                ip: mark.ip,
                mac: mark.mac,
                announced: mark.name,
            },
        );
    }
    Ok(())
}

/// Whether the other end of the veth `link` is on the host too: a veth of
/// the name `veth_container` that names `link` as its peer, as `link` names
/// it.  A pair that was moved into a container's namespace has no such end
/// here, the index in `link.link` being one of that namespace.
fn pair_is_on_host(
    links: &[velarx_netkernel::netlink::Link],
    link: &velarx_netkernel::netlink::Link,
    veth_container: &str,
) -> bool {
    links.iter().any(|other| {
        other.kind == "veth"
            && other.name == veth_container
            && other.index == link.link
            && other.link == link.index
    })
}

/// The DNS socket of the veth VETH: UDP, or TCP and listening, on port 53 of
/// ADDRESS (routed to the host by `dns_routing`) and only on that interface.
fn dns_socket(veth: &str, address: Ipv4Addr, tcp: bool) -> io::Result<OwnedFd> {
    use rustix::net::{AddressFamily, SocketAddrV4, SocketFlags, SocketType};
    let kind = if tcp {
        SocketType::STREAM
    } else {
        SocketType::DGRAM
    };
    let sock = rustix::net::socket_with(AddressFamily::INET, kind, SocketFlags::CLOEXEC, None)?;
    velarx_sys::packet::bind_to_device(sock.as_fd(), veth)?;
    velarx_sys::packet::set_transparent(sock.as_fd())?;
    if tcp {
        // (a connection of an earlier run in TIME_WAIT is no reason to fail)
        rustix::net::sockopt::set_socket_reuseaddr(&sock, true)?;
    }
    rustix::net::bind(&sock, &SocketAddrV4::new(address, 53))
        .map_err(|e| io::Error::new(e.kind(), format!("bind {address}:53: {e}")))?;
    if tcp {
        rustix::net::listen(&sock, DNS_BACKLOG)?;
    }
    Ok(sock)
}

/// The connections waiting to be accepted on a DNS listener.
const DNS_BACKLOG: i32 = 16;

/// Delete the link `name` when it exists and is a veth.
fn del_veth(nl: &mut Netlink, name: &str) -> io::Result<()> {
    match nl.link(name)? {
        Some(l) if l.kind == "veth" => nl.link_del(l.index),
        _ => Ok(()),
    }
}

/// The container's end of the veth of M in the network namespace NETNS as
/// `eth0` (the runtime moved it there when it made the container), or, for
/// a container that exists already (`network connect`), moved there now:
/// named IFNAME, else the first `ethN` the namespace has not, with its
/// address.  Then the routes, in the namespace.  Only a link that is that
/// veth is touched (joining fails for a descriptor that is not a network
/// namespace).  The address of the interface.
fn started(
    m: &Made,
    netns: BorrowedFd<'_>,
    default_route: bool,
    ifname: Option<&str>,
    overlay: Overlay,
) -> io::Result<[u8; 6]> {
    let mut host_nl = Netlink::open()?;
    let host = host_nl
        .link(&m.veth_host)?
        .filter(|l| l.kind == "veth")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the veth is gone"))?;
    // The container's end is still on the host when the container exists
    // already: it follows the veth's own name.
    let on_host = host_nl
        .link(&m.veth_container)?
        .filter(|l| l.kind == "veth" && l.index == host.link && l.link == host.index);
    let host = match &on_host {
        Some(l) => {
            host_nl.link_to_netns(l.index, netns)?;
            // (it may have another index over there: the host's end names it)
            host_nl
                .link(&m.veth_host)?
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the veth is gone"))?
        }
        None => host,
    };
    use std::os::unix::fs::MetadataExt;
    // (stat is no access Landlock controls)
    let own = std::fs::metadata("/proc/self/ns/net")?;
    let own = (own.dev(), own.ino());
    // The two ends name each other: the indexes are those of the host's
    // namespace for the host side, of the container's for the peer, and two
    // links of the host's namespace never share one.
    let (peer_index, host_index, node_ip) = (host.link, host.index, overlay.node_ip);
    let moved = on_host.is_some();
    let (veth_container, ip) = (m.veth_container.clone(), m.ip);
    let ifname = ifname.map(String::from);
    velarx_netkernel::bridge::in_netns(netns, move || {
        let here = std::fs::metadata("/proc/thread-self/ns/net")?;
        if (here.dev(), here.ino()) == own {
            return Err(invalid("the namespace of the process is the host's".into()));
        }
        let mut nl = Netlink::open()?;
        let found = if moved {
            veth_container.as_str()
        } else {
            "eth0"
        };
        let mut eth = nl
            .link(found)?
            .filter(|l| l.kind == "veth" && l.index == peer_index && l.link == host_index)
            .ok_or_else(|| {
                invalid(format!(
                    "{found} of the namespace is not the veth {veth_container}"
                ))
            })?;
        if let Some(lo) = nl.link("lo")? {
            nl.link_up(lo.index)?;
        }
        let mut name = found.to_string();
        if moved {
            // (a link that moved is down and has lost its address)
            name = match ifname {
                Some(n) => n,
                None => {
                    let taken: Vec<String> = nl.links()?.into_iter().map(|l| l.name).collect();
                    (0..)
                        .map(|n| format!("eth{n}"))
                        .find(|n| !taken.contains(n))
                        .expect("a name is free")
                }
            };
            nl.link_rename(eth.index, &name)?;
            nl.addr_add(eth.index, ip, 32)?;
            eth.name.clone_from(&name);
        }
        nl.link_up(eth.index)?;
        let (dst, prefix) = if default_route {
            (Ipv4Addr::UNSPECIFIED, 0)
        } else {
            (overlay.overlay.network(), overlay.overlay.prefix_len())
        };
        nl.route_add(dst, prefix, Some(node_ip), eth.index, true)?;
        for f in [name.as_str(), "all"] {
            std::fs::write(format!("/proc/sys/net/ipv4/conf/{f}/rp_filter"), "0")?;
        }
        eth.mac
            .ok_or_else(|| io::Error::other("the interface of the namespace has no address"))
    })
}

/// The service's side: requests to the helper, one at a time.
pub struct Client {
    sock: std::sync::Mutex<OwnedFd>,
}

impl Client {
    pub fn new(sock: OwnedFd) -> Self {
        Self {
            sock: std::sync::Mutex::new(sock),
        }
    }

    /// The answer to REQ and the descriptor that came with it.
    pub fn call(&self, req: &Request) -> io::Result<(Reply, Option<OwnedFd>)> {
        self.call_with(req, None)
    }

    /// The answer to REQ, sent with the descriptor FD.
    pub fn call_with(
        &self,
        req: &Request,
        fd: Option<BorrowedFd<'_>>,
    ) -> io::Result<(Reply, Option<OwnedFd>)> {
        let sock = self.sock.locked();
        send(sock.as_fd(), req, fd)?;
        match recv::<Reply>(sock.as_fd())? {
            Some((Reply::Error { message }, _)) => Err(io::Error::other(format!(
                "overlay helper: {}",
                printable(&message)
            ))),
            Some(r) => Ok(r),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the overlay helper is gone",
            )),
        }
    }
}

/// A connected pair of SOCK_SEQPACKET sockets: the service's and the
/// helper's.
pub fn socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// The capabilities the helper keeps: CAP_NET_BIND_SERVICE (port 53),
/// CAP_NET_ADMIN, CAP_NET_RAW, CAP_SYS_ADMIN (setns into the namespace it
/// is given).
const KEPT_CAPS: [u32; 4] = [10, 12, 13, 21];

/// A mount namespace of the process's own where every mount is read-only
/// but `/proc/sys/net` (the sysctls the helper writes).
fn read_only_but_sysctls() -> Result<(), String> {
    use rustix::mount::{mount_bind, mount_change, MountPropagationFlags};
    use velarx_sys::mount::{setattr_path, setattr_path_recursive, MountAttr};
    const MOUNT_ATTR_RDONLY: u64 = 1;
    velarx_sys::namespace::unshare(rustix::thread::UnshareFlags::NEWNS)
        .map_err(|e| format!("unshare the mounts: {e}"))?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| format!("make the mounts private: {e}"))?;
    mount_bind("/proc/sys/net", "/proc/sys/net").map_err(|e| format!("bind /proc/sys/net: {e}"))?;
    let readonly = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        ..MountAttr::default()
    };
    setattr_path_recursive(c"/", &readonly)
        .map_err(|e| format!("make the mounts read-only: {e}"))?;
    let writable = MountAttr {
        attr_clr: MOUNT_ATTR_RDONLY,
        ..MountAttr::default()
    };
    setattr_path(c"/proc/sys/net", &writable)
        .map_err(|e| format!("make /proc/sys/net writable: {e}"))?;
    Ok(())
}

/// Confine the helper before it reads a request (before any thread).
pub fn confine() -> Result<(), String> {
    use rustix::thread::{CapabilitySet, CapabilitySets};
    rustix::thread::set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("PR_SET_DUMPABLE: {e}"))?;
    velarx_sys::caps::drop_bounding_except(|c| KEPT_CAPS.contains(&c))
        .map_err(|e| format!("capabilities of the bounding set: {e}"))?;
    let kept = CapabilitySet::from_bits_retain(KEPT_CAPS.iter().fold(0u64, |m, c| m | (1 << c)));
    rustix::thread::set_capabilities(
        None,
        CapabilitySets {
            effective: kept,
            permitted: kept,
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(|e| format!("capset: {e}"))?;
    // The files: no Landlock, which would also forbid the namespaces of
    // the containers (they are processes outside of its domain); a mount
    // namespace of its own instead where everything is read-only but
    // /proc/sys/net.
    read_only_but_sysctls()?;
    allow::apply(&allowed(std::process::id())?.programs()?)
}

/// What the helper makes: the runtime, the files of `/proc/sys/net` it
/// writes and the namespace files it reads (Landlock cannot be used, the
/// mount namespace makes the rest read-only), netlink and packet sockets
/// and the IPv4 UDP and TCP sockets of the DNS only (it binds them, and does
/// not use them), `setns` into a network namespace (the containers') and
/// the query of the index of a link.
fn allowed(pid: u32) -> Result<Allow, String> {
    use velarx_sys::allow::{all_are, is, one_of};
    let allow = Allow::runtime(pid)?
        .calls(&[
            libc::SYS_openat,
            libc::SYS_readlinkat,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_getdents64,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_statfs,
            libc::SYS_fstatfs,
        ])
        .when(
            libc::SYS_socket,
            [
                one_of(0, &[libc::AF_NETLINK as u64, libc::AF_PACKET as u64]),
                [libc::SOCK_DGRAM, libc::SOCK_STREAM]
                    .iter()
                    .map(|ty| {
                        all_are(&[
                            (0, libc::AF_INET as u64),
                            (1, (ty | libc::SOCK_CLOEXEC) as u64),
                        ])
                    })
                    .collect(),
            ]
            .concat(),
        )
        .when(libc::SYS_setns, vec![is(1, libc::CLONE_NEWNET as u64)])
        .plus(
            libc::SYS_ioctl,
            one_of(1, &[libc::SIOCGIFINDEX, libc::SIOCETHTOOL]),
        );
    // (the calls that only x86-64 has)
    #[cfg(target_arch = "x86_64")]
    let allow = allow.calls(&[libc::SYS_open, libc::SYS_readlink, libc::SYS_access]);
    Ok(allow)
}

/// The arguments the helper is started with: the overlay.
pub fn args(overlay: &ipnet::Ipv4Net) -> [String; 1] {
    [overlay.to_string()]
}

/// The helper's entry point: ARGS as `args` writes them, the socket on
/// the standard input.  Call it first thing in main (no thread yet).
pub fn main(args: &[String]) -> io::Result<()> {
    let [all] = args else {
        return Err(invalid("arguments: OVERLAY".into()));
    };
    let overlay: ipnet::Ipv4Net = all
        .parse()
        .map_err(|_| invalid(format!("invalid overlay `{}`", printable(all))))?;
    // (the standard input is the socket the service gave)
    let sock = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 3)?;
    confine().map_err(io::Error::other)?;
    serve(sock, overlay)
}

/// Start the helper from EXE with SUBCOMMAND (`EXE SUBCOMMAND ARGS...`,
/// the socket on its standard input): the client and the process.  `lock`
/// is the file of the service's lock (`overlay_service::only_service`),
/// which the helper holds as its standard output until it ends: the lock is
/// free only once the service and its helper are both gone, and the helper
/// has taken the routes it made out.
pub fn spawn(
    exe: &std::path::Path,
    subcommand: &[&str],
    overlay: &ipnet::Ipv4Net,
    lock: &std::fs::File,
) -> io::Result<(Client, std::process::Child)> {
    let (mine, theirs) = socketpair()?;
    let child = std::process::Command::new(exe)
        .args(subcommand)
        .args(args(overlay))
        .env_clear()
        .stdin(std::process::Stdio::from(theirs))
        .stdout(std::process::Stdio::from(lock.try_clone()?))
        .spawn()?;
    Ok((Client::new(mine), child))
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_sys::allow::testing::{check, check_runtime, verdicts, ALLOW, EPERM};

    /// A message that came with more descriptors than it may have is an
    /// error, not a message with the descriptors the kernel kept.
    #[test]
    fn a_message_with_too_many_descriptors_is_refused() {
        use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
        use std::os::fd::AsFd;
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let fds = [null.as_fd(), null.as_fd()];
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        control.push(SendAncillaryMessage::ScmRights(&fds));
        sendmsg(
            &a,
            &[io::IoSlice::new(b"{}")],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        assert!(recv::<serde_json::Value>(b.as_fd()).is_err());
    }

    /// The table and the priority of the DNS routing are the host's to
    /// choose, but not the kernel's.
    #[test]
    fn the_dns_routing_refuses_the_kernels_tables_and_priorities() {
        let d = DnsRouting::DEFAULT;
        assert_eq!(DnsRouting::check(d.table, d.rule_priority).unwrap(), d);
        assert_eq!(DnsRouting::check(7, 100).unwrap().table, 7);
        for table in [0, 253, 254, 255, u32::MAX] {
            assert!(DnsRouting::check(table, 100).is_err(), "table {table}");
        }
        for priority in [0, 32766, 32767, u32::MAX] {
            assert!(
                DnsRouting::check(7, priority).is_err(),
                "priority {priority}"
            );
        }
    }

    /// The program of the helper, evaluated: netlink and packet sockets, the
    /// UDP and TCP sockets of the DNS, the namespace of a container and
    /// nothing else of the kernel.
    #[test]
    fn the_filters_allow_the_helper_and_refuse_the_rest() {
        let verdict = verdicts(allowed(1).unwrap());
        check_runtime(&verdict);
        let af = |d: i32| [d as u64, 0, 0, 0, 0, 0];
        let inet = |ty: i32| {
            [
                libc::AF_INET as u64,
                (ty | libc::SOCK_CLOEXEC) as u64,
                0,
                0,
                0,
                0,
            ]
        };
        let ioctl = |c: u64| [0, c, 0, 0, 0, 0];
        check(
            &verdict,
            &[
                (libc::SYS_socket, af(libc::AF_NETLINK), ALLOW),
                (libc::SYS_socket, af(libc::AF_PACKET), ALLOW),
                (libc::SYS_socket, inet(libc::SOCK_DGRAM), ALLOW),
                (libc::SYS_socket, inet(libc::SOCK_STREAM), ALLOW),
                (libc::SYS_socket, inet(libc::SOCK_RAW), EPERM),
                (libc::SYS_socket, af(libc::AF_INET), EPERM),
                (libc::SYS_socket, af(libc::AF_INET6), EPERM),
                (libc::SYS_listen, [0; 6], ALLOW),
                (libc::SYS_socket, af(libc::AF_UNIX), EPERM),
                (libc::SYS_bind, [0; 6], ALLOW),
                (
                    libc::SYS_setns,
                    [0, libc::CLONE_NEWNET as u64, 0, 0, 0, 0],
                    ALLOW,
                ),
                (
                    libc::SYS_setns,
                    [0, libc::CLONE_NEWNS as u64, 0, 0, 0, 0],
                    EPERM,
                ),
                (libc::SYS_ioctl, ioctl(libc::SIOCGIFINDEX), ALLOW),
                (libc::SYS_ioctl, ioctl(libc::SIOCETHTOOL), ALLOW),
                (libc::SYS_ioctl, ioctl(libc::SIOCSIFADDR), EPERM),
                (libc::SYS_execve, [0; 6], EPERM),
                (libc::SYS_unshare, [0; 6], EPERM),
                (libc::SYS_mount, [0; 6], EPERM),
                (libc::SYS_connect, [0; 6], EPERM),
                (libc::SYS_memfd_create, [0; 6], EPERM),
            ],
        );
    }

    #[test]
    fn names_come_from_hexadecimal_ids_only() {
        assert_eq!(
            veth_names("0123abcdef").unwrap(),
            ("veth0123abcd".to_string(), "veth0123abcdc".to_string())
        );
        for bad in ["", "0123abc", "../../etc", "0123abcz00", "0123 bcd00"] {
            assert!(veth_names(bad).is_err(), "{bad}");
        }
    }

    fn link(name: &str, alias: &str) -> velarx_netkernel::netlink::Link {
        velarx_netkernel::netlink::Link {
            name: name.into(),
            kind: "veth".into(),
            alias: alias.into(),
            ..Default::default()
        }
    }

    /// What `alias` writes `of` reads back, and nothing else is a mark.
    #[test]
    fn a_mark_is_read_back_and_nothing_else_is_one() {
        let id = "0123abcdef0123abcdef";
        let mark = Mark {
            id: id.into(),
            ip: "10.213.90.2".parse().unwrap(),
            mac: Some([2, 0xab, 0, 0, 0, 0xff]),
            name: Some("web-1.c_a".into()),
        };
        let alias = mark.alias();
        assert_eq!(
            alias,
            format!("velarx-overlay {id} 10.213.90.2 02:ab:00:00:00:ff web-1.c_a")
        );
        assert_eq!(Mark::of(&link("veth0123abcd", &alias)), Some(mark.clone()));
        let bare = Mark {
            mac: None,
            name: None,
            ..mark.clone()
        };
        assert_eq!(bare.alias(), format!("velarx-overlay {id} 10.213.90.2 - -"));
        assert_eq!(Mark::of(&link("veth0123abcd", &bare.alias())), Some(bare));
        for no in [
            "velarx-overlay",
            "velarx-overlay 0123abcdef 10.213.90.2 -",
            "velarx-overlay 0123abcdef 10.213.90.2 - - -",
            "velarx-overlay  0123abcdef 10.213.90.2 - -",
            "velarx-overlay 0123abcdef 10.213.90.2 -  -",
            "velarx-overlay 0123abcdef 10.213.90.2 - - ",
            "velarx-overlay 0123abcdef 10.213.90.2 02:AB:00:00:00:FF -",
            "velarx-overlay 0123abcdef 10.213.90.2 02:ab:00:00:00 -",
            "velarx-overlay 0123abcdef 10.213.90.2 2:ab:0:0:0:ff -",
            "velarx-overlay 0123abcdef 10.213.090.2 - -",
            "velarx-overlay 0123abcdeg 10.213.90.2 - -",
            "velarx-overlay 0123abc 10.213.90.2 - -",
            "velarx-overlay 0123abcdef 10.213.90.2 - a/b",
            "other 0123abcdef 10.213.90.2 - -",
            "",
        ] {
            assert_eq!(Mark::of(&link("veth0123abcd", no)), None, "{no:?}");
        }
        // the link's name is the one the id gives, and it is a veth
        assert_eq!(Mark::of(&link("veth0123abce", &alias)), None);
        let mut dummy = link("veth0123abcd", &alias);
        dummy.kind = "dummy".into();
        assert_eq!(Mark::of(&dummy), None);
    }

    /// The alias is within the 255 bytes the kernel takes: the longest id
    /// with a name of one label fits, and a name too long (one with dots)
    /// is left out.
    #[test]
    fn a_mark_fits_the_alias_of_a_link() {
        let id = "a".repeat(128);
        let mut mark = Mark {
            id,
            ip: "255.255.255.255".parse().unwrap(),
            mac: Some([0xff; 6]),
            name: Some("n".repeat(63)),
        };
        assert!(mark.alias().len() <= ALIAS_MAX);
        assert!(mark.alias().ends_with(&"n".repeat(63)));
        mark.name = Some(format!("{}.{}", "n".repeat(63), "m".repeat(63)));
        let alias = mark.alias();
        assert!(alias.len() <= ALIAS_MAX && alias.ends_with(" -"), "{alias}");
    }

    #[test]
    fn requests_and_replies_cross_with_a_descriptor() {
        let (a, b) = socketpair().unwrap();
        let req = Request::Started {
            id: "0123abcd".into(),
            default_route: true,
            ifname: None,
            name: None,
        };
        send(a.as_fd(), &req, None).unwrap();
        let (got, fd) = recv::<Request>(b.as_fd()).unwrap().unwrap();
        assert_eq!((got, fd.is_none()), (req, true));
        let null = std::fs::File::open("/dev/null").unwrap();
        send(b.as_fd(), &Reply::Ok, Some(null.as_fd())).unwrap();
        let (got, fd) = recv::<Reply>(a.as_fd()).unwrap().unwrap();
        assert_eq!((got, fd.is_some()), (Reply::Ok, true));
        drop(b);
        assert!(recv::<Reply>(a.as_fd()).unwrap().is_none());
    }
}
