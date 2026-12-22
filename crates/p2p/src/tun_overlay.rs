// SPDX-License-Identifier: Apache-2.0
//! P2P Overlay Network Manager
//!
//! This module manages the P2P overlay network for container communication.
//! It creates veth pairs and handles routing between containers and P2P peers.
//!
//! Architecture:
//! - veth pairs connect containers to the overlay network
//! - Container gets one end of veth with overlay IP (eth0)
//! - Host keeps the other end for routing
//! - The veth is moved to container namespace via OCI netDevices
//! - Local packets are forwarded by kernel routing
//! - Remote packets are sent over libp2p to peer nodes
//!
//! What needs privileges (the veth pairs, addresses, routes, sysctls, the
//! packet sockets, the containers' namespaces) is the overlay helper's
//! (overlay_helper.rs), a process of its own: this side asks it and works
//! on the packet sockets it hands over.

use ipnet::Ipv4Net;
use libp2p::PeerId;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, RwLock};
use tracing::{debug, error, info, warn};
use velarx_base::sync::Locked;
use velarx_overlay_route_core as route_core;

use crate::dns_server::DnsHandler;
use crate::overlay_helper::{Client as Helper, Reply, Request};
use crate::overlay_router::OverlayRouter;
use crate::{OverlayEvent, P2PNode};

/// Container overlay network information
#[derive(Debug, Clone)]
pub struct ContainerOverlay {
    /// Container ID
    pub container_id: String,
    /// Container's overlay IP address
    pub overlay_ip: Ipv4Addr,
    /// veth interface name on host side
    pub veth_host: String,
    /// The MAC address of the container's `eth0`, as the overlay helper read
    /// it in the container's namespace when the container started (`None`
    /// before)
    pub container_mac: Option<[u8; 6]>,
    /// The address of the host side.
    pub host_mac: [u8; 6],
    /// The packet socket bound to the host side (from the helper).
    pub packets: Arc<OwnedFd>,
}

/// The DNS sockets of a container (from the helper): UDP, and TCP
/// listening.
struct DnsSockets {
    udp: OwnedFd,
    tcp: OwnedFd,
}

/// Information needed to configure OCI netDevices
#[derive(Debug, Clone)]
pub struct NetDeviceConfig {
    /// Host interface name that will be moved to container
    pub host_if_name: String,
    /// Name the interface should have inside the container
    pub container_if_name: String,
}

/// `sll_pkttype` of a frame the host itself sent on the interface
/// (`PACKET_OUTGOING`): the packet socket sees what this side writes too.
const PACKET_OUTGOING: u8 = libc::PACKET_OUTGOING;

/// A container of the overlay, and the stop of the reader of its veth: the
/// reader ends when the entry is dropped (the sender with it).
struct Entry {
    overlay: ContainerOverlay,
    _stop: oneshot::Sender<()>,
}

/// What the reader of the packets of the veth of a container runs on.
struct VethReader {
    packets: Arc<OwnedFd>,
    if_mac: [u8; 6],
    veth_name: String,
    container_id: String,
    /// The only address this container sends from
    overlay_ip: Ipv4Addr,
    /// The node's address, the gateway of the container
    node_ip: Ipv4Addr,
    router: Arc<OverlayRouter>,
    p2p_node: Arc<P2PNode>,
}

impl VethReader {
    /// Run the veth packet reader loop
    /// Uses AF_PACKET socket to read raw packets from the veth
    /// Handles ARP requests (for node IP) and sends the packets for other nodes
    /// through the tunnel
    /// (the DNS is the sockets' of `dns_sockets`, served by DNS: it ends the
    /// reader when it fails)
    async fn run(
        self,
        mut stopped: oneshot::Receiver<()>,
        dns: impl std::future::Future<Output = std::io::Result<()>>,
    ) -> std::io::Result<()> {
        tokio::pin!(dns);
        // The helper's packet socket, bound to the veth: a duplicate of
        // its own for the runtime, non-blocking.
        let sock = self.packets.try_clone()?;
        rustix::fs::fcntl_setfl(
            &sock,
            rustix::fs::fcntl_getfl(&sock)? | rustix::fs::OFlags::NONBLOCK,
        )?;
        let async_fd = velarx_sys::fd::register(
            sock,
            tokio::io::Interest::READABLE | tokio::io::Interest::WRITABLE,
        )?;

        let node_ip = self.node_ip;
        let if_mac = self.if_mac;

        info!(
            "Veth packet reader started for container {} on {} (mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, node_ip={})",
            self.container_id, self.veth_name,
            if_mac[0], if_mac[1], if_mac[2], if_mac[3], if_mac[4], if_mac[5],
            node_ip
        );

        let mut buf = vec![0u8; 65535];

        loop {
            tokio::select! {
                _ = &mut stopped => {
                    info!("Veth packet reader for container {} received shutdown signal", self.container_id);
                    break;
                }

                result = &mut dns => {
                    return result.and(Err(std::io::Error::other("the DNS sockets ended")));
                }

                result = async_fd.readable() => {
                    let mut guard = result?;
                    loop {
                        // Read a packet with sender address to determine direction
                        let (n, packet_type) = match velarx_sys::packet::recv_frame(
                            async_fd.get_ref().as_fd(),
                            &mut buf,
                        ) {
                            Ok(f) => (f.len, f.packet_type),
                            Err(err) => {
                                match err.kind() {
                                    std::io::ErrorKind::WouldBlock => {
                                        guard.clear_ready();
                                        break;
                                    }
                                    std::io::ErrorKind::Interrupted => continue,
                                    // (a socket that fails again and again is
                                    // still readable: the reader ends)
                                    _ => return Err(err),
                                }
                            }
                        };
                        if n == 0 {
                            break;
                        }
                        // Only the frames of the container: not the ones
                        // this side wrote itself
                        if packet_type == PACKET_OUTGOING {
                            continue;
                        }
                        self.frame(&buf[..n], packet_type, node_ip).await;
                    }
                }
            }
        }

        Ok(())
    }

    /// One frame from the container, by its ethertype.
    async fn frame(&self, packet: &[u8], packet_type: u8, node_ip: Ipv4Addr) {
        // Minimum ethernet frame size
        if packet.len() < 14 {
            return;
        }
        let ethertype = u16::from_be_bytes([packet[12], packet[13]]);
        debug!(
            "Received packet on {}: len={}, ethertype=0x{:04x}, pkttype={}",
            self.veth_name,
            packet.len(),
            ethertype,
            packet_type
        );
        match ethertype {
            0x0806 => self.arp(packet, node_ip),
            0x0800 => self.ipv4(packet).await,
            _ => {}
        }
    }

    /// An ARP packet: answered for the node's IP.  (The MAC of the container
    /// is not learnt from what it sends: it is the one the helper read.)
    fn arp(&self, packet: &[u8], node_ip: Ipv4Addr) {
        let veth_name = self.veth_name.as_str();
        if let Some(response) = TunOverlayManager::handle_arp_packet(
            packet,
            node_ip,
            &self.if_mac,
            veth_name,
            &self.container_id,
        ) {
            match send_frame(&self.packets, &response) {
                Ok(sent) => debug!(
                    "Sent ARP response ({} bytes) on {} for container {}",
                    sent, veth_name, self.container_id
                ),
                Err(err) => error!("Failed to send ARP response on {}: {}", veth_name, err),
            }
        }
    }

    /// An IPv4 packet: one for the node itself is the kernel's (the DNS
    /// sockets, ping), any other is forwarded to its container.  This veth
    /// is the container's alone, and the address is the one it was given: a
    /// packet from another address is not its own (it would pass for another
    /// container's).
    async fn ipv4(&self, packet: &[u8]) {
        match route_core::outbound(packet, u32::from(self.overlay_ip), u32::from(self.node_ip)) {
            Some(dest) => self.route(Ipv4Addr::from(dest), &packet[14..]).await,
            None => debug!(
                "Packet on {} of container {} dropped or for the node",
                self.veth_name, self.container_id
            ),
        }
    }

    /// A packet for a container of another node goes there through the
    /// tunnel.  One for a container of this node is the kernel's (the
    /// helper routes the address to its veth): the service does not
    /// deliver it a second time.
    async fn route(&self, dest_ip: Ipv4Addr, ip_packet: &[u8]) {
        if self.router.is_local_container_ip(&dest_ip).await {
            return;
        }
        if let Ok(peer) = self.router.lookup_route(dest_ip).await {
            let packet = crate::tun_tunnel::TunPacket::new(ip_packet.to_vec());
            if let Err(e) = self.p2p_node.send_tun_packet(peer, packet).await {
                debug!("Failed to send a packet for {} to {}: {}", dest_ip, peer, e);
            }
        }
    }
}

/// P2P Overlay Network Manager
///
/// Manages the overlay network for P2P container communication.
/// Each node gets a /24 subnet from the overlay CIDR, and containers
/// on that node get IPs within that subnet.
pub struct TunOverlayManager {
    /// Overlay router for packet routing
    router: Arc<OverlayRouter>,
    /// P2P node for sending packets
    p2p_node: Arc<P2PNode>,
    /// Active container overlays
    containers: Arc<RwLock<HashMap<String, Entry>>>,
    /// DNS handler for container name resolution
    dns_handler: Arc<DnsHandler>,
    /// Shutdown signal
    shutdown_tx: Option<mpsc::Sender<()>>,
    /// The privileged helper.
    helper: Arc<Helper>,
    /// One prepare, start or cleanup of a container at a time: the helper
    /// has one veth per id, and the runtime's entry and the helper's must
    /// change in the same order.
    operations: Arc<IdLocks>,
    /// The addresses the helper may still hold a veth for: kept reserved
    /// until its Cleanup succeeded.
    unreleased: Arc<Unreleased>,
}

/// The addresses of the containers whose veth the helper may still have,
/// for each id: an address goes back to the router only when the helper
/// has deleted the veth (else a new container would be given an address
/// the helper refuses, for ever).  An entry stays when the Cleanup failed
/// or the operation was cancelled: the next cleanup or prepare of the id
/// takes it up.
#[derive(Default)]
struct Unreleased {
    held: std::sync::Mutex<HashMap<String, Vec<Ipv4Addr>>>,
}

impl Unreleased {
    fn add(&self, id: &str, ip: Ipv4Addr) {
        self.held
            .locked()
            .entry(id.to_string())
            .or_default()
            .push(ip);
    }

    fn forget(&self, id: &str, ip: Ipv4Addr) {
        let mut held = self.held.locked();
        if let Some(ips) = held.get_mut(id) {
            ips.retain(|i| *i != ip);
            if ips.is_empty() {
                held.remove(id);
            }
        }
    }

    fn of(&self, id: &str) -> Vec<Ipv4Addr> {
        self.held.locked().get(id).cloned().unwrap_or_default()
    }

    /// The addresses of `id`, given back to `router` one at a time (one
    /// that is not yet stays held if the task is dropped).
    async fn release(&self, router: &OverlayRouter, id: &str, except: Option<Ipv4Addr>) {
        for ip in self.of(id).into_iter().filter(|ip| Some(*ip) != except) {
            router.remove_container_ip(&ip).await;
            self.forget(id, ip);
        }
    }
}

/// What the helper says of an address that a route of another link holds.
#[derive(Debug)]
struct AddressInUse(Ipv4Addr);

impl std::fmt::Display for AddressInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the address {} is held by a route of another link",
            self.0
        )
    }
}

impl std::error::Error for AddressInUse {}

/// The addresses a `Prepare` refused, held while others are tried and given
/// back to the router when the preparing ends: by `give_back`, or, when the
/// caller is dropped, by a task.
struct Refused {
    router: Arc<OverlayRouter>,
    ips: Vec<Ipv4Addr>,
}

impl Refused {
    async fn give_back(&mut self) {
        // (one stays in the list until it is given back: a caller dropped
        // here leaves the rest to `drop`)
        while let Some(ip) = self.ips.last().copied() {
            self.router.remove_container_ip(&ip).await;
            self.ips.pop();
        }
    }
}

impl Drop for Refused {
    fn drop(&mut self) {
        let ips = std::mem::take(&mut self.ips);
        if let (false, Ok(runtime)) = (ips.is_empty(), tokio::runtime::Handle::try_current()) {
            let router = self.router.clone();
            runtime.spawn(async move {
                for ip in ips {
                    router.remove_container_ip(&ip).await;
                }
            });
        }
    }
}

/// The packets of other nodes that wait to be delivered to a container.
const INBOUND_PACKETS: usize = 1024;

/// An async lock for each name: the holders of one name go one at a time, the
/// holders of different names do not wait for each other.
#[derive(Default)]
struct IdLocks {
    locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// The lock of an id, held.  An exchange with the helper keeps a clone, so
/// the lock outlives a caller that is dropped while its request is under
/// way: the next operation of the id cannot pass it at the helper.
type Held = Arc<tokio::sync::OwnedMutexGuard<()>>;

impl IdLocks {
    /// The lock of `id`, waited for.
    async fn lock(&self, id: &str) -> Held {
        let lock = {
            let mut locks = self.locks.locked();
            // (a name nobody holds or waits for is forgotten: the map
            // does not grow with the containers that came and went)
            locks.retain(|_, l| Arc::strong_count(l) > 1);
            locks.entry(id.to_string()).or_default().clone()
        };
        Arc::new(lock.lock_owned().await)
    }
}

/// Cleanup of the overlay of a container: its entry (the reader ends with
/// it), its name, its address and its veth.  With `reader`, only the entry
/// that reader belongs to (a container prepared again since has another).
/// The name goes before the address is given back: it must never point at
/// the address of the next container.
async fn release(
    containers: &RwLock<HashMap<String, Entry>>,
    router: &OverlayRouter,
    p2p_node: &P2PNode,
    (helper, operations): (&Arc<Helper>, &IdLocks),
    unreleased: &Unreleased,
    container_id: &str,
    reader: Option<&Arc<OwnedFd>>,
) -> std::io::Result<()> {
    info!("Cleaning up overlay for container {}", container_id);
    let one_at_a_time = operations.lock(container_id).await;
    // (the map is not held while the helper works; the address is held
    // as unreleased in the same step that takes the entry out)
    let owns = {
        let mut containers = containers.write().await;
        match (containers.get(container_id), reader) {
            (Some(e), Some(r)) if !Arc::ptr_eq(&e.overlay.packets, r) => false,
            _ => {
                if let Some(entry) = containers.remove(container_id) {
                    unreleased.add(container_id, entry.overlay.overlay_ip);
                }
                true
            }
        }
    };
    if owns {
        if let Err(e) = p2p_node
            .remove_dns_record_by_container_id(container_id)
            .await
        {
            debug!("The name of container {container_id} was not withdrawn: {e}");
        }
    }
    if owns && !unreleased.of(container_id).is_empty() {
        // The host side goes (and the container's with it); the addresses
        // go back to the router only when it has.
        let request = Request::Cleanup {
            id: container_id.to_string(),
        };
        ask(helper, &one_at_a_time, request).await?;
        unreleased.release(router, container_id, None).await;
    }
    info!("Cleaned up overlay for container {}", container_id);
    Ok(())
}

/// Ask the helper (a blocking exchange) from the runtime, for the holder of
/// the lock of the id the request is about.
async fn ask(
    helper: &Arc<Helper>,
    held: &Held,
    req: Request,
) -> std::io::Result<(Reply, Option<OwnedFd>)> {
    ask_with(helper, Some(held), req, None).await
}

/// [`ask`], the request carrying the descriptor FD.
async fn ask_with(
    helper: &Arc<Helper>,
    held: Option<&Held>,
    req: Request,
    fd: Option<OwnedFd>,
) -> std::io::Result<(Reply, Option<OwnedFd>)> {
    use std::os::fd::AsFd;
    let helper = helper.clone();
    let held = held.cloned();
    tokio::task::spawn_blocking(move || {
        // (the lock is let go when the exchange ends, not when the caller
        // is dropped)
        let _held = held;
        helper.call_with(&req, fd.as_ref().map(|f| f.as_fd()))
    })
    .await
    .map_err(std::io::Error::other)?
}

/// The Ethernet frame of an IPv4 packet as from the gateway (`host_mac`,
/// the host side's address) to `dest_mac`, the address of the container's
/// `eth0`.
fn ipv4_frame(dest_mac: &[u8; 6], host_mac: &[u8; 6], ip_packet: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + ip_packet.len());
    frame.extend_from_slice(dest_mac);
    frame.extend_from_slice(host_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(ip_packet);
    frame
}

/// Send FRAME on the packet socket FD (bound to its veth).
fn send_frame(fd: &OwnedFd, frame: &[u8]) -> std::io::Result<usize> {
    Ok(rustix::net::send(
        fd,
        frame,
        rustix::net::SendFlags::empty(),
    )?)
}

impl TunOverlayManager {
    /// Enable IP forwarding on the host (the helper's job): routing
    /// between the containers of the host.
    async fn enable_ip_forwarding(&self) -> std::io::Result<()> {
        ask_with(&self.helper, None, Request::Forwarding, None).await?;
        info!("Enabled IPv4 forwarding for overlay network");
        Ok(())
    }

    /// Create a new overlay manager
    /// HELPER: the client of the privileged overlay helper.
    pub fn new(
        peer_id: PeerId,
        base: Ipv4Net,
        node_subnet: Ipv4Net,
        p2p_node: Arc<P2PNode>,
        helper: Arc<Helper>,
        dns_upstreams: Vec<std::net::SocketAddr>,
    ) -> Self {
        let router = Arc::new(OverlayRouter::new(peer_id, base, node_subnet));

        let dns_handler = Arc::new(DnsHandler::new(
            p2p_node.overlay().clone(),
            router.node_ip(),
            dns_upstreams,
        ));

        Self {
            router,
            p2p_node,
            containers: Arc::new(RwLock::new(HashMap::new())),
            dns_handler,
            shutdown_tx: None,
            helper,
            operations: Arc::default(),
            unreleased: Arc::default(),
        }
    }

    /// Get this node's overlay IP (gateway for containers)
    pub fn node_ip(&self) -> Ipv4Addr {
        self.router.node_ip()
    }

    /// Get this node's overlay subnet
    pub fn node_subnet(&self) -> Ipv4Net {
        self.router.node_subnet()
    }

    /// Start the overlay manager
    pub async fn start(&mut self) -> std::io::Result<()> {
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
        self.shutdown_tx = Some(shutdown_tx);

        // Enable IP forwarding on the host for container-to-container communication
        // This is required for routing between containers on the same host
        self.enable_ip_forwarding().await?;

        // The routes to the containers of the other nodes, from their
        // announcements.
        // (one task takes them in the order they came: two announcements
        // of one peer apply in that order, the later wins)
        let router = self.router.clone();
        let gossip = self.p2p_node.overlay().clone();
        let mut announced_rx = gossip
            .overlay_events()
            .ok_or_else(|| std::io::Error::other("the overlay events are taken already"))?;
        tokio::spawn(async move {
            while let Some(event) = announced_rx.recv().await {
                // (the events that wait are taken before the routes are
                // given: the names settle once for a burst, not for each)
                let mut next = Some(event);
                while let Some(event) = next {
                    match event {
                        OverlayEvent::Peer(peer, info) => {
                            Self::handle_peer_announcement(&router, peer, info.node_subnet).await
                        }
                        OverlayEvent::Gone(peer) => router.remove_peer(&peer).await,
                    }
                    next = announced_rx.try_recv();
                }
                // (the names of the peers answer from the routes only)
                gossip.set_routes(router.routes().await).await;
            }
        });

        // The packets of the other nodes for the containers of this one.
        // (a network drops what it cannot carry: the packets wait for the
        // delivery in a queue of a size, and past it they are dropped)
        let (inbound_tx, mut inbound_rx) =
            mpsc::channel::<(PeerId, crate::tun_tunnel::TunPacket)>(INBOUND_PACKETS);
        let dropped = std::sync::atomic::AtomicU64::new(0);
        self.p2p_node
            .set_tun_packet_handler(move |peer, packet| {
                if inbound_tx.try_send((peer, packet)).is_err() {
                    // (told at each doubling: a flood does not flood the log)
                    let n = dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    if n.is_power_of_two() {
                        tracing::debug!("{n} inbound overlay packets dropped: the queue is full");
                    }
                }
            })
            .await
            .map_err(std::io::Error::other)?;
        let containers = self.containers.clone();
        let router = self.router.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some((peer, packet)) = inbound_rx.recv() => {
                        Self::deliver_inbound(&router, &containers, peer, &packet.data).await;
                    }
                    _ = shutdown_rx.recv() => {
                        info!("Overlay manager shutting down");
                        break;
                    }
                }
            }
        });

        info!(
            "P2P Overlay manager started: node_ip={}, subnet={}",
            self.router.node_ip(),
            self.router.node_subnet()
        );

        Ok(())
    }

    /// Prepare overlay network for a container (before crun create): the
    /// helper makes its veth pair, the container's side with its address,
    /// the host's with its route and a packet socket; the runtime moves the
    /// container's side (the NetDeviceConfig of the OCI spec).
    pub async fn prepare_container(
        &self,
        container_id: &str,
    ) -> std::io::Result<(ContainerOverlay, NetDeviceConfig)> {
        info!("Preparing overlay network for container {}", container_id);
        let one_at_a_time = self.operations.lock(container_id).await;
        // An entry of the id is a leftover (a stop that never came): its
        // reader goes, its name goes (it must not point at an address that
        // is given back), the helper replaces its veth, and its address
        // goes back after that, not before.
        let old = self.containers.write().await.remove(container_id);
        if let Some(old) = old {
            warn!("Container {container_id} was prepared already: its overlay is replaced");
            if let Err(e) = self
                .p2p_node
                .remove_dns_record_by_container_id(container_id)
                .await
            {
                debug!("The name of container {container_id} was not withdrawn: {e}");
            }
            self.unreleased.add(container_id, old.overlay.overlay_ip);
        }
        // (the addresses a route of another link holds: kept reserved while
        // the next is tried, given back when this ends, however it ends)
        let mut refused = Refused {
            router: self.router.clone(),
            ips: Vec::new(),
        };
        loop {
            let Some(overlay_ip) = self.router.allocate_container_ip().await else {
                let why = if refused.ips.is_empty() {
                    "no overlay IPs available".to_string()
                } else {
                    format!(
                        "no overlay IPs available: {} are held by routes of other links",
                        refused.ips.len()
                    )
                };
                refused.give_back().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    why,
                ));
            };
            // (held until the helper has the veth, or has none)
            self.unreleased.add(container_id, overlay_ip);
            match self
                .prepare_with_ip(&one_at_a_time, container_id, overlay_ip)
                .await
            {
                Ok(prepared) => {
                    // (the helper replaced the veth of the id: the
                    // addresses of the earlier ones are free)
                    self.unreleased
                        .release(&self.router, container_id, Some(overlay_ip))
                        .await;
                    refused.give_back().await;
                    return Ok(prepared);
                }
                Err(e) if e.get_ref().is_some_and(|i| i.is::<AddressInUse>()) => {
                    warn!("The address {overlay_ip} is held by a route of another link: another is tried");
                    self.unreleased.forget(container_id, overlay_ip);
                    refused.ips.push(overlay_ip);
                }
                Err(e) => {
                    refused.give_back().await;
                    return Err(e);
                }
            }
        }
    }

    /// `prepare_container` once OVERLAY_IP is reserved.
    async fn prepare_with_ip(
        &self,
        held: &Held,
        container_id: &str,
        overlay_ip: Ipv4Addr,
    ) -> std::io::Result<(ContainerOverlay, NetDeviceConfig)> {
        let request = Request::Prepare {
            id: container_id.to_string(),
            ip: overlay_ip,
        };
        let asked = ask(&self.helper, held, request).await;
        let (veth_host, veth_container, host_mac, packets) = match asked {
            Err(e) => {
                // (the helper may have made the veth and the reply been
                // lost: it is cleaned up before the address goes back)
                self.undo_prepare(held, container_id).await;
                return Err(e);
            }
            Ok(reply) => match reply {
                (Reply::AddressInUse { ip }, _) => {
                    return Err(std::io::Error::other(AddressInUse(ip)));
                }
                (
                    Reply::Prepared {
                        veth_host,
                        veth_container,
                        host_mac,
                    },
                    Some(fd),
                ) => (veth_host, veth_container, host_mac, fd),
                _ => {
                    return Err(std::io::Error::other(
                        "the overlay helper did not prepare the veth",
                    ))
                }
            },
        };
        // (the DNS sockets are the helper's to make: port 53, on the veth)
        let dns = match self.dns_sockets(held, container_id).await {
            Ok(dns) => dns,
            Err(e) => {
                self.undo_prepare(held, container_id).await;
                return Err(e);
            }
        };
        let container_if_name = "eth0".to_string();
        // (the MAC of the container's eth0 is the helper's to tell, once
        // the runtime moved the interface and the container started)
        let overlay_info = ContainerOverlay {
            container_id: container_id.to_string(),
            overlay_ip,
            veth_host: veth_host.clone(),
            container_mac: None,
            host_mac,
            packets: Arc::new(packets),
        };
        self.serve_container(&overlay_info, Some(dns)).await;
        info!(
            "Overlay network prepared for container {}: ip={}, veth={}",
            container_id, overlay_ip, veth_host
        );
        Ok((
            overlay_info,
            NetDeviceConfig {
                host_if_name: veth_container,
                container_if_name,
            },
        ))
    }

    /// The container is served: its entry (which holds its address from now
    /// on, not `unreleased`), and the reader of its veth, ready for the ARP
    /// and DNS queries of a container that starts.  Without `dns` (the
    /// helper could not make the sockets of one that was adopted) its
    /// packets are served and its names are not.
    async fn serve_container(&self, overlay: &ContainerOverlay, dns: Option<DnsSockets>) {
        let (stop, stopped) = oneshot::channel();
        {
            let mut containers = self.containers.write().await;
            containers.insert(
                overlay.container_id.clone(),
                Entry {
                    overlay: overlay.clone(),
                    _stop: stop,
                },
            );
            self.unreleased
                .forget(&overlay.container_id, overlay.overlay_ip);
        }
        self.start_veth_packet_reader(overlay, dns, stopped);
    }

    /// A prepare that failed: the helper deletes what it made for the id,
    /// and the addresses of the id go back to the router only when it
    /// has (else they stay held for the next cleanup or prepare).
    async fn undo_prepare(&self, held: &Held, container_id: &str) {
        let cleanup = Request::Cleanup {
            id: container_id.to_string(),
        };
        match ask(&self.helper, held, cleanup).await {
            Ok(_) => {
                self.unreleased
                    .release(&self.router, container_id, None)
                    .await
            }
            Err(c) => warn!("Cleaning up the veth of container {container_id}: {c}"),
        }
    }

    /// The UDP and the TCP socket for the DNS of CONTAINER_ID, from the
    /// helper.
    async fn dns_sockets(&self, held: &Held, container_id: &str) -> std::io::Result<DnsSockets> {
        let socket = |tcp| async move {
            let request = Request::Dns {
                id: container_id.to_string(),
                tcp,
            };
            match ask(&self.helper, held, request).await? {
                (Reply::Ok, Some(fd)) => Ok(fd),
                _ => Err(std::io::Error::other(
                    "the overlay helper did not make the DNS socket",
                )),
            }
        };
        Ok(DnsSockets {
            udp: socket(false).await?,
            tcp: socket(true).await?,
        })
    }

    /// Serve again the containers that ran through the restart of the
    /// service before this one: the helper found their veths at `Init`
    /// and gives them one at a time with a packet socket.  Each gets its
    /// address back, its reader, its DNS and its name (told to the peers by
    /// [`Self::announce_names`], once).  One the helper cannot give keeps
    /// its address and is not served: `network disconnect` and `connect`, or a
    /// restart of it, bring it back.  Call it before [`Self::start`], and
    /// before the engine is served: no `Prepare`, `Attach` or `Detach` runs
    /// beside it.
    pub async fn adopt(&self) -> std::io::Result<()> {
        loop {
            let (reply, fd) = ask_with(&self.helper, None, Request::Adopt, None).await?;
            match reply {
                Reply::Ok => return Ok(()),
                Reply::Adopted {
                    id,
                    ip,
                    veth_host,
                    host_mac,
                    mac,
                    name,
                } => {
                    let packets = fd.ok_or_else(|| {
                        std::io::Error::other("the overlay helper gave no packet socket")
                    })?;
                    let held = self.operations.lock(&id).await;
                    if !self.router.reserve_container_ip(ip).await {
                        error!("Container {id} keeps the overlay address {ip}, which is no address to give: it is not served");
                        continue;
                    }
                    self.unreleased.add(&id, ip);
                    let dns = match self.dns_sockets(&held, &id).await {
                        Ok(dns) => Some(dns),
                        Err(e) => {
                            error!("Container {id} has no DNS in the overlay: {e}");
                            None
                        }
                    };
                    let overlay = ContainerOverlay {
                        container_id: id.clone(),
                        overlay_ip: ip,
                        veth_host,
                        container_mac: mac,
                        host_mac,
                        packets: Arc::new(packets),
                    };
                    self.serve_container(&overlay, dns).await;
                    if let Some(name) = name {
                        let record = crate::DnsRecord {
                            name,
                            ipv4: ip,
                            container_id: id.clone(),
                        };
                        self.p2p_node.overlay().add_dns_record(record).await;
                    }
                    info!("Container {id} is served again in the overlay: ip={ip}");
                }
                Reply::NotAdopted { id, ip, message } => {
                    self.router.reserve_container_ip(ip).await;
                    self.unreleased.add(&id, ip);
                    error!(
                        "Container {id} keeps the overlay address {ip} and is not served ({message}): connect it to the network again, or restart it"
                    );
                }
                other => {
                    return Err(std::io::Error::other(format!(
                        "the overlay helper answered Adopt with {other:?}"
                    )))
                }
            }
        }
    }

    /// Called after container starts, with its network namespace `netns`:
    /// the helper routes in it (a default route through the node's
    /// address, or only the overlay's when another network has the
    /// default), then the container is asked its MAC.
    pub async fn container_started(
        &self,
        container_id: &str,
        netns: OwnedFd,
        add_default_route: bool,
        ifname: Option<String>,
        name: Option<String>,
    ) -> std::io::Result<()> {
        info!(
            "Container {} started, finalizing network (default_route={})",
            container_id, add_default_route
        );
        let one_at_a_time = self.operations.lock(container_id).await;
        if !self.containers.read().await.contains_key(container_id) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no overlay network was prepared for container {container_id}"),
            ));
        }
        let request = Request::Started {
            id: container_id.to_string(),
            default_route: add_default_route,
            ifname,
            name,
        };
        let mac = match ask_with(&self.helper, Some(&one_at_a_time), request, Some(netns)).await? {
            (Reply::Started { mac }, _) => mac,
            _ => {
                return Err(std::io::Error::other(
                    "the overlay helper did not tell the address of eth0",
                ))
            }
        };
        // (the container may have gone while the helper worked)
        match self.containers.write().await.get_mut(container_id) {
            Some(entry) => entry.overlay.container_mac = Some(mac),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("container {container_id} left the overlay while it started"),
                ))
            }
        }
        info!(
            "Overlay network setup complete for container {}",
            container_id
        );
        Ok(())
    }

    /// Attach the container CONTAINER_ID, named NAME, to the overlay, in the
    /// network namespace NETNS.  It was prepared when it was created (its
    /// veth is in the namespace as `eth0`), or it exists already and is
    /// prepared now (the helper moves the veth in, as IFNAME or the first
    /// free `ethN`).  A leftover of the id (a detach that never came) whose
    /// veth is not where it should be is replaced, as `prepare_container`
    /// does.  When a step fails what was done goes: the veth, the address,
    /// the reader and the DNS record.
    pub async fn attach_container(
        &self,
        container_id: &str,
        name: &str,
        netns: OwnedFd,
        default_route: bool,
        ifname: Option<String>,
    ) -> std::io::Result<()> {
        let again = netns.try_clone()?;
        let leftover = self.get_container(container_id).await.is_some();
        if !leftover {
            self.prepare_container(container_id).await?;
        }
        // (the helper writes it with the veth, for a service that starts
        // later; one that is not a name it takes is left out)
        let written = Some(name.to_string()).filter(|n| crate::limits::valid_dns_name(n));
        let mut started = self
            .container_started(
                container_id,
                netns,
                default_route,
                ifname.clone(),
                written.clone(),
            )
            .await;
        if leftover {
            if let Err(e) = &started {
                // (the helper's refusals all cross as one kind: whatever
                // went wrong, a veth that is not where it was prepared is
                // made again; a failure that is not that fails again)
                warn!("The overlay of container {container_id} was left over: {e}; replaced");
                self.cleanup_container(container_id).await?;
                self.prepare_container(container_id).await?;
                started = self
                    .container_started(container_id, again, default_route, ifname, written)
                    .await;
            }
        }
        let done = match started {
            Ok(()) => self.announce_container(container_id, name).await,
            Err(e) => Err(e),
        };
        if let Err(e) = done {
            if let Err(u) = self.unregister_dns(container_id).await {
                debug!("Failed to unregister DNS for container {container_id}: {u}");
            }
            if let Err(c) = self.cleanup_container(container_id).await {
                warn!("Cleaning up the overlay of container {container_id}: {c}");
            }
            return Err(e);
        }
        Ok(())
    }

    /// Tell the other nodes the name of the container.
    async fn announce_container(&self, container_id: &str, name: &str) -> std::io::Result<()> {
        let failed = |e: crate::P2PError| std::io::Error::other(e.to_string());
        self.announce().await.map_err(failed)?;
        self.register_dns(container_id, name).await.map_err(failed)
    }

    /// Cleanup overlay networking for a container
    pub async fn cleanup_container(&self, container_id: &str) -> std::io::Result<()> {
        release(
            &self.containers,
            &self.router,
            &self.p2p_node,
            (&self.helper, &self.operations),
            &self.unreleased,
            container_id,
            None,
        )
        .await
    }

    /// Get container overlay information
    pub async fn get_container(&self, container_id: &str) -> Option<ContainerOverlay> {
        self.containers
            .read()
            .await
            .get(container_id)
            .map(|e| e.overlay.clone())
    }

    /// Tell the peers the names of the containers, once (a start that found
    /// containers again).
    pub async fn announce_names(&self) {
        self.p2p_node.announce_names().await;
    }

    /// Announce our overlay presence to peers
    pub async fn announce(&self) -> Result<(), crate::P2PError> {
        self.p2p_node
            .announce_tun_overlay(self.router.node_subnet())
            .await
    }

    /// Register a DNS record for a container
    /// This allows other containers in the P2P cluster to resolve this container by name
    pub async fn register_dns(
        &self,
        container_id: &str,
        container_name: &str,
    ) -> Result<(), crate::P2PError> {
        // (the address is read and the record added with no release between:
        // the lock of the id is held over both)
        let _one_at_a_time = self.operations.lock(container_id).await;
        let overlay_ip = {
            let containers = self.containers.read().await;
            containers.get(container_id).map(|c| c.overlay.overlay_ip)
        };
        let overlay_ip =
            overlay_ip.ok_or_else(|| crate::P2PError::UnknownContainer(container_id.into()))?;

        let record = crate::DnsRecord {
            name: container_name.to_string(),
            ipv4: overlay_ip,
            container_id: container_id.to_string(),
        };

        info!(
            "Registering DNS record: {} -> {} (container: {})",
            record.name, record.ipv4, record.container_id
        );

        self.p2p_node.add_dns_record(record).await
    }

    /// Unregister a DNS record for a container
    pub async fn unregister_dns(&self, container_id: &str) -> Result<(), crate::P2PError> {
        info!("Unregistering DNS record for container {}", container_id);
        self.p2p_node
            .remove_dns_record_by_container_id(container_id)
            .await
    }

    /// Start a packet reader for a container's host-side veth
    /// It answers the ARP requests for the node's address and forwards packets
    /// between containers; the DNS sockets DNS (UDP and TCP, the helper's) are
    /// served with it, and a failure of them ends it.
    fn start_veth_packet_reader(
        &self,
        overlay: &ContainerOverlay,
        dns: Option<DnsSockets>,
        stopped: oneshot::Receiver<()>,
    ) {
        let (container_id, veth_host) = (overlay.container_id.as_str(), overlay.veth_host.as_str());
        let (packets, if_mac) = (overlay.packets.clone(), overlay.host_mac);
        let overlay_ip = overlay.overlay_ip;

        let dns_handler = self.dns_handler.clone();
        let node_ip = dns_handler.node_ip();
        let veth_name = veth_host.to_string();
        let container_id_owned = container_id.to_string();
        let router = self.router.clone();
        let p2p_node = self.p2p_node.clone();
        let p2p_node_of_reader = self.p2p_node.clone();
        let (containers, helper, operations, unreleased) = (
            self.containers.clone(),
            self.helper.clone(),
            self.operations.clone(),
            self.unreleased.clone(),
        );
        let reader_packets = packets.clone();

        info!(
            "Starting veth packet reader for container {} on {}",
            container_id, veth_host
        );

        tokio::spawn(async move {
            let reader = VethReader {
                packets,
                if_mac,
                veth_name,
                container_id: container_id_owned.clone(),
                overlay_ip,
                node_ip,
                router,
                p2p_node,
            };
            // (a container whose DNS sockets could not be made keeps its
            // packets: the future that never ends, so that the reader is not
            // stopped by it)
            let dns = async move {
                match dns {
                    Some(dns) => {
                        crate::dns_sockets::serve(dns.udp, dns.tcp, dns_handler, overlay_ip).await
                    }
                    None => std::future::pending().await,
                }
            };
            let router = reader.router.clone();
            if let Err(e) = reader.run(stopped, dns).await {
                // (a container with no reader has no ARP for its gateway, no
                // DNS and no way out: it is taken out of the overlay, which
                // its owner sees, and not left without a network)
                error!(
                    "Veth packet reader for container {} exited with error: {}: its overlay is removed",
                    container_id_owned, e
                );
                let released = release(
                    &containers,
                    &router,
                    &p2p_node_of_reader,
                    (&helper, &operations),
                    &unreleased,
                    &container_id_owned,
                    Some(&reader_packets),
                )
                .await;
                if let Err(e) = released {
                    error!("Cleanup of {container_id_owned}: {e}");
                }
            } else {
                debug!(
                    "Veth packet reader for container {} stopped",
                    container_id_owned
                );
            }
        });
    }

    /// The route to the containers a peer announced, if its subnet is one it
    /// may have and no other peer claims it.  A peer whose newest claim is
    /// refused has no subnet: the one it claimed before goes.
    async fn handle_peer_announcement(router: &OverlayRouter, peer_id: PeerId, subnet: Ipv4Net) {
        if let Err(e) = router.add_route(peer_id, subnet).await {
            debug!("Overlay announcement of peer {} ignored: {}", peer_id, e);
            router.remove_peer(&peer_id).await;
        }
    }

    /// An IP packet of another node to the container that has its destination.
    async fn deliver_inbound(
        router: &OverlayRouter,
        containers: &RwLock<HashMap<String, Entry>>,
        peer: PeerId,
        ip_packet: &[u8],
    ) {
        // (a peer sends from the containers of its own subnet only)
        let Some(dest) = router.inbound(&peer, ip_packet).await else {
            debug!("Packet of {}: not one it may send, dropped", peer);
            return;
        };
        let target = containers
            .read()
            .await
            .values()
            .map(|e| &e.overlay)
            .find(|c| c.overlay_ip == dest)
            .map(|c| (c.packets.clone(), c.host_mac, c.container_mac));
        let Some((packets, host_mac, mac)) = target else {
            debug!("Packet of {} for {}: no such container here", peer, dest);
            return;
        };
        let Some(mac) = mac else {
            debug!(
                "Packet of {} for {}: the container has not started, dropped",
                peer, dest
            );
            return;
        };
        let frame = ipv4_frame(&mac, &host_mac, ip_packet);
        if let Err(e) = send_frame(&packets, &frame) {
            debug!("Failed to deliver a packet of {} to {}: {}", peer, dest, e);
        }
    }

    /// Handle an ARP packet and generate a response if it's for our node IP
    fn handle_arp_packet(
        packet: &[u8],
        node_ip: Ipv4Addr,
        our_mac: &[u8; 6],
        veth_name: &str,
        container_id: &str,
    ) -> Option<Vec<u8>> {
        let reply = route_core::arp_reply(packet, u32::from(node_ip), *our_mac)?.to_vec();
        info!(
            "ARP request for {} (our node IP) on {} from container {}",
            node_ip, veth_name, container_id
        );
        Some(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inbound_frame_has_the_macs_the_type_and_the_packet() {
        let frame = ipv4_frame(&[1; 6], &[2; 6], &[0x45, 0, 0, 20]);
        assert_eq!(frame[..6], [1; 6]);
        assert_eq!(frame[6..12], [2; 6]);
        assert_eq!(frame[12..], [0x08, 0x00, 0x45, 0, 0, 20]);
    }

    /// A frame of IPv4 from `src` to `dst`.
    fn frame(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x08, 0x00]);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&src.octets());
        ip[16..20].copy_from_slice(&dst.octets());
        f.extend_from_slice(&ip);
        f
    }

    fn datagrams() -> (Arc<OwnedFd>, OwnedFd) {
        use rustix::net::{AddressFamily, SocketFlags, SocketType};
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        (Arc::new(a), b)
    }

    fn received(fd: &OwnedFd) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 2048];
        let n = rustix::net::recv(fd, &mut buf, rustix::net::RecvFlags::empty())
            .ok()?
            .0;
        buf.truncate(n);
        Some(buf)
    }

    /// What a container's veth carries to another container of the node is
    /// the kernel's, which routes the container's address to its veth: the
    /// reader delivers nothing itself, so the packet comes once.
    #[tokio::test]
    async fn a_packet_for_a_container_of_the_node_is_not_delivered_twice() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let node = Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                role: crate::Role::Overlay,
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let base: Ipv4Net = "10.200.0.0/16".parse().unwrap();
        let subnet: Ipv4Net = "10.200.1.0/24".parse().unwrap();
        let router = Arc::new(OverlayRouter::new(node.peer_id(), base, subnet));
        let (ip_a, ip_b) = (Ipv4Addr::new(10, 200, 1, 2), Ipv4Addr::new(10, 200, 1, 3));
        assert_eq!(router.allocate_container_ip().await, Some(ip_a));
        assert_eq!(router.allocate_container_ip().await, Some(ip_b));
        let (a_packets, a_peer) = datagrams();
        let (b_packets, b_peer) = datagrams();
        let overlay = |id: &str, ip, packets: &Arc<OwnedFd>, mac| Entry {
            overlay: ContainerOverlay {
                container_id: id.to_string(),
                overlay_ip: ip,
                veth_host: format!("veth{id}"),
                container_mac: mac,
                host_mac: [2, 0, 0, 0, 0, 0xee],
                packets: packets.clone(),
            },
            _stop: oneshot::channel().0,
        };
        let b_mac = [2, 0, 0, 0, 0, 0xbb];
        let containers = Arc::new(RwLock::new(HashMap::from([
            (
                "a".to_string(),
                overlay("a", ip_a, &a_packets, Some([2, 0, 0, 0, 0, 0xaa])),
            ),
            ("b".to_string(), overlay("b", ip_b, &b_packets, Some(b_mac))),
        ])));
        let reader = VethReader {
            packets: a_packets.clone(),
            if_mac: [2, 0, 0, 0, 0, 0xee],
            veth_name: "vetha".into(),
            container_id: "a".into(),
            overlay_ip: ip_a,
            node_ip: router.node_ip(),
            router,
            p2p_node: node,
        };
        // a packet for a container of this node is the kernel's: the
        // reader does not deliver it a second time
        reader.ipv4(&frame(ip_a, ip_b)).await;
        assert!(received(&b_peer).is_none());
        assert!(received(&a_peer).is_none());
        // the reader of a ends when its entry goes (the cleanup), not before
        let (stop, stopped) = oneshot::channel();
        containers.write().await.get_mut("a").unwrap()._stop = stop;
        let mut running = tokio::spawn(reader.run(stopped, std::future::pending()));
        let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut running);
        assert!(
            early.await.is_err(),
            "the reader runs while its entry is there"
        );
        containers.write().await.remove("a");
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), running).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    }

    /// The holders of one id go one at a time, in the order they asked; those
    /// of other ids do not wait; a name nobody uses is forgotten.
    #[tokio::test]
    async fn operations_on_one_container_do_not_overlap() {
        use futures::FutureExt;
        let locks = IdLocks::default();
        let first = locks.lock("a").await;
        // (a second operation on "a" waits; one on "b" does not)
        let mut second = Box::pin(locks.lock("a"));
        assert!(second.as_mut().now_or_never().is_none());
        let other = locks.lock("b").now_or_never().expect("another id is free");
        drop(first);
        let second = second.as_mut().now_or_never().expect("free after the drop");
        drop((second, other));
        // (the next call forgets the two names)
        drop(locks.lock("c").await);
        assert_eq!(locks.locks.lock().unwrap().len(), 1);
    }

    /// A stop of a container while its prepare waits for the helper
    /// went past it (no entry yet: nothing to clean up) and the prepare then
    /// left the container prepared after the stop.  The stop now waits for
    /// the prepare and cleans up what it made.  The helper here is a fake
    /// one that holds its answer to Prepare until the stop was asked.
    #[tokio::test]
    async fn a_stop_during_a_prepare_cleans_up_what_the_prepare_made() {
        use crate::overlay_helper::{recv, send};
        use std::os::fd::AsFd;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let node = Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                role: crate::Role::Overlay,
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let (mine, theirs) = crate::overlay_helper::socketpair().unwrap();
        let (asked_tx, asked_rx) = std::sync::mpsc::channel::<()>();
        let (answer_tx, answer_rx) = std::sync::mpsc::channel::<()>();
        let fake = std::thread::spawn(move || {
            let (mut seen, mut peers) = (Vec::new(), Vec::new());
            while let Some((req, _)) = recv::<Request>(theirs.as_fd()).unwrap() {
                let (reply, fd): (Reply, OwnedFd) = match &req {
                    Request::Prepare { .. } => {
                        asked_tx.send(()).unwrap();
                        answer_rx.recv().unwrap();
                        let (packets, peer) = datagrams();
                        let packets = Arc::try_unwrap(packets).unwrap();
                        peers.push(peer);
                        let reply = Reply::Prepared {
                            veth_host: "veth0123abcd".into(),
                            veth_container: "veth0123abcdc".into(),
                            host_mac: [2, 0, 0, 0, 0, 0xee],
                        };
                        (reply, packets)
                    }
                    Request::Dns { tcp: false, .. } => (
                        Reply::Ok,
                        std::net::UdpSocket::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    Request::Dns { tcp: true, .. } => (
                        Reply::Ok,
                        std::net::TcpListener::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    _ => (Reply::Ok, std::fs::File::open("/dev/null").unwrap().into()),
                };
                seen.push(
                    format!("{req:?}")
                        .split([' ', '{'])
                        .next()
                        .unwrap()
                        .to_string(),
                );
                send(theirs.as_fd(), &reply, Some(fd.as_fd())).unwrap();
            }
            seen
        });
        let manager = Arc::new(TunOverlayManager::new(
            node.peer_id(),
            "10.200.0.0/16".parse().unwrap(),
            "10.200.1.0/24".parse().unwrap(),
            node,
            Arc::new(Helper::new(mine)),
            Vec::new(),
        ));
        const ID: &str = "0123abcdef";
        let prepare = tokio::spawn({
            let m = manager.clone();
            async move { m.prepare_container(ID).await.map(|_| ()) }
        });
        tokio::task::spawn_blocking(move || asked_rx.recv().unwrap())
            .await
            .unwrap();
        let stop = tokio::spawn({
            let m = manager.clone();
            async move { m.cleanup_container(ID).await }
        });
        // (the stop runs as far as it can before the helper answers)
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        answer_tx.send(()).unwrap();
        prepare.await.unwrap().unwrap();
        stop.await.unwrap().unwrap();
        assert!(
            manager.get_container(ID).await.is_none(),
            "the container is prepared after its stop"
        );
        drop(manager);
        let seen = fake.join().unwrap();
        assert_eq!(seen, ["Prepare", "Dns", "Dns", "Cleanup"]);
    }

    /// A reader that fails (here: a packet "socket" that cannot be read)
    /// takes its container out of the overlay and has the veth removed: the
    /// container is not left with no ARP, no DNS and no way out.
    #[tokio::test]
    async fn a_reader_that_fails_takes_its_container_out_of_the_overlay() {
        use crate::overlay_helper::{recv, send};
        use std::os::fd::AsFd;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let node = Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                role: crate::Role::Overlay,
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let (mine, theirs) = crate::overlay_helper::socketpair().unwrap();
        let (cleaned_tx, cleaned_rx) = std::sync::mpsc::channel::<()>();
        let fake = std::thread::spawn(move || {
            while let Some((req, _)) = recv::<Request>(theirs.as_fd()).unwrap() {
                let (reply, fd): (Reply, OwnedFd) = match &req {
                    Request::Prepare { .. } => (
                        Reply::Prepared {
                            veth_host: "veth0123abcd".into(),
                            veth_container: "veth0123abcdc".into(),
                            host_mac: [2, 0, 0, 0, 0, 0xee],
                        },
                        std::fs::File::open("/dev/null").unwrap().into(),
                    ),
                    Request::Dns { tcp: false, .. } => (
                        Reply::Ok,
                        std::net::UdpSocket::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    Request::Dns { tcp: true, .. } => (
                        Reply::Ok,
                        std::net::TcpListener::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    _ => (Reply::Ok, std::fs::File::open("/dev/null").unwrap().into()),
                };
                if matches!(req, Request::Cleanup { .. }) {
                    cleaned_tx.send(()).unwrap();
                }
                send(theirs.as_fd(), &reply, Some(fd.as_fd())).unwrap();
            }
        });
        let manager = TunOverlayManager::new(
            node.peer_id(),
            "10.200.0.0/16".parse().unwrap(),
            "10.200.1.0/24".parse().unwrap(),
            node,
            Arc::new(Helper::new(mine)),
            Vec::new(),
        );
        // (the name of the container, told before its reader fails)
        let overlay = manager.p2p_node.overlay().clone();
        manager
            .p2p_node
            .add_dns_record(crate::DnsRecord {
                name: "web".into(),
                ipv4: "10.200.1.2".parse().unwrap(),
                container_id: "0123abcdef".into(),
            })
            .await
            .unwrap();
        manager.prepare_container("0123abcdef").await.unwrap();
        tokio::task::spawn_blocking(move || {
            cleaned_rx.recv_timeout(std::time::Duration::from_secs(10))
        })
        .await
        .unwrap()
        .expect("the veth of a container with no reader is removed");
        // (the release holds the lock of the id to its end)
        drop(manager.operations.lock("0123abcdef").await);
        assert!(manager.get_container("0123abcdef").await.is_none());
        assert!(
            overlay.resolve_dns("web").await.is_none(),
            "the name of a container that is gone points at its address no more"
        );
        drop(manager);
        // (the task of the reader lets go of the helper when it ends)
        tokio::task::spawn_blocking(move || fake.join().unwrap())
            .await
            .unwrap();
    }

    /// A manager whose helper (a thread) answers `Adopt` with ADOPTIONS in
    /// turn, `Dns` with sockets (or an error when NO_DNS), and tells the
    /// requests it got.
    async fn adopting(
        adoptions: Vec<(Reply, Option<OwnedFd>)>,
        no_dns: bool,
    ) -> (
        TunOverlayManager,
        std::sync::mpsc::Receiver<Request>,
        std::thread::JoinHandle<()>,
    ) {
        adopting_busy(adoptions, no_dns, Vec::new()).await
    }

    /// [`adopting`], whose helper answers `Prepare` of an address of BUSY
    /// with `AddressInUse` and of another with a veth.
    async fn adopting_busy(
        adoptions: Vec<(Reply, Option<OwnedFd>)>,
        no_dns: bool,
        busy: Vec<Ipv4Addr>,
    ) -> (
        TunOverlayManager,
        std::sync::mpsc::Receiver<Request>,
        std::thread::JoinHandle<()>,
    ) {
        use crate::overlay_helper::{recv, send};
        use std::os::fd::AsFd;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let node = Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                role: crate::Role::Overlay,
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let (mine, theirs) = crate::overlay_helper::socketpair().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        let mut adoptions = adoptions.into_iter();
        let fake = std::thread::spawn(move || {
            let mut kept = Vec::new();
            while let Some((req, _)) = recv::<Request>(theirs.as_fd()).unwrap() {
                let (reply, fd): (Reply, Option<OwnedFd>) = match &req {
                    Request::Adopt => adoptions.next().unwrap_or((Reply::Ok, None)),
                    Request::Prepare { ip, .. } if busy.contains(ip) => {
                        (Reply::AddressInUse { ip: *ip }, None)
                    }
                    Request::Prepare { .. } => {
                        let (ours, other) = quiet_packets();
                        kept.push(other);
                        (
                            Reply::Prepared {
                                veth_host: "veth0123abcd".into(),
                                veth_container: "veth0123abcdc".into(),
                                host_mac: [2, 0, 0, 0, 0, 0xee],
                            },
                            Some(ours),
                        )
                    }
                    Request::Dns { .. } if no_dns => (
                        Reply::Error {
                            message: "no sockets".into(),
                        },
                        None,
                    ),
                    Request::Dns { tcp: false, .. } => (
                        Reply::Ok,
                        Some(std::net::UdpSocket::bind("127.0.0.1:0").unwrap().into()),
                    ),
                    Request::Dns { tcp: true, .. } => (
                        Reply::Ok,
                        Some(std::net::TcpListener::bind("127.0.0.1:0").unwrap().into()),
                    ),
                    _ => (Reply::Ok, None),
                };
                seen_tx.send(req).unwrap();
                send(theirs.as_fd(), &reply, fd.as_ref().map(|f| f.as_fd())).unwrap();
            }
        });
        let manager = TunOverlayManager::new(
            node.peer_id(),
            "10.200.0.0/16".parse().unwrap(),
            "10.200.1.0/24".parse().unwrap(),
            node,
            Arc::new(Helper::new(mine)),
            Vec::new(),
        );
        // (the temporary directory lives as long as the test: the key is
        // read when the node is made)
        drop(dir);
        (manager, seen_rx, fake)
    }

    /// A socket that stays open and has nothing to read: the packets of a
    /// veth that is up.
    fn quiet_packets() -> (OwnedFd, std::os::unix::net::UnixDatagram) {
        let (a, b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        (a.into(), b)
    }

    /// An ARP request of a container for the node's address, sent on its
    /// veth (PEER is the other end of the socket the reader has): the
    /// reader answers it, so it runs.  The wait is the reader's answer; the
    /// limit is only an upper bound.
    async fn arp_answered(peer: &std::os::unix::net::UnixDatagram, node_ip: Ipv4Addr) {
        let mut request = vec![0xff; 6];
        request.extend_from_slice(&[2, 0, 0, 0, 0, 1, 0x08, 0x06]);
        request.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 10, 200, 1, 2]);
        request.extend_from_slice(&[0; 6]);
        request.extend_from_slice(&node_ip.octets());
        let peer = peer.try_clone().unwrap();
        peer.send(&request).unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let reply = tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 100];
            let n = peer.recv(&mut buf).unwrap();
            buf[..n].to_vec()
        })
        .await
        .unwrap();
        assert_eq!(reply.len(), 42);
        assert_eq!(reply[12..14], [0x08, 0x06]);
        assert_eq!(reply[20..22], [0, 2], "an ARP reply");
        assert_eq!(reply[28..32], node_ip.octets());
    }

    fn adopted(id: &str, ip: &str, name: Option<&str>) -> Reply {
        Reply::Adopted {
            id: id.into(),
            ip: ip.parse().unwrap(),
            veth_host: "veth0123abcd".into(),
            host_mac: [2, 0, 0, 0, 0, 0xee],
            mac: Some([2, 0, 0, 0, 0, 1]),
            name: name.map(String::from),
        }
    }

    /// The containers a helper gives are served again: each is in the
    /// manager with its address, its MAC and its reader, the address is
    /// taken (the next `Prepare` gets another), its name is known and
    /// answers, and the DNS sockets were asked for.
    #[tokio::test]
    async fn adopted_containers_are_served() {
        let (p1, keep1) = quiet_packets();
        let (p2, keep2) = quiet_packets();
        let (manager, seen, fake) = adopting(
            vec![
                (adopted("0123abcdef", "10.200.1.2", Some("web")), Some(p1)),
                (adopted("fedcba9876", "10.200.1.5", None), Some(p2)),
            ],
            false,
        )
        .await;
        manager.adopt().await.unwrap();
        // (both are read: the reader of each answers ARP)
        arp_answered(&keep1, manager.node_ip()).await;
        arp_answered(&keep2, manager.node_ip()).await;
        let first = manager.get_container("0123abcdef").await.unwrap();
        assert_eq!(first.overlay_ip, "10.200.1.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(first.container_mac, Some([2, 0, 0, 0, 0, 1]));
        assert!(manager.get_container("fedcba9876").await.is_some());
        let record = manager
            .p2p_node
            .overlay()
            .resolve_dns("web")
            .await
            .expect("the name of an adopted container answers");
        assert_eq!(record.ipv4, first.overlay_ip);
        // (the addresses are taken: the next ones skip them)
        let router = &manager.router;
        assert!(
            router
                .is_local_container_ip(&"10.200.1.5".parse().unwrap())
                .await
        );
        assert_eq!(
            router.allocate_container_ip().await,
            Some("10.200.1.3".parse().unwrap())
        );
        let asked: Vec<Request> = seen.try_iter().collect();
        assert_eq!(
            asked
                .iter()
                .filter(|r| matches!(r, Request::Dns { .. }))
                .count(),
            4
        );
        // (the readers keep the helper while they serve: the thread of the
        // fake ends with the process)
        drop((manager, fake));
    }

    /// An address that a route of another link holds is refused by the
    /// helper, and the next free one is tried: the container gets it, the
    /// refused ones are free again once the preparing has ended, and when
    /// every address is refused the error says so.
    #[tokio::test]
    async fn an_address_held_by_another_link_is_skipped() {
        let ip = |n: u8| Ipv4Addr::new(10, 200, 1, n);
        let (manager, seen, fake) = adopting_busy(Vec::new(), false, vec![ip(2), ip(3)]).await;
        let (overlay, _) = manager.prepare_container("0123abcdef").await.unwrap();
        assert_eq!(overlay.overlay_ip, ip(4));
        for n in [2, 3] {
            assert!(!manager.router.is_local_container_ip(&ip(n)).await, "{n}");
        }
        assert!(manager.router.is_local_container_ip(&ip(4)).await);
        let prepares = seen
            .try_iter()
            .filter(|r| matches!(r, Request::Prepare { .. }))
            .count();
        assert_eq!(prepares, 3);
        drop((manager, fake));

        let all: Vec<Ipv4Addr> = (2..=254).map(ip).collect();
        let (manager, _seen, fake) = adopting_busy(Vec::new(), false, all).await;
        let e = manager.prepare_container("fedcba9876").await.unwrap_err();
        assert!(
            e.to_string().contains("held by routes of other links"),
            "{e}"
        );
        for n in [2, 100, 254] {
            assert!(!manager.router.is_local_container_ip(&ip(n)).await, "{n}");
        }
        drop((manager, fake));
    }

    /// A prepare of an id that has an entry (a stop that never came)
    /// withdraws its name before the old address is given back: the name
    /// never points at an address that is free.
    #[tokio::test]
    async fn preparing_again_withdraws_the_name_of_the_leftover() {
        let (p1, _keep) = quiet_packets();
        let (manager, _seen, fake) = adopting(
            vec![(adopted("0123abcdef", "10.200.1.2", Some("web")), Some(p1))],
            false,
        )
        .await;
        manager.adopt().await.unwrap();
        assert!(manager
            .p2p_node
            .overlay()
            .resolve_dns("web")
            .await
            .is_some());
        let (overlay, _) = manager.prepare_container("0123abcdef").await.unwrap();
        assert_eq!(
            overlay.overlay_ip,
            "10.200.1.3".parse::<Ipv4Addr>().unwrap()
        );
        assert!(manager
            .p2p_node
            .overlay()
            .resolve_dns("web")
            .await
            .is_none());
        assert!(
            !manager
                .router
                .is_local_container_ip(&"10.200.1.2".parse().unwrap())
                .await
        );
        drop((manager, fake));
    }

    /// An address that is no container's (the gateway, another subnet) or
    /// that is taken is not given a second time: the one that came first
    /// keeps it, the other is not served.
    #[tokio::test]
    async fn the_address_of_an_adopted_container_is_not_given() {
        let (p1, _k1) = quiet_packets();
        let (p2, _k2) = quiet_packets();
        let (p3, _k3) = quiet_packets();
        let (manager, _seen, fake) = adopting(
            vec![
                (adopted("0123abcdef", "10.200.1.2", None), Some(p1)),
                (adopted("fedcba9876", "10.200.1.2", None), Some(p2)),
                (adopted("aaaaaaaaaa", "10.200.1.1", None), Some(p3)),
            ],
            false,
        )
        .await;
        manager.adopt().await.unwrap();
        assert!(manager.get_container("0123abcdef").await.is_some());
        assert!(manager.get_container("fedcba9876").await.is_none());
        assert!(manager.get_container("aaaaaaaaaa").await.is_none());
        // (the readers keep the helper while they serve: the thread of the
        // fake ends with the process)
        drop((manager, fake));
    }

    /// A leftover the helper cannot give keeps its address (nobody else is
    /// given it), and the ones after it are still served.
    #[tokio::test]
    async fn a_leftover_that_fails_does_not_stop_the_others() {
        let (p2, _k2) = quiet_packets();
        let (manager, _seen, fake) = adopting(
            vec![
                (
                    Reply::NotAdopted {
                        id: "0123abcdef".into(),
                        ip: "10.200.1.2".parse().unwrap(),
                        message: "no memory".into(),
                    },
                    None,
                ),
                (adopted("fedcba9876", "10.200.1.3", None), Some(p2)),
            ],
            false,
        )
        .await;
        manager.adopt().await.unwrap();
        assert!(manager.get_container("0123abcdef").await.is_none());
        assert!(manager.get_container("fedcba9876").await.is_some());
        assert!(
            manager
                .router
                .is_local_container_ip(&"10.200.1.2".parse().unwrap())
                .await
        );
        assert_eq!(
            manager.router.allocate_container_ip().await,
            Some("10.200.1.4".parse().unwrap())
        );
        // (the readers keep the helper while they serve: the thread of the
        // fake ends with the process)
        drop((manager, fake));
    }

    /// A container whose DNS sockets cannot be made is still served: its
    /// reader runs (and answers ARP), and nothing asked ends it.
    #[tokio::test]
    async fn a_leftover_without_dns_still_has_its_packets() {
        let (p1, keep) = quiet_packets();
        let (manager, seen, fake) = adopting(
            vec![(adopted("0123abcdef", "10.200.1.2", None), Some(p1))],
            true,
        )
        .await;
        manager.adopt().await.unwrap();
        assert!(manager.get_container("0123abcdef").await.is_some());
        // (the reader runs: it answers ARP, with no DNS)
        arp_answered(&keep, manager.node_ip()).await;
        assert!(manager.get_container("0123abcdef").await.is_some());
        assert!(!seen
            .try_iter()
            .any(|r| matches!(r, Request::Cleanup { .. })));
        // (the readers keep the helper while they serve: the thread of the
        // fake ends with the process)
        drop((manager, fake));
    }

    /// An adopted container whose veth goes (its reader fails) is released
    /// like any other: the helper is told to clean up, its address and its
    /// name go.
    #[tokio::test]
    async fn an_adopted_container_whose_veth_goes_is_released() {
        let gone: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        let (manager, seen, fake) = adopting(
            vec![(adopted("0123abcdef", "10.200.1.2", Some("web")), Some(gone))],
            false,
        )
        .await;
        manager.adopt().await.unwrap();
        let cleaned = tokio::task::spawn_blocking(move || {
            seen.iter().find(|r| matches!(r, Request::Cleanup { .. }))
        })
        .await
        .unwrap();
        assert!(matches!(cleaned, Some(Request::Cleanup { id }) if id == "0123abcdef"));
        drop(manager.operations.lock("0123abcdef").await);
        assert!(manager.get_container("0123abcdef").await.is_none());
        assert!(manager
            .p2p_node
            .overlay()
            .resolve_dns("web")
            .await
            .is_none());
        assert!(
            !manager
                .router
                .is_local_container_ip(&"10.200.1.2".parse().unwrap())
                .await
        );
        drop(manager);
        tokio::task::spawn_blocking(move || fake.join().unwrap())
            .await
            .unwrap();
    }

    /// An overlay that cannot be started is an error of the service, not a
    /// warning of a service that then runs without it: the helper refuses to
    /// turn forwarding on, and `start` says so.
    #[tokio::test]
    async fn an_overlay_whose_helper_refuses_does_not_start() {
        use crate::overlay_helper::{recv, send};
        use std::os::fd::AsFd;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let node = Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                role: crate::Role::Overlay,
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let (mine, theirs) = crate::overlay_helper::socketpair().unwrap();
        let fake = std::thread::spawn(move || {
            while let Some((req, _)) = recv::<Request>(theirs.as_fd()).unwrap() {
                assert!(matches!(req, Request::Forwarding), "{req:?}");
                let refused = Reply::Error {
                    message: "no".into(),
                };
                send(theirs.as_fd(), &refused, None).unwrap();
            }
        });
        let mut manager = TunOverlayManager::new(
            node.peer_id(),
            "10.200.0.0/16".parse().unwrap(),
            "10.200.1.0/24".parse().unwrap(),
            node,
            Arc::new(Helper::new(mine)),
            Vec::new(),
        );
        let err = manager.start().await.expect_err("the helper refused");
        assert!(err.to_string().contains("no"), "{err}");
        drop(manager);
        fake.join().unwrap();
    }

    #[tokio::test]
    async fn a_packet_goes_to_the_peer_that_announced_the_subnet() {
        let base: Ipv4Net = "10.200.0.0/16".parse().unwrap();
        let local = PeerId::random();
        let router = OverlayRouter::new(
            local,
            base,
            crate::overlay_router::subnet_for(base, &local, 0),
        );
        let peer = loop {
            let p = PeerId::random();
            if crate::overlay_router::subnet_for(base, &p, 0) != router.node_subnet() {
                break p;
            }
        };
        let subnet = crate::overlay_router::subnet_for(base, &peer, 0);
        let dest = subnet.hosts().nth(6).unwrap();
        assert!(router.lookup_route(dest).await.is_err());
        TunOverlayManager::handle_peer_announcement(&router, peer, subnet).await;
        assert!(router.routes().await.contains(&(peer, subnet)));
        assert_eq!(router.lookup_route(dest).await.ok(), Some(peer));
        // a subnet that is not one of a peer is ignored, and the peer is
        // not one that has a subnet
        let other = PeerId::random();
        TunOverlayManager::handle_peer_announcement(&router, other, "10.0.0.0/8".parse().unwrap())
            .await;
        assert!(router.routes().await.iter().all(|(p, _)| *p != other));
        assert!(router
            .lookup_route(Ipv4Addr::new(10, 1, 1, 1))
            .await
            .is_err());
        // a peer whose newest claim is refused loses the subnet it had
        TunOverlayManager::handle_peer_announcement(&router, peer, "10.0.0.0/8".parse().unwrap())
            .await;
        assert!(router.lookup_route(dest).await.is_err());
    }

    /// A helper that has the rule of the real one: a veth name or an
    /// address of another container is refused.  Its Cleanup waits for
    /// the verdict the test sends (true: done, false: fails), and tells
    /// the test when it was asked.
    struct SlowCleanup {
        manager: Arc<TunOverlayManager>,
        asked: Option<std::sync::mpsc::Receiver<()>>,
        verdict: std::sync::mpsc::Sender<bool>,
        fake: std::thread::JoinHandle<()>,
    }

    async fn slow_cleanup_helper() -> SlowCleanup {
        use crate::overlay_helper::{recv, send};
        use std::os::fd::AsFd;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let node = Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                role: crate::Role::Overlay,
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let (mine, theirs) = crate::overlay_helper::socketpair().unwrap();
        let (asked_tx, asked) = std::sync::mpsc::channel::<()>();
        let (verdict, verdict_rx) = std::sync::mpsc::channel::<bool>();
        let fake = std::thread::spawn(move || {
            let (mut made, mut peers) = (HashMap::<String, Ipv4Addr>::new(), Vec::new());
            while let Some((req, _)) = recv::<Request>(theirs.as_fd()).unwrap() {
                let (reply, fd): (Reply, OwnedFd) = match &req {
                    Request::Prepare { id, ip } => {
                        let other = made.iter().any(|(i, a)| i != id && a == ip);
                        match other {
                            true => (
                                Reply::Error {
                                    message: format!("{ip} is of another container"),
                                },
                                std::fs::File::open("/dev/null").unwrap().into(),
                            ),
                            false => {
                                made.insert(id.clone(), *ip);
                                let (packets, peer) = datagrams();
                                peers.push(peer);
                                let reply = Reply::Prepared {
                                    veth_host: "veth0123abcd".into(),
                                    veth_container: "veth0123abcdc".into(),
                                    host_mac: [2, 0, 0, 0, 0, 0xee],
                                };
                                (reply, Arc::try_unwrap(packets).unwrap())
                            }
                        }
                    }
                    Request::Dns { tcp: false, .. } => (
                        Reply::Ok,
                        std::net::UdpSocket::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    Request::Dns { tcp: true, .. } => (
                        Reply::Ok,
                        std::net::TcpListener::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    Request::Cleanup { id } => {
                        asked_tx.send(()).unwrap();
                        let done = verdict_rx.recv().unwrap_or(true);
                        let reply = match done {
                            true => {
                                made.remove(id);
                                Reply::Ok
                            }
                            false => Reply::Error {
                                message: "the veth cannot be deleted".into(),
                            },
                        };
                        (reply, std::fs::File::open("/dev/null").unwrap().into())
                    }
                    _ => (Reply::Ok, std::fs::File::open("/dev/null").unwrap().into()),
                };
                send(theirs.as_fd(), &reply, Some(fd.as_fd())).unwrap();
            }
        });
        let manager = Arc::new(TunOverlayManager::new(
            node.peer_id(),
            "10.200.0.0/16".parse().unwrap(),
            "10.200.1.0/24".parse().unwrap(),
            node,
            Arc::new(Helper::new(mine)),
            Vec::new(),
        ));
        SlowCleanup {
            manager,
            asked: Some(asked),
            verdict,
            fake,
        }
    }

    /// Ask for the cleanup of `id` and give the helper its `verdict`: the
    /// answer of the cleanup.
    async fn cleanup_with(
        slow: &mut SlowCleanup,
        id: &'static str,
        done: bool,
    ) -> std::io::Result<()> {
        let stop = tokio::spawn({
            let m = slow.manager.clone();
            async move { m.cleanup_container(id).await }
        });
        let asked = slow.asked.take().unwrap();
        slow.asked = Some(
            tokio::task::spawn_blocking(move || {
                asked.recv().unwrap();
                asked
            })
            .await
            .unwrap(),
        );
        slow.verdict.send(done).unwrap();
        stop.await.unwrap()
    }

    /// The address of a container goes back to the router only once the
    /// helper has deleted its veth: when the Cleanup failed, another
    /// container is given another address (the helper refuses one of a veth
    /// it still has, and the containers that ask would never start), and a
    /// later cleanup frees it.
    #[tokio::test]
    async fn an_address_is_free_only_when_the_helper_deleted_its_veth() {
        let mut slow = slow_cleanup_helper().await;
        let manager = slow.manager.clone();
        let ip = manager
            .prepare_container("0123abcdef")
            .await
            .unwrap()
            .0
            .overlay_ip;
        assert!(cleanup_with(&mut slow, "0123abcdef", false).await.is_err());
        let other = manager
            .prepare_container("1123abcdef")
            .await
            .unwrap()
            .0
            .overlay_ip;
        assert_ne!(other, ip, "the address of a veth still there was given");
        cleanup_with(&mut slow, "0123abcdef", true).await.unwrap();
        let reused = manager
            .prepare_container("2123abcdef")
            .await
            .unwrap()
            .0
            .overlay_ip;
        assert_eq!(reused, ip, "the freed address was not given again");
        drop((manager, slow.asked, slow.verdict));
        // (the readers of the containers left hold the helper: the fake
        // one ends with the process)
        drop((slow.manager, slow.fake));
    }

    /// A cleanup that is dropped while the helper works (and fails) leaves
    /// the address held, not given to another container.
    #[tokio::test]
    async fn a_cleanup_that_is_dropped_leaves_its_address_held() {
        let mut slow = slow_cleanup_helper().await;
        let manager = slow.manager.clone();
        let ip = manager
            .prepare_container("0123abcdef")
            .await
            .unwrap()
            .0
            .overlay_ip;
        let stop = tokio::spawn({
            let m = manager.clone();
            async move { m.cleanup_container("0123abcdef").await }
        });
        let asked = slow.asked.take().unwrap();
        let asked = tokio::task::spawn_blocking(move || {
            asked.recv().unwrap();
            asked
        })
        .await
        .unwrap();
        slow.asked = Some(asked);
        stop.abort();
        let _ = stop.await;
        // (the helper answers the Cleanup that nobody waits for any more:
        // it failed)
        slow.verdict.send(false).unwrap();
        let other = manager
            .prepare_container("1123abcdef")
            .await
            .unwrap()
            .0
            .overlay_ip;
        assert_ne!(other, ip, "the address of a veth still there was given");
        cleanup_with(&mut slow, "0123abcdef", true).await.unwrap();
        drop((manager, slow.asked, slow.verdict));
        // (the readers of the containers left hold the helper: the fake
        // one ends with the process)
        drop((slow.manager, slow.fake));
    }

    /// A caller that is dropped while its request is with the helper (the
    /// client hung up, or its time ran out) does not let go of the id: the
    /// next operation of the id waits for the request, or its Cleanup
    /// could reach the helper before the older Prepare, which would then
    /// leave a veth holding an address the router gave back.  The helper
    /// here is busy with another container, so the Prepare of "a" is queued
    /// behind it.
    #[tokio::test]
    async fn the_id_is_held_while_a_dropped_request_is_with_the_helper() {
        use crate::overlay_helper::{recv, send};
        use futures::FutureExt;
        use std::os::fd::AsFd;
        const A: &str = "0123abcdef";
        const B: &str = "1123abcdef";
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let node = Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                role: crate::Role::Overlay,
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let (mine, theirs) = crate::overlay_helper::socketpair().unwrap();
        let (entered_tx, entered) = std::sync::mpsc::channel::<()>();
        let (open, gate) = std::sync::mpsc::channel::<()>();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        let _fake = std::thread::spawn(move || {
            let (mut made, mut peers) = (HashMap::<String, Ipv4Addr>::new(), Vec::new());
            while let Some((req, _)) = recv::<Request>(theirs.as_fd()).unwrap() {
                let null = || -> OwnedFd { std::fs::File::open("/dev/null").unwrap().into() };
                let (reply, fd): (Reply, OwnedFd) = match &req {
                    Request::Prepare { id, ip } => {
                        log.lock().unwrap().push(format!("Prepare {id}"));
                        if id == B {
                            entered_tx.send(()).unwrap();
                            gate.recv().unwrap();
                        }
                        match made.iter().any(|(i, a)| i != id && a == ip) {
                            true => (
                                Reply::Error {
                                    message: format!("{ip} is of another container"),
                                },
                                null(),
                            ),
                            false => {
                                made.insert(id.clone(), *ip);
                                let (packets, peer) = datagrams();
                                peers.push(peer);
                                let reply = Reply::Prepared {
                                    veth_host: "veth0123abcd".into(),
                                    veth_container: "veth0123abcdc".into(),
                                    host_mac: [2, 0, 0, 0, 0, 0xee],
                                };
                                (reply, Arc::try_unwrap(packets).unwrap())
                            }
                        }
                    }
                    Request::Dns { tcp: false, .. } => (
                        Reply::Ok,
                        std::net::UdpSocket::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    Request::Dns { tcp: true, .. } => (
                        Reply::Ok,
                        std::net::TcpListener::bind("127.0.0.1:0").unwrap().into(),
                    ),
                    Request::Cleanup { id } => {
                        log.lock().unwrap().push(format!("Cleanup {id}"));
                        made.remove(id);
                        (Reply::Ok, null())
                    }
                    _ => (Reply::Ok, null()),
                };
                send(theirs.as_fd(), &reply, Some(fd.as_fd())).unwrap();
            }
        });
        let manager = Arc::new(TunOverlayManager::new(
            node.peer_id(),
            "10.200.0.0/16".parse().unwrap(),
            "10.200.1.0/24".parse().unwrap(),
            node,
            Arc::new(Helper::new(mine)),
            Vec::new(),
        ));
        // the helper is in the Prepare of b, and holds it
        let b = tokio::spawn({
            let m = manager.clone();
            async move { m.prepare_container(B).await.map(|_| ()) }
        });
        tokio::task::spawn_blocking(move || {
            entered.recv().unwrap();
            entered
        })
        .await
        .unwrap();
        // the Prepare of a is asked and waits for the helper (the test
        // runs on one thread: the task goes as far as its request before
        // the test goes on)
        let a = tokio::spawn({
            let m = manager.clone();
            async move { m.prepare_container(A).await.map(|_| ()) }
        });
        tokio::task::yield_now().await;
        // the caller of a goes away
        a.abort();
        let _ = a.await;
        assert!(
            manager.operations.lock(A).now_or_never().is_none(),
            "the id was let go while its request is with the helper"
        );
        // the stop of a comes, and then the helper is free
        let stop = tokio::spawn({
            let m = manager.clone();
            async move { m.cleanup_container(A).await }
        });
        open.send(()).unwrap();
        b.await.unwrap().unwrap();
        stop.await.unwrap().unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [
                format!("Prepare {B}"),
                format!("Prepare {A}"),
                format!("Cleanup {A}")
            ]
        );
        // and the next container starts
        manager.prepare_container("2123abcdef").await.unwrap();
    }
}
