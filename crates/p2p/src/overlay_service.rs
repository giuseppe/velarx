// SPDX-License-Identifier: Apache-2.0
//! The overlay node (`velarx-p2p overlay`): a process of its own with its own
//! membership of a swarm of its own, apart from the content service
//! ([`crate::service`]), so that the containers' packets and the
//! content's requests do not compete, and each is
//! confined for what it does.  It starts the privileged overlay helper,
//! carries the packets of the containers and the gossip of the subnets and
//! names, and is a network driver of the engine (`org.velarx.Network`,
//! `velarx_netkernel::remote`) on its own socket: the networks of the
//! driver of its `[[network.driver]]` are the overlay.

use crate::service::serve_on_thread;
use crate::settings::Settings;
use crate::tun_overlay::TunOverlayManager;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use tracing::{debug, info};
use velarx_config::Config;
use velarx_netkernel::bridge::NetnsFate;
use velarx_netkernel::driver::Attachment;
use velarx_netkernel::remote::{Device, Empty, Prepared};
use velarx_proto::info::Info;

/// The subcommand of `velarx-p2p` that is the privileged overlay helper
/// (`network::overlay_helper::main`).
pub const OVERLAY_HELPER: &str = "overlay-helper";

/// The lock that lets one overlay service run at a time, from its start to
/// the end of its helper: the file beside the socket of the network driver,
/// held for the life of the process, and by the helper (`start_overlay_helper`)
/// until it has removed what it routed.  A service that starts while another
/// runs, or while its helper has not ended, waits here (no polling: the
/// kernel wakes it), so the old helper never removes the rules of the new one.
pub fn only_service(config: &Config, settings: &Settings) -> anyhow::Result<std::fs::File> {
    use rustix::fs::FlockOperation;
    let socket = settings.network_socket(config);
    if let Some(dir) = socket.parent() {
        velarx_base::ipc::ensure_private_dir(dir)
            .map_err(|e| anyhow::anyhow!("cannot prepare {}: {e}", dir.display()))?;
    }
    let lock = velarx_base::ipc::lock_beside(&socket)
        .map_err(|e| anyhow::anyhow!("cannot open the lock of {}: {e}", socket.display()))?;
    match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(rustix::io::Errno::WOULDBLOCK) => {
            info!("waiting for the overlay service that still runs, or its helper");
            velarx_sys::flock::flock_retrying(&lock, FlockOperation::LockExclusive)?;
        }
        Err(e) => return Err(anyhow::anyhow!("cannot lock {}: {e}", socket.display())),
    }
    Ok(lock)
}

/// Start the overlay helper: before the process confines itself (it starts
/// no process afterwards).  The helper is the one process of the node that
/// keeps capabilities: this one gives them up at once, before it forks the
/// remover of its socket.
pub fn start_overlay_helper(
    settings: &Settings,
    lock: &std::fs::File,
) -> anyhow::Result<(crate::overlay_helper::Client, std::process::Child)> {
    let overlay: ipnet::Ipv4Net = settings
        .overlay
        .cidr
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid overlay CIDR: {}", e))?;
    let exe = std::env::current_exe()?;
    let helper = crate::overlay_helper::spawn(&exe, &[OVERLAY_HELPER], &overlay, lock)?;
    velarx_sandbox::drop_privileges().map_err(|e| anyhow::anyhow!(e))?;
    Ok(helper)
}

/// The socket of the network driver, bound before the process confines
/// itself (it makes no socket by name and removes none: they are removed
/// when it is gone, `velarx_base::ipc::remove_when_gone`).
pub fn bind_socket(
    config: &Config,
    settings: &Settings,
) -> anyhow::Result<(std::os::unix::net::UnixListener, std::path::PathBuf)> {
    let socket = settings.network_socket(config);
    let listener = velarx_base::ipc::bind_private(&socket)
        .map_err(|e| anyhow::anyhow!("cannot create the socket {}: {e}", socket.display()))?;
    velarx_base::ipc::tag_varlink(&listener, Some(&socket));
    Ok((listener, socket))
}

/// Run the overlay node until it is told to stop: `settings` are the
/// overlay's ([`Settings::of_overlay`]), `helper` the one started before
/// the process confined itself; `ready` is told `READY=1` once the overlay
/// is up and its socket served.
pub async fn run_overlay(
    config: Config,
    settings: Settings,
    helper: (crate::overlay_helper::Client, std::process::Child),
    listener: std::os::unix::net::UnixListener,
    identity: libp2p::identity::Keypair,
    authority: Option<Arc<crate::authority::Authority>>,
    ready: Option<velarx_base::sdnotify::Notifier>,
) -> anyhow::Result<()> {
    let p2p = &settings;
    // (the helper goes with its socket, when the process ends)
    let (helper, _helper_process) = (Arc::new(helper.0), helper.1);
    let limits = velarx_content::activation::Limits::of(&config.services);
    let node = crate::service::start_node(p2p, super::Role::Overlay, identity, authority).await?;
    info!("P2P overlay node {} started", node.peer_id());

    // The subnet of the node is a /24 of the overlay range that a hash of
    // its peer id gives (`overlay_router::subnet_for`)
    let base_cidr: ipnet::Ipv4Net = p2p
        .overlay
        .cidr
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid overlay CIDR: {}", e))?;
    if base_cidr != base_cidr.trunc()
        || !(crate::overlay_router::MIN_OVERLAY_PREFIX..=crate::overlay_router::MAX_OVERLAY_PREFIX)
            .contains(&base_cidr.prefix_len())
    {
        anyhow::bail!(
            "settings.overlay.cidr = \"{base_cidr}\": a network of /{} to /{} is needed",
            crate::overlay_router::MIN_OVERLAY_PREFIX,
            crate::overlay_router::MAX_OVERLAY_PREFIX
        );
    }
    if p2p.overlay.subnet_attempt >= crate::overlay_router::MAX_SUBNET_ATTEMPTS {
        anyhow::bail!(
            "settings.overlay.subnet_attempt = {}: at most {}",
            p2p.overlay.subnet_attempt,
            crate::overlay_router::MAX_SUBNET_ATTEMPTS - 1
        );
    }
    let node_subnet =
        crate::overlay_router::subnet_for(base_cidr, &node.peer_id(), p2p.overlay.subnet_attempt);
    info!(
        "Initializing TUN overlay network: node_subnet={}",
        node_subnet
    );

    let init = crate::overlay_helper::Request::Init {
        node_subnet: node_subnet.to_string(),
        dns_table: p2p.overlay.dns_table,
        dns_rule_priority: p2p.overlay.dns_rule_priority,
    };
    let asked = Arc::clone(&helper);
    tokio::task::spawn_blocking(move || asked.call(&init))
        .await
        .map_err(|e| anyhow::anyhow!("overlay helper: {e}"))??;
    let dns_upstreams = if p2p.overlay.dns_upstreams.is_empty() {
        crate::dns_server::host_resolvers()
            .map_err(|e| anyhow::anyhow!("the name servers of the host: {e}"))?
    } else {
        p2p.overlay
            .dns_upstreams
            .iter()
            .map(|s| {
                velarx_netkernel::dnsrec::parse_upstream(s).ok_or_else(|| {
                    anyhow::anyhow!("settings.overlay.dns_upstreams: `{s}` is not an address")
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?
    };
    let mut manager = TunOverlayManager::new(
        node.peer_id(),
        base_cidr,
        node_subnet,
        Arc::clone(&node),
        helper,
        dns_upstreams,
    );
    // (the containers that ran through the restart of the one before: no
    // request of the engine is served before this has ended)
    manager
        .adopt()
        .await
        .map_err(|e| anyhow::anyhow!("cannot take over the containers of the overlay: {e}"))?;
    manager
        .start()
        .await
        .map_err(|e| anyhow::anyhow!("cannot start the overlay: {e}"))?;
    info!(
        "TUN overlay network initialized: node_ip={}, subnet={}",
        manager.node_ip(),
        manager.node_subnet()
    );
    manager
        .announce()
        .await
        .map_err(|e| anyhow::anyhow!("cannot announce the overlay: {e}"))?;
    manager.announce_names().await;
    let manager = Arc::new(manager);
    // The overlay network is a network driver on a socket of its own
    let _network = serve_on_thread(listener, "p2p-network", limits, network::Network(manager))?;
    crate::service::tell_ready(ready.as_ref(), "the P2P overlay node");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
    info!("P2P overlay node shutting down");
    let _ = node.shutdown().await;
    Ok(())
}

/// The description of the interface of this service as zlink sends it: its
/// checked-in definition without the comment that opens the file.
fn description(interface: &str) -> String {
    let file = match interface {
        "org.velarx.Network" => include_str!("../../../interfaces/org.velarx.Network.varlink"),
        other => unreachable!("{other} is not served here"),
    };
    let (_, text) = file.split_once("\n\n").expect("a comment, an empty line");
    text.strip_suffix('\n').unwrap_or(text).to_string()
}

/// Why a call of `org.velarx.Network` failed.
#[derive(Debug, Clone, PartialEq, zlink::ReplyError, zlink::introspect::ReplyError)]
#[zlink(interface = "org.velarx.Network")]
enum NetError {
    /// A request the driver does not take
    InvalidArgument { reason: String },
    /// The driver knows no such attachment
    NotFound { reason: String },
    /// The driver tried and failed
    Failed { reason: String },
}

/// The error of the overlay as the interface names it.
fn net_failed(e: std::io::Error) -> NetError {
    let reason = e.to_string();
    match e.kind() {
        std::io::ErrorKind::InvalidInput => NetError::InvalidArgument { reason },
        std::io::ErrorKind::NotFound => NetError::NotFound { reason },
        _ => NetError::Failed { reason },
    }
}

/// The overlay gives the address and the MAC address of a container itself:
/// a request for another is its refusal (it has not the word `ipam`).
fn refuse_addresses(a: &Attachment) -> Result<(), NetError> {
    if a.ip.is_some() || a.ip6.is_some() || a.mac.is_some() {
        return Err(NetError::InvalidArgument {
            reason: "the overlay gives the address and the MAC address of a container: \
                     it takes none"
                .into(),
        });
    }
    Ok(())
}

mod network {
    use super::*;

    /// The calls of `org.velarx.Network`: the overlay network of the
    /// containers.
    #[derive(Clone)]
    pub(super) struct Network(pub(super) Arc<TunOverlayManager>);

    #[zlink::service(
        interface = "org.velarx.Network",
        description = super::description,
        vendor = "org.velarx",
        product = "velarx",
        version = env!("CARGO_PKG_VERSION"),
        url = env!("CARGO_PKG_REPOSITORY"),
        types = [Attachment, NetnsFate, Device]
    )]
    impl Network {
        /// Who serves this interface and what it can do: `live`, a container
        /// that exists is attached (the helper moves the veth into it) and
        /// detached.
        async fn get_info(&self) -> Info {
            Info {
                name: "overlay".into(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                proto: velarx_netkernel::remote::PROTO,
                capabilities: vec!["live".into()],
                ..Info::default()
            }
        }

        /// The veth of the container, which the runtime moves into it, and
        /// its name server (this node's address: it resolves the names of
        /// the containers of all nodes).
        async fn prepare(
            &self,
            network: String,
            attachment: Attachment,
        ) -> Result<Prepared, NetError> {
            let _ = network;
            refuse_addresses(&attachment)?;
            if !attachment.ifname.is_empty() {
                return Err(NetError::InvalidArgument {
                    reason: "the overlay names the interface of a container made on it `eth0`; \
                             only one that exists is given another name"
                        .into(),
                });
            }
            let (_, net) = self
                .0
                .prepare_container(&attachment.container)
                .await
                .map_err(net_failed)?;
            Ok(Prepared {
                devices: vec![Device {
                    host: net.host_if_name,
                    container: net.container_if_name,
                }],
                dns: Some(self.0.node_ip()),
            })
        }

        /// Route the container in its network namespace, the one
        /// descriptor the call carries, and tell the other nodes its name.
        async fn attach(
            &self,
            network: String,
            attachment: Attachment,
            #[zlink(fds)] netns: Vec<OwnedFd>,
        ) -> Result<Empty, NetError> {
            let _ = network;
            let Ok([netns]) = <[OwnedFd; 1]>::try_from(netns) else {
                return Err(NetError::InvalidArgument {
                    reason: "an attach carries one descriptor, the network namespace".into(),
                });
            };
            let id = &attachment.container;
            refuse_addresses(&attachment)?;
            // (Its resolv.conf is as it was made when the container is
            // attached while it runs: the name server of the overlay is not
            // in it.)
            let ifname = Some(attachment.ifname.clone()).filter(|n| !n.is_empty());
            self.0
                .attach_container(
                    id,
                    &attachment.name,
                    netns,
                    attachment.default_route,
                    ifname,
                )
                .await
                .map_err(net_failed)?;
            if let Some(c) = self.0.get_container(id).await {
                info!(
                    "overlay network finalized for container {id}: ip={}, veth={}",
                    c.overlay_ip, c.veth_host
                );
            }
            Ok(Empty {})
        }

        /// Undo the network of the container.  Idempotent.
        async fn detach(
            &self,
            network: String,
            attachment: Attachment,
            fate: NetnsFate,
        ) -> Result<Empty, NetError> {
            let (_, _) = (network, fate);
            let id = &attachment.container;
            if let Err(e) = self.0.unregister_dns(id).await {
                debug!("Failed to unregister DNS for container {id}: {e}");
            }
            self.0.cleanup_container(id).await.map_err(net_failed)?;
            Ok(Empty {})
        }
    }

    /// The interface as the macro described it (the binary serves the file).
    #[cfg(test)]
    pub(super) fn description() -> String {
        format!("{}", __Network_INTERFACE_0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The definition without its comments and spaces.
    fn bare(text: &str) -> String {
        text.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .flat_map(str::chars)
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    /// A second overlay service waits while the first, or its helper, holds
    /// the lock, and goes on when it is let go (no polling: the wait is seen
    /// and the lock's release wakes it).
    #[test]
    fn a_second_overlay_service_waits_for_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings {
            socket: Some(dir.path().join("run/p2p.sock")),
            ..Settings::default()
        };
        let config = Config::default();
        let first = only_service(&config, &settings).unwrap();
        let reached = velarx_sys::flock::on_wait(&dir.path().join("run/p2p-network.sock.lock"));
        let second = std::thread::spawn(move || only_service(&config, &settings).map(|_| ()));
        reached.recv().unwrap();
        drop(first);
        second.join().unwrap().unwrap();
    }

    /// The helper holds the lock as its standard output: with the service's
    /// file gone, the lock is held until the helper has ended.
    #[test]
    fn the_lock_is_held_until_the_helper_has_ended() {
        use rustix::fs::{flock, FlockOperation};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("run/p2p.sock");
        let settings = Settings {
            socket: Some(socket.clone()),
            ..Settings::default()
        };
        let service = only_service(&Config::default(), &settings).unwrap();
        let overlay = "10.213.0.0/16".parse().unwrap();
        let (_client, mut helper) = crate::overlay_helper::spawn(
            std::path::Path::new("/bin/sh"),
            &["-c", "exec sleep 600", "sh"],
            &overlay,
            &service,
        )
        .unwrap();
        drop(service);
        let probe =
            velarx_base::ipc::lock_beside(&dir.path().join("run/p2p-network.sock")).unwrap();
        let taken = flock(&probe, FlockOperation::NonBlockingLockExclusive);
        assert_eq!(taken, Err(rustix::io::Errno::WOULDBLOCK));
        helper.kill().unwrap();
        helper.wait().unwrap();
        flock(&probe, FlockOperation::NonBlockingLockExclusive).unwrap();
    }

    /// A request for an address or a MAC address is refused, as the overlay
    /// gives its own and says no word for it.
    #[test]
    fn the_overlay_takes_no_address_of_the_engine() {
        let at = |f: fn(&mut Attachment)| {
            let mut a = Attachment {
                container: "c".into(),
                name: "c".into(),
                ifname: String::new(),
                ip: None,
                ip6: None,
                mac: None,
                aliases: Vec::new(),
                ports: Vec::new(),
                default_route: false,
            };
            f(&mut a);
            a
        };
        assert!(refuse_addresses(&at(|_| {})).is_ok());
        assert!(refuse_addresses(&at(|a| a.ip = Some("10.77.0.2".parse().unwrap()))).is_err());
        assert!(refuse_addresses(&at(|a| a.ip6 = Some("fd00::2".parse().unwrap()))).is_err());
        assert!(refuse_addresses(&at(
            |a| a.mac = Some(velarx_wire::addr::Mac([2, 0, 0, 0, 0, 1]))
        ))
        .is_err());
    }

    /// The calls the overlay serves are those of the definition the types
    /// of velarx-netkernel make (`interfaces/org.velarx.Network.varlink`),
    /// which it sends for `GetInterfaceDescription`.
    #[test]
    fn the_overlay_serves_the_interface_of_the_drivers() {
        assert_eq!(
            bare(&description("org.velarx.Network")),
            bare(&network::description())
        );
    }
}
