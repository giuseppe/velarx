// SPDX-License-Identifier: Apache-2.0
//! What the engine tells of the networks of containers: their setups, their
//! interfaces, the CNI status.

use super::plan::{remote_subnet, remote_subnet6};
use super::*;
use velarx_db::network_ext::AttachmentRow;

/// The setup of a container as [`ContainerNetworks::specs`] reads it: the
/// message of the error when the database has one that cannot be read.
pub type SpecRead = Result<NetSpec, String>;

/// An interface of a container, for inspect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interface {
    pub network: String,
    pub network_id: String,
    pub ifname: String,
    pub ip: Option<Ipv4Addr>,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    pub mac: String,
    pub aliases: Vec<String>,
    /// On a dual-stack network: the address, its prefix and the gateway.
    pub ip6: Option<Ipv6Addr>,
    pub prefix6: u8,
    pub gateway6: Option<Ipv6Addr>,
    /// The gateway is no route of the container: an internal network,
    /// and no DNS server on it either (inspect shows no gateway, as
    /// podman).
    pub no_gateway: bool,
    /// The network has a DNS server of the engine's, at the gateway (a
    /// macvlan network, one of a driver on a socket, CNI and pasta have none
    /// of its own)
    pub dns: bool,
}

/// Whether the plugins of a CNI network find it ready, and if not why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CniReady {
    pub ready: bool,
    pub message: String,
}

/// The address the host uses to reach the outside (the source address of
/// its default route); nothing is sent.
pub fn outbound_address() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

/// The interface a CNI result describes: its addresses (the IPv4 and the
/// IPv6 one), their gateways and the hardware address.
pub(super) fn cni_interface(network: &str, result: &serde_json::Value) -> Option<Interface> {
    let ips = velarx_netkernel::cni::result_addresses(result, CNI_IFNAME);
    let v4 = ips.iter().find(|a| a.address.is_ipv4());
    let v6 = ips.iter().find(|a| a.address.is_ipv6());
    let first = v4.or(v6)?;
    Some(Interface {
        network: network.to_string(),
        network_id: network.to_string(),
        ifname: CNI_IFNAME.to_string(),
        ip: match v4.map(|a| a.address) {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        },
        prefix: v4.map_or(0, |a| a.prefix),
        gateway: match v4.and_then(|a| a.gateway) {
            Some(IpAddr::V4(g)) => g,
            _ => Ipv4Addr::UNSPECIFIED,
        },
        mac: velarx_netkernel::cni::result_mac(result, CNI_IFNAME).unwrap_or_default(),
        aliases: Vec::new(),
        ip6: match v6.map(|a| a.address) {
            Some(IpAddr::V6(ip)) => Some(ip),
            _ => None,
        },
        prefix6: v6.map_or(0, |a| a.prefix),
        gateway6: match v6.and_then(|a| a.gateway) {
            Some(IpAddr::V6(g)) => Some(g),
            _ => None,
        },
        no_gateway: first.gateway.is_none(),
        dns: false,
    })
}

impl ContainerNetworks {
    pub async fn spec(&self, id: &str) -> NetworkResult<Option<NetSpec>> {
        self.db
            .net_container_spec(id)
            .await?
            .map(|s| parse_spec(id, &s))
            .transpose()
    }

    /// The setup [`Self::spec`] gives of each of `ids` that has one, in one
    /// query; one that cannot be read has the message of the error (the
    /// others are not refused for it).
    pub async fn specs(&self, ids: &[String]) -> NetworkResult<HashMap<String, SpecRead>> {
        Ok(self
            .db
            .net_container_specs(ids)
            .await?
            .into_iter()
            .map(|(id, s)| {
                let spec = parse_spec(&id, &s).map_err(|e| match e {
                    NetworkError::Unreadable(message) => message,
                    e => e.to_string(),
                });
                (id, spec)
            })
            .collect())
    }

    /// The interfaces of the container on its bridge networks.
    pub async fn interfaces(&self, id: &str) -> NetworkResult<Vec<Interface>> {
        let ids = [id.to_string()];
        let specs = self.specs(&ids).await?;
        if let Some(Err(message)) = specs.get(id) {
            return Err(NetworkError::Unreadable(message.clone()));
        }
        // (a namespace this process holds is looked at, whatever the record
        // says: the container is being started)
        // (the sandbox of a pod is no container: its namespace is looked for)
        let alive: HashSet<String> = match self.db.get_container(id).await {
            Ok(c) if !c.state.is_alive() => HashSet::new(),
            _ => ids.iter().cloned().collect(),
        };
        Ok(self
            .interfaces_of(&ids, &specs, &alive)
            .await?
            .remove(id)
            .unwrap_or_default())
    }

    /// The interfaces of each of `ids` ([`Self::interfaces`]), given the
    /// setups `specs` of them ([`Self::specs`]): the attachments in one
    /// query, each network read once.  A container whose setup cannot be
    /// read has none here (whoever reads the setup finds the error).  Only
    /// the containers of `alive` (the ones whose record says they run) or
    /// that this process holds a namespace for are looked for in their
    /// namespace: a stopped container has none, and the look would cost a
    /// read of the store of the namespaces for each of them.
    pub async fn interfaces_of(
        &self,
        ids: &[String],
        specs: &HashMap<String, SpecRead>,
        alive: &HashSet<String>,
    ) -> NetworkResult<HashMap<String, Vec<Interface>>> {
        let none = NetSpec::default();
        let mut rows = self.db.net_attachments_of_containers(ids).await?;
        let mut networks: HashMap<String, Option<NetworkDef>> = HashMap::new();
        let mut all = HashMap::new();
        for id in ids {
            let spec = match specs.get(id) {
                Some(Ok(spec)) => spec,
                _ => &none,
            };
            let mut out = Vec::new();
            for row in rows.remove(id).unwrap_or_default() {
                if row.remote.is_some() {
                    if let Some(i) = self.remote_interface(&row, spec).await {
                        out.push(i);
                    }
                    continue;
                }
                if !networks.contains_key(&row.network_id) {
                    let n = self.network_by_id(&row.network_id).await.ok();
                    networks.insert(row.network_id.clone(), n);
                }
                let Some(n) = &networks[&row.network_id] else {
                    continue;
                };
                let mac = match (spec.macs.get(&row.network_id), &spec.mac, row.idx, row.ip) {
                    (Some(m), ..) | (None, Some(m), 0, _) => m.clone(),
                    (_, _, _, Some(ip)) => addr::format_mac(&addr::derive_mac(ip)),
                    _ => String::new(),
                };
                out.push(Interface {
                    network: n.name.clone(),
                    network_id: n.id.clone(),
                    ifname: spec.ifname(&row.network_id, row.idx),
                    ip: row.ip,
                    prefix: n.subnet.prefix,
                    gateway: n.gateway,
                    mac,
                    aliases: row.aliases,
                    ip6: row.ip6,
                    prefix6: n.subnet6.map_or(0, |s| s.prefix),
                    gateway6: n.gateway6,
                    no_gateway: n.internal && !n.dns,
                    dns: n.dns,
                });
            }
            if out.is_empty()
                && spec.mode == Some(NetworkDriver::Pasta)
                && (alive.contains(id) || self.held(id).is_some())
            {
                out.extend(self.pasta_interface(id).await);
            }
            if spec.mode == Some(NetworkDriver::Cni) {
                out.extend(self.cni_interfaces(id));
            }
            all.insert(id.clone(), out);
        }
        Ok(all)
    }

    /// The interface of a container on a network of a driver on a socket
    /// whose addresses the engine gives: what it was given.  The driver
    /// names the interface unless the container asked for a name.
    async fn remote_interface(&self, row: &AttachmentRow, spec: &NetSpec) -> Option<Interface> {
        let net = self.db.get_network(&row.network_id).await.ok()?;
        let (subnet, gateway) = remote_subnet(&net).ok().flatten()?;
        let v6 = remote_subnet6(&net).ok().flatten();
        let asked = spec.remote.iter().find(|r| r.network == net.name)?;
        Some(Interface {
            network: net.name,
            network_id: net.id,
            ifname: asked.options.ifname.clone().unwrap_or_default(),
            ip: row.ip,
            prefix: subnet.prefix,
            gateway,
            mac: asked.options.mac.map(|m| m.to_string()).unwrap_or_default(),
            aliases: row.aliases.clone(),
            ip6: row.ip6,
            prefix6: v6.map_or(0, |(s, _)| s.prefix),
            gateway6: v6.map(|(_, g)| g),
            no_gateway: false,
            dns: false,
        })
    }

    /// The interface pasta gave the container: the address and the gateway
    /// of the host it copied into the namespace (or the ones asked with
    /// `pasta:--address`).  None when the namespace is gone or has no
    /// address yet.
    async fn pasta_interface(&self, id: &str) -> Option<Interface> {
        let ns = self.live_netns(id).await?.duplicate().ok()?;
        tokio::task::spawn_blocking(move || {
            bridge::in_netns(std::os::fd::AsFd::as_fd(&ns), || {
                let mut nl = velarx_netkernel::netlink::Netlink::open()?;
                let links = nl.links()?;
                let addresses = nl.addresses()?;
                let gateway = nl.default_gateway()?;
                let Some((link, ip, prefix)) =
                    addresses.into_iter().find_map(|(index, ip, prefix)| {
                        let link = links.iter().find(|l| l.index == index)?;
                        (!ip.is_loopback()).then(|| (link.clone(), ip, prefix))
                    })
                else {
                    return Ok(None);
                };
                // the IPv6 address pasta copied from the host, on the same
                // link (none on a host without IPv6: the IPv4 one stays)
                let ip6 = nl
                    .global_addresses6()
                    .unwrap_or_default()
                    .into_iter()
                    .find(|(index, _, _)| *index == link.index);
                let gateway6 = match ip6 {
                    Some(_) => nl.default_gateway6().ok().flatten(),
                    None => None,
                };
                Ok(Some(Interface {
                    network: "pasta".to_string(),
                    network_id: "pasta".to_string(),
                    ifname: link.name,
                    ip: Some(ip),
                    prefix,
                    gateway: gateway.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    mac: link.mac.map(|m| addr::format_mac(&m)).unwrap_or_default(),
                    aliases: Vec::new(),
                    ip6: ip6.map(|(_, a, _)| a),
                    prefix6: ip6.map_or(0, |(_, _, p)| p),
                    gateway6,
                    no_gateway: gateway.is_none(),
                    dns: false,
                }))
            })
            .ok()
            .flatten()
        })
        .await
        .ok()
        .flatten()
    }

    /// The published ports the monitor of the container holds: those of
    /// bridge networks (pasta binds its own).
    pub async fn held_ports(&self, id: &str) -> NetworkResult<Vec<String>> {
        Ok(match self.spec(id).await? {
            // Rootless, the forwarder holds them.
            // A port on ::1 is the forwarder's (see `setup`).
            Some(s) if s.mode == Some(NetworkDriver::Bridge) && !self.rootless => s
                .ports
                .into_iter()
                .filter(|p| !p.starts_with("[::1]:"))
                .collect(),
            _ => Vec::new(),
        })
    }

    /// The CNI network NAME (`cni:NAME`, `cni:` for the first configuration)
    /// as the plugins say it is: whether the STATUS
    /// verb of its plugins finds it ready (a configuration of an older
    /// version of CNI is ready when it exists).  A network with no
    /// configuration is not found.
    pub async fn cni_status(&self, name: &str) -> NetworkResult<CniReady> {
        if self.rootless {
            return Err(NetworkError::InvalidConfig(
                "CNI networks need a daemon running as root".into(),
            ));
        }
        let (cfg, name) = (self.drivers.cni.clone(), name.to_string());
        tokio::task::spawn_blocking(move || {
            let net = match velarx_netkernel::cni::load(
                &cfg,
                Some(name.as_str()).filter(|n| !n.is_empty()),
            ) {
                Ok(net) => net,
                Err(velarx_netkernel::cni::CniError::NoConfig(m)) => {
                    return Err(NetworkError::NotFound(m))
                }
                Err(e) => return Err(NetworkError::InvalidConfig(e.to_string())),
            };
            let status = velarx_netkernel::cni::status(&cfg, &net);
            Ok(CniReady {
                ready: status.is_ok(),
                message: status.err().map(|e| e.to_string()).unwrap_or_default(),
            })
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// The interface of a container on its CNI network, from the result of
    /// the plugins.
    fn cni_interfaces(&self, id: &str) -> Vec<Interface> {
        let a = velarx_netkernel::cni::Attachment {
            container_id: id.to_string(),
            ifname: CNI_IFNAME.to_string(),
            ..Default::default()
        };
        match velarx_netkernel::cni::cached_result(&self.drivers.cni, &a) {
            Some((net, Some(result))) => cni_interface(&net.name, &result).into_iter().collect(),
            _ => Vec::new(),
        }
    }

    /// The containers on the network: (container id, address).
    pub async fn members(
        &self,
        network_id: &str,
    ) -> NetworkResult<Vec<(String, Option<Ipv4Addr>)>> {
        Ok(self
            .db
            .net_attachments_of_network(network_id)
            .await?
            .into_iter()
            .map(|r| (r.owner, r.ip))
            .collect())
    }
}
