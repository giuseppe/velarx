// SPDX-License-Identifier: Apache-2.0
//! What a create asks for: the modes and networks of a request checked, the
//! addresses and host ports picked (`plan`), and recorded (`commit`).

use super::*;
use velarx_db::NetworkRecord;
use velarx_net_addr_core::{span_v4, span_v6};

/// A static IPv4 address asked for on N: podman's words for one outside
/// its subnet.
pub(super) fn check_static_ip(n: &NetworkDef, ip: Ipv4Addr) -> NetworkResult<()> {
    if !n.subnet.contains(ip) {
        return Err(NetworkError::InvalidConfig(format!(
            "requested static ip {ip} not in any subnet on network {}",
            n.name
        )));
    }
    if !n.subnet.is_host(ip) || ip == n.gateway {
        return Err(NetworkError::InvalidConfig(format!(
            "the address `{ip}` is not usable in the network `{}`",
            n.name
        )));
    }
    Ok(())
}

/// A static IPv6 address asked for on N, as `check_static_ip`.
pub(super) fn check_static_ip6(n: &NetworkDef, ip: Ipv6Addr) -> NetworkResult<()> {
    let Some(s) = n.subnet6.filter(|s| s.contains(ip)) else {
        return Err(NetworkError::InvalidConfig(format!(
            "requested static ip {ip} not in any subnet on network {}",
            n.name
        )));
    };
    if !s.is_host(ip) || Some(ip) == n.gateway6 {
        return Err(NetworkError::InvalidConfig(format!(
            "the address `{ip}` is not usable in the network `{}`",
            n.name
        )));
    }
    Ok(())
}

/// What a create asks for.
#[derive(Debug, Clone, Default)]
pub struct NetRequest {
    pub name: String,
    pub network_mode: NetworkMode,
    pub networks: Vec<String>,
    pub ports: Vec<PortSpec>,
    pub ip: Option<String>,
    /// `--ip6`.
    pub ip6: Option<String>,
    pub mac: Option<String>,
    /// `--network-alias`: only a bridge network has names.
    pub aliases: Vec<String>,
    /// The other names a container has on a DNS network: its short ID (as
    /// Docker's) and its `--hostname`.
    pub implicit_aliases: Vec<String>,
    pub annotations: HashMap<String, String>,
    /// The annotations of the pod the container is the infra container of,
    /// and the subnets the node gives its pods: for the CNI plugins only
    /// (not annotations of the container).
    pub cni_annotations: BTreeMap<String, String>,
    pub cni_ip_ranges: Vec<String>,
}

/// What `/etc/resolv.conf` and `/etc/hosts` of the container get.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EtcInfo {
    /// The name servers the container is given; those of the host follow
    /// when `keep_host_servers`, or when there is none.
    pub nameservers: Vec<String>,
    pub keep_host_servers: bool,
    pub search: Vec<String>,
    /// The container has an IPv6 address.
    pub ipv6: bool,
    /// host.containers.internal.
    pub host_address: Option<String>,
    /// The address of the container when its network namespace gets it
    /// from the host (pasta).
    pub address: Option<String>,
}

/// The result of `plan`, for `commit`.
#[derive(Debug, Clone)]
pub struct Planned {
    pub spec: NetSpec,
    nets: Vec<NetworkDef>,
    /// What each of `nets` was asked for.
    options: Vec<NetOptions>,
    aliases: Vec<String>,
    pub etc: EtcInfo,
    /// The published ports (indexes of `spec.ports`) whose host port was
    /// picked here, not given: `commit` records them for the container.
    auto_ports: Vec<usize>,
}

impl Planned {
    /// The names the container's interfaces on the networks of the engine
    /// have in it (`eth0`...): what an interface of a driver that is a
    /// process of its own cannot be named.
    pub fn own_ifnames(&self) -> Vec<String> {
        ifnames(&self.options).unwrap_or_default()
    }
}

/// The address a container with pasta has in its network namespace: the
/// one `-a` gives, else the address the host goes out with (which pasta
/// copies).
pub fn pasta_address(options: &[String]) -> Option<IpAddr> {
    let mut given = None;
    let mut it = options.iter();
    while let Some(o) = it.next() {
        if o == "-a" || o == "--address" {
            given = it.next().map(String::as_str);
        } else if let Some(v) = o.strip_prefix("--address=") {
            given = Some(v);
        }
    }
    match given {
        Some(a) => a.parse().ok(),
        None => outbound_address(),
    }
}

/// The annotations that tell the CNI plugins which pod a container is the
/// infra container of (the labels of the pod of the kubelet).
pub const CNI_POD_KEYS: [&str; 3] = [
    "io.kubernetes.pod.name",
    "io.kubernetes.pod.namespace",
    "io.kubernetes.pod.uid",
];

/// `ADDRESS/PREFIX` of an IPv4 or IPv6 network.
pub(super) fn is_cidr(s: &str) -> bool {
    s.split_once('/').is_some_and(
        |(addr, len)| match (addr.parse::<IpAddr>(), len.parse::<u8>()) {
            (Ok(IpAddr::V4(_)), Ok(l)) => l <= 32,
            (Ok(IpAddr::V6(_)), Ok(l)) => l <= 128,
            _ => false,
        },
    )
}

fn is_default_name(n: &str) -> bool {
    matches!(n, "" | "default" | "bridge" | "private")
}

/// `--network` of the default network: nothing, `default`, `bridge` or
/// `private`.
fn is_default_mode(m: &NetworkMode) -> bool {
    matches!(
        m,
        NetworkMode::Unset
            | NetworkMode::Default
            | NetworkMode::Bridge(None)
            | NetworkMode::Private
    )
}

/// What `--network NAME:OPTIONS` asks of one network: `ip=`, `ip6=`, `mac=`,
/// `alias=` (any number of times) and `interface_name=`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetOptions {
    pub ip: Option<Ipv4Addr>,
    pub ip6: Option<Ipv6Addr>,
    pub mac: Option<[u8; 6]>,
    pub aliases: Vec<String>,
    pub ifname: Option<String>,
}

/// Give `slot` its VALUE: once.
fn set_once<T>(slot: &mut Option<T>, key: &str, value: T) -> NetworkResult<()> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(NetworkError::InvalidConfig(format!(
            "the network option `{key}` is given more than once"
        ))),
    }
}

impl NetOptions {
    /// The options of the list `a=b,c=d` of the network `network`.
    pub fn parse(network: &str, list: &str) -> NetworkResult<Self> {
        let bad = |what: &str, v: &str| {
            NetworkError::InvalidConfig(format!("invalid {what} `{v}` of the network `{network}`"))
        };
        let mut o = Self::default();
        for option in list.split(',').filter(|o| !o.is_empty()) {
            let (key, v) = option
                .split_once('=')
                .ok_or_else(|| bad("network option", option))?;
            match key {
                "ip" => set_once(
                    &mut o.ip,
                    key,
                    v.parse().map_err(|_| bad("IPv4 address", v))?,
                )?,
                "ip6" => set_once(
                    &mut o.ip6,
                    key,
                    v.parse().map_err(|_| bad("IPv6 address", v))?,
                )?,
                "mac" => set_once(
                    &mut o.mac,
                    key,
                    addr::parse_mac(v).ok_or_else(|| bad("MAC address", v))?,
                )?,
                "alias" if !v.is_empty() => o.aliases.push(v.to_string()),
                "interface_name" if addr::valid_ifname(v) => {
                    set_once(&mut o.ifname, key, v.to_string())?
                }
                "interface_name" => return Err(bad("interface name", v)),
                _ => return Err(bad("network option", option)),
            }
        }
        Ok(o)
    }
}

/// The first `ethN` that is none of `taken`.
pub(super) fn free_ifname<'a>(taken: impl Iterator<Item = &'a str> + Clone) -> String {
    (0..)
        .map(|i| format!("eth{i}"))
        .find(|n| !taken.clone().any(|t| t == n))
        .expect("an endless list of names")
}

/// The interface names of the networks: the one each asked for, else the
/// first `ethN` that no other network has.  Two networks cannot ask for one
/// name.
pub fn ifnames(options: &[NetOptions]) -> NetworkResult<Vec<String>> {
    let asked: Vec<&str> = options.iter().filter_map(|o| o.ifname.as_deref()).collect();
    for (i, name) in asked.iter().enumerate() {
        if asked[..i].contains(name) {
            return Err(NetworkError::InvalidConfig(format!(
                "the interface name `{name}` is asked for by more than one network"
            )));
        }
    }
    let mut names: Vec<String> = Vec::new();
    for o in options {
        let name = match &o.ifname {
            Some(n) => n.clone(),
            None => free_ifname(
                asked
                    .iter()
                    .copied()
                    .chain(names.iter().map(String::as_str)),
            ),
        };
        names.push(name);
    }
    Ok(names)
}

/// A network by name (the CNI network of `cni:NAME` may be empty) and its
/// options.
pub type NamedNet = (String, NetOptions);

/// The modes of a request: the kind, the networks by name, the options of
/// pasta, and whether nothing but the default was asked for.
pub type Modes = (Option<NetworkDriver>, Vec<NamedNet>, Vec<String>, bool);

/// The networks of a request: the mode and the bridge networks.
pub fn parse_modes(req: &NetRequest) -> NetworkResult<Modes> {
    // `a,b` is a list of networks
    let names: Vec<NetworkMode> = if !req.networks.is_empty() {
        req.networks
            .iter()
            .flat_map(|n| NetworkMode::parse(n).pieces())
            .collect()
    } else {
        req.network_mode.pieces()
    };
    let mut mode = None;
    let mut bridges = Vec::new();
    let mut pasta_options = Vec::new();
    let mut implicit = false;
    for n in &names {
        let m = match n {
            NetworkMode::Unset
            | NetworkMode::Default
            | NetworkMode::Private
            | NetworkMode::Bridge(None) => {
                // `bridge` is asked for (podman's rootless `--network
                // bridge` is the default network too); nothing or
                // `default` is the default mode.
                implicit = *n != NetworkMode::Bridge(None);
                bridges.push((String::new(), NetOptions::default()));
                Some(NetworkDriver::Bridge)
            }
            // the default network, with options
            NetworkMode::Bridge(Some(options)) => {
                bridges.push((String::new(), NetOptions::parse("bridge", options)?));
                Some(NetworkDriver::Bridge)
            }
            NetworkMode::Host => Some(NetworkDriver::Host),
            NetworkMode::Off => Some(NetworkDriver::None),
            NetworkMode::Pasta(options) => {
                pasta_options.extend(
                    options
                        .iter()
                        .flat_map(|o| o.split(','))
                        .filter(|o| !o.is_empty())
                        .map(String::from),
                );
                Some(NetworkDriver::Pasta)
            }
            NetworkMode::Container(_) | NetworkMode::Ns(_) => None,
            NetworkMode::Network(n) if n == "slirp4netns" || n.starts_with("slirp4netns:") => {
                return Err(NetworkError::InvalidConfig(
                    "the network mode slirp4netns is not supported: use pasta (`--network pasta`), \
                     which is what rootless containers get by default"
                        .into(),
                ))
            }
            NetworkMode::Network(n) if n.starts_with("cni:") => {
                let name = &n["cni:".len()..];
                if !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
                {
                    return Err(NetworkError::InvalidConfig(format!(
                        "invalid CNI network name `{name}`"
                    )));
                }
                bridges.push((name.to_string(), NetOptions::default()));
                Some(NetworkDriver::Cni)
            }
            // a network by name and its options (`pod` is no name of one:
            // found as a network)
            n @ (NetworkMode::Network(_) | NetworkMode::Pod) => {
                let text = n.to_string();
                let (name, options) = text.split_once(':').unwrap_or((&text, ""));
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
                {
                    return Err(NetworkError::InvalidConfig(format!(
                        "invalid network mode `{text}`"
                    )));
                }
                bridges.push((name.to_string(), NetOptions::parse(name, options)?));
                Some(NetworkDriver::Bridge)
            }
        };
        mode = Some(match (mode, m) {
            (None, m) => m,
            (Some(a), b) if a == b => a,
            (Some(a), None) | (Some(None), a) => a,
            (Some(a), b) => {
                let word = |m: Option<NetworkDriver>| m.map_or("", NetworkDriver::as_str);
                return Err(NetworkError::InvalidConfig(format!(
                    "the network modes {} and {} cannot be combined",
                    word(a),
                    word(b)
                )));
            }
        });
    }
    let mode = mode.flatten();
    Ok((
        mode,
        bridges,
        pasta_options,
        implicit && names.iter().all(is_default_mode),
    ))
}

/// The addresses the IPAM may give.
pub(in crate::network) fn choice(
    n: &NetworkDef,
    requested: Option<Ipv4Addr>,
    requested6: Option<Ipv6Addr>,
) -> IpChoice {
    let (lo, hi) = n
        .ip_range
        .map_or((0, u32::MAX), |(a, b)| (u32::from(a), u32::from(b)));
    let (first, last) = span_v4(
        n.subnet.network().into(),
        n.subnet.prefix,
        lo.into(),
        hi.into(),
    );
    IpChoice {
        registered: !n.builtin,
        requested,
        first: Ipv4Addr::from(first as u32),
        last: Ipv4Addr::from(last as u32),
        excluded: vec![n.gateway],
        v6: match (n.subnet6, n.gateway6) {
            (Some(s), Some(gw)) => {
                let (first, last) = span_v6(s.network(), s.prefix);
                Some(Ip6Choice {
                    requested: requested6,
                    first: Ipv6Addr::from(first),
                    last: Ipv6Addr::from(last),
                    excluded: vec![gw],
                })
            }
            _ => None,
        },
    }
}

/// The subnet and the gateway of a network of a driver that is a process of
/// its own, when the engine gives the addresses (the network has a subnet);
/// None: the driver does.
pub(super) fn remote_subnet(row: &NetworkRecord) -> NetworkResult<Option<(Subnet, Ipv4Addr)>> {
    let Some(s) = row.subnet.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let unreadable = || {
        NetworkError::InvalidConfig(format!(
            "invalid subnet or gateway of the network `{}`",
            row.name
        ))
    };
    let subnet = Subnet::parse(s).ok_or_else(unreadable)?;
    let gateway = match row.gateway.as_deref().filter(|g| !g.is_empty()) {
        Some(g) => g.parse().map_err(|_| unreadable())?,
        None => subnet.first_host(),
    };
    Ok(Some((subnet, gateway)))
}

/// The IPv6 subnet and gateway of a network of a driver that is a process of
/// its own, when the engine gives its addresses too (a dual-stack network).
pub(super) fn remote_subnet6(row: &NetworkRecord) -> NetworkResult<Option<(Subnet6, Ipv6Addr)>> {
    let Some(s) = row.subnet6.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let unreadable = || {
        NetworkError::InvalidConfig(format!(
            "invalid IPv6 subnet or gateway of the network `{}`",
            row.name
        ))
    };
    let subnet = Subnet6::parse(s).ok_or_else(unreadable)?;
    let gateway = match row.gateway6.as_deref().filter(|g| !g.is_empty()) {
        Some(g) => g.parse().map_err(|_| unreadable())?,
        None => subnet.first_host(),
    };
    Ok(Some((subnet, gateway)))
}

/// A static IPv6 address asked for on a network whose IPv6 subnet and
/// gateway are GIVEN (none: the network has no IPv6 subnet), as
/// [`check_static_ip6`].
pub(super) fn check_remote_ip6(
    row: &NetworkRecord,
    given: Option<(Subnet6, Ipv6Addr)>,
    ip: Ipv6Addr,
) -> NetworkResult<()> {
    let Some((subnet, gateway)) = given else {
        return Err(NetworkError::InvalidConfig(format!(
            "the network `{}` has no IPv6 subnet",
            row.name
        )));
    };
    if !subnet.contains(ip) {
        return Err(NetworkError::InvalidConfig(format!(
            "requested static ip {ip} not in any subnet on network {}",
            row.name
        )));
    }
    if !subnet.is_host(ip) || ip == gateway {
        return Err(NetworkError::InvalidConfig(format!(
            "the address `{ip}` is not usable in the network `{}`",
            row.name
        )));
    }
    Ok(())
}

/// A static address asked for on a network whose subnet and gateway are
/// SUBNET: as [`check_static_ip`].
pub(super) fn check_remote_ip(
    row: &NetworkRecord,
    (subnet, gateway): (Subnet, Ipv4Addr),
    ip: Ipv4Addr,
) -> NetworkResult<()> {
    if !subnet.contains(ip) {
        return Err(NetworkError::InvalidConfig(format!(
            "requested static ip {ip} not in any subnet on network {}",
            row.name
        )));
    }
    if !subnet.is_host(ip) || ip == gateway {
        return Err(NetworkError::InvalidConfig(format!(
            "the address `{ip}` is not usable in the network `{}`",
            row.name
        )));
    }
    Ok(())
}

/// The addresses the IPAM may give on a network of a driver that is a
/// process of its own: the whole subnet but the gateway.
pub(super) fn remote_choice(
    (subnet, gateway): (Subnet, Ipv4Addr),
    v6: Option<(Subnet6, Ipv6Addr)>,
    requested: Option<Ipv4Addr>,
    requested6: Option<Ipv6Addr>,
) -> IpChoice {
    let (first, last) = span_v4(
        subnet.network().into(),
        subnet.prefix,
        0u32.into(),
        u32::MAX.into(),
    );
    IpChoice {
        registered: true,
        requested,
        first: Ipv4Addr::from(first as u32),
        last: Ipv4Addr::from(last as u32),
        excluded: vec![gateway],
        v6: v6.map(|(subnet, gateway)| {
            let (first, last) = span_v6(subnet.network(), subnet.prefix);
            Ip6Choice {
                requested: requested6,
                first: Ipv6Addr::from(first),
                last: Ipv6Addr::from(last),
                excluded: vec![gateway],
            }
        }),
    }
}

/// The refusal of an IPAM of a network of a driver on a socket.
pub(super) fn remote_attach_error(network: &str, e: velarx_types::DbError) -> NetworkError {
    match e {
        velarx_types::DbError::AlreadyExists(m) => {
            NetworkError::InvalidConfig(format!("network `{network}`: {m}"))
        }
        // (removed since the container resolved it)
        velarx_types::DbError::NotFound(_) => NetworkError::NotFound(network.to_string()),
        e => e.into(),
    }
}

impl ContainerNetworks {
    /// The network NAME (or id, or id prefix); the default network for
    /// "", "default", "bridge", "podman" and its own name.
    pub async fn lookup(&self, name: &str) -> NetworkResult<NetworkDef> {
        let builtin = NetworkDef::builtin(&self.cfg)?;
        if is_default_name(name) || name == builtin.name || name == builtin.id {
            return Ok(builtin);
        }
        let r = self.row(name).await?;
        NetworkDef::from_record(&r)?.ok_or_else(|| {
            NetworkError::InvalidConfig(format!("`{}` is not a bridge network", r.name))
        })
    }

    /// The row of the network NAME (or id, or id prefix).
    pub(in crate::network) async fn row(
        &self,
        name: &str,
    ) -> NetworkResult<velarx_db::NetworkRecord> {
        match self.db.get_network(name).await {
            Ok(r) => Ok(r),
            Err(velarx_types::DbError::NotFound(_)) => {
                let all = self.db.list_networks().await?;
                let mut m = all
                    .into_iter()
                    .filter(|n| !name.is_empty() && n.id.starts_with(name));
                match (m.next(), m.next()) {
                    (Some(r), None) => Ok(r),
                    _ => Err(NetworkError::NotFound(name.to_string())),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// The network NAME when it is one of a driver that is a process of its
    /// own (no driver of the engine's: `[[network.driver]]`).
    pub(super) async fn remote_network(
        &self,
        name: &str,
    ) -> NetworkResult<Option<(RemoteNet, NetworkRecord)>> {
        let builtin = NetworkDef::builtin(&self.cfg)?;
        if is_default_name(name) || name == builtin.name || name == builtin.id {
            return Ok(None);
        }
        let r = match self.row(name).await {
            Ok(r) => r,
            Err(NetworkError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(NetworkDriver::from_name(&r.driver).is_none().then(|| {
            (
                RemoteNet {
                    network: r.name.clone(),
                    driver: r.driver.clone(),
                    options: RemoteOptions::default(),
                },
                r,
            )
        }))
    }

    /// The words of the driver of the network that is one of a driver that
    /// is a process of its own.
    pub(super) async fn remote_words_of(&self, r: &RemoteNet) -> NetworkResult<Words> {
        self.remote_words(&r.driver, &r.network).await
    }

    /// The words of the driver DRIVER, which attaches the network NETWORK.
    pub async fn remote_words(&self, driver: &str, network: &str) -> NetworkResult<Words> {
        let driver = self.drivers.remote(driver, network)?;
        tokio::task::spawn_blocking(move || driver.words())
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// Check what a create asks for and pick the free host ports.  Nothing
    /// is written.
    pub async fn plan(&self, req: &NetRequest) -> NetworkResult<Planned> {
        let bad = |m: &str| Err(NetworkError::InvalidConfig(m.to_string()));
        let (mut mode, mut bridges, pasta_options, implicit) = parse_modes(req)?;
        // The default when nothing is asked: pasta when rootless (as podman,
        // bridges are asked for), the default bridge as root.
        if implicit && self.rootless {
            mode = Some(NetworkDriver::Pasta);
        }
        let shareable = req
            .annotations
            .get(SHAREABLE_ANNOTATION)
            .map(String::as_str)
            == Some("true");
        let mut ports = req.ports.clone();
        if !ports.is_empty()
            && !matches!(
                mode,
                Some(NetworkDriver::Pasta) | Some(NetworkDriver::Bridge) | Some(NetworkDriver::Cni)
            )
        {
            return bad("port mappings need the pasta, a bridge or a CNI network mode");
        }
        let cni = if mode == Some(NetworkDriver::Cni) {
            bridges.first().map(|b| b.0.clone()).unwrap_or_default()
        } else {
            String::new()
        };
        if mode == Some(NetworkDriver::Cni) {
            if self.rootless {
                return bad("CNI networks need a daemon running as root");
            }
            for r in &req.cni_ip_ranges {
                if !is_cidr(r) {
                    return bad(&format!("invalid pod CIDR `{r}`"));
                }
            }
            let (cfg, name) = (self.drivers.cni.clone(), cni.clone());
            let pod = |k: &str| req.annotations.get(k).cloned().unwrap_or_default();
            let asks = velarx_netkernel::cni::Attachment {
                pod_name: pod("io.kubernetes.pod.name"),
                pod_namespace: pod("io.kubernetes.pod.namespace"),
                pod_uid: pod("io.kubernetes.pod.uid"),
                annotations: req
                    .cni_annotations
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                    .collect(),
                port_mappings: ports
                    .iter()
                    .map(|p| velarx_netkernel::cni::PortMapping {
                        host_port: p.host_port,
                        container_port: p.container_port,
                        protocol: p.proto.as_str().to_string(),
                        host_ip: String::new(),
                    })
                    .collect(),
                ..Default::default()
            };
            tokio::task::spawn_blocking(move || {
                let net = velarx_netkernel::cni::load(
                    &cfg,
                    Some(name.as_str()).filter(|n| !n.is_empty()),
                )?;
                velarx_netkernel::cni::check_requests(&net, &asks)
            })
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?
            .map_err(|e| NetworkError::InvalidConfig(e.to_string()))?;
            if shareable {
                return bad("a shareable network namespace needs bridge networks");
            }
        }
        let mac = match req.mac.as_deref().filter(|m| !m.is_empty()) {
            Some(m) => {
                let mac = addr::parse_mac(m).ok_or_else(|| {
                    NetworkError::InvalidConfig(format!("invalid MAC address `{m}`"))
                })?;
                if !matches!(
                    mode,
                    Some(NetworkDriver::Pasta) | Some(NetworkDriver::Bridge)
                ) {
                    return bad("a MAC address needs the pasta or a bridge network mode");
                }
                Some(addr::format_mac(&mac))
            }
            None => None,
        };
        let ip = match req.ip.as_deref().filter(|i| !i.is_empty()) {
            Some(i) => {
                if mode != Some(NetworkDriver::Bridge) {
                    return bad("a static address needs a bridge network");
                }
                Some(i.parse::<Ipv4Addr>().map_err(|_| {
                    NetworkError::InvalidConfig(format!("invalid IPv4 address `{i}`"))
                })?)
            }
            None => None,
        };
        let ip6 = match req.ip6.as_deref().filter(|i| !i.is_empty()) {
            Some(i) => {
                if mode != Some(NetworkDriver::Bridge) {
                    return bad("a static address needs a bridge network");
                }
                Some(i.parse::<Ipv6Addr>().map_err(|_| {
                    NetworkError::InvalidConfig(format!("invalid IPv6 address `{i}`"))
                })?)
            }
            None => None,
        };
        if mode == Some(NetworkDriver::Bridge) {
            if bridges.len() > 1 && (ip.is_some() || ip6.is_some() || mac.is_some()) {
                return bad(
                    "--ip, --ip6 and --mac-address can only be set for a single network: give \
                     each network its own with `--network NAME:ip=ADDRESS,mac=ADDRESS`",
                );
            }
            // (the addresses of the request are those of the first network)
            if let Some((_, first)) = bridges.first_mut() {
                if let Some(ip) = ip {
                    set_once(&mut first.ip, "ip", ip)?;
                }
                if let Some(ip6) = ip6 {
                    set_once(&mut first.ip6, "ip6", ip6)?;
                }
                if mac.is_some() && first.mac.is_some() {
                    return bad("the network option `mac` is given more than once");
                }
            }
        }
        if shareable {
            if mode != Some(NetworkDriver::Bridge) {
                return bad("a shareable network namespace needs bridge networks");
            }
            if !ports.is_empty() {
                return bad("a shareable network namespace cannot publish ports");
            }
            if bridges
                .iter()
                .any(|(_, o)| o.ip.is_some() || o.ip6.is_some())
            {
                return bad("a shareable network namespace cannot have a static address");
            }
            if mac.is_some() || bridges.iter().any(|(_, o)| o.mac.is_some()) {
                return bad("a shareable network namespace cannot have a static MAC address");
            }
            if bridges.iter().any(|(_, o)| o.ifname.is_some()) {
                return bad("a shareable network namespace cannot name its interfaces");
            }
        }
        if mode == Some(NetworkDriver::Pasta) {
            pasta::check_options(&pasta_options).map_err(NetworkError::InvalidConfig)?;
            pasta::require_pasta()?;
        }
        let mut nets = Vec::new();
        let mut options = Vec::new();
        let mut names = Vec::new();
        let mut remote = Vec::new();
        // (a network of a driver on a socket that has an IPv6 subnet)
        let mut remote_v6 = false;
        if mode == Some(NetworkDriver::Bridge) {
            for (name, o) in bridges {
                if let Some((mut r, row)) = self.remote_network(&name).await? {
                    if remote.iter().any(|o: &RemoteNet| o.is(&r)) {
                        // (the options of one network are given once)
                        if o != NetOptions::default() {
                            return Err(NetworkError::InvalidConfig(format!(
                                "the network `{}` is given more than once",
                                r.network
                            )));
                        }
                        continue;
                    }
                    if let Some(given) = remote_subnet(&row)? {
                        if let Some(ip) = o.ip {
                            check_remote_ip(&row, given, ip)?;
                        }
                        if let Some(ip) = o.ip6 {
                            check_remote_ip6(&row, remote_subnet6(&row)?, ip)?;
                        }
                    }
                    remote_v6 |= remote_subnet6(&row)?.is_some();
                    r.options = RemoteOptions {
                        aliases: o.aliases,
                        ip: o.ip,
                        ip6: o.ip6,
                        mac: o.mac.map(addr::Mac),
                        ifname: o.ifname,
                    };
                    remote.push(r);
                    continue;
                }
                let n = self.lookup(&name).await?;
                if nets.iter().any(|o: &NetworkDef| o.id == n.id) {
                    // (the options of one network are given once)
                    if o != NetOptions::default() {
                        return Err(NetworkError::InvalidConfig(format!(
                            "the network `{}` is given more than once",
                            n.name
                        )));
                    }
                    continue;
                }
                nets.push(n);
                options.push(o);
            }
            // (a container on networks of drivers that are processes of
            // their own alone: the engine makes none)
            if nets.is_empty() {
                mode = None;
            } else {
                self.bridge_opts()?;
            }
            names = ifnames(&options)?;
            for n in &nets {
                let words = self.drivers.network(n.net_def()).words()?;
                if shareable && !words.shareable {
                    return bad(&format!(
                        "a shareable network namespace cannot be on the network `{}`",
                        n.name
                    ));
                }
            }
            for r in remote.iter().filter(|_| shareable) {
                if !self.remote_words_of(r).await?.shareable {
                    return bad(&format!(
                        "a shareable network namespace cannot be on the network `{}`",
                        r.network
                    ));
                }
            }
            // (the ports are published through the first network)
            if !ports.is_empty() {
                let first = match (nets.first(), remote.first()) {
                    (Some(n), _) => Some((&n.name, self.drivers.network(n.net_def()).words()?)),
                    (None, Some(r)) => Some((&r.network, self.remote_words_of(r).await?)),
                    (None, None) => None,
                };
                if let Some((name, _)) = first.filter(|(_, w)| !w.ports) {
                    return bad(&format!(
                        "ports cannot be published on the network `{name}`"
                    ));
                }
            }
            if shareable && nets.iter().any(|n| n.subnet6.is_some()) {
                return bad("a shareable network namespace needs IPv4-only networks");
            }
            for (n, o) in nets.iter().zip(&options) {
                if let Some(ip) = o.ip6 {
                    check_static_ip6(n, ip)?;
                }
                if let Some(ip) = o.ip {
                    check_static_ip(n, ip)?;
                }
            }
        }
        for p in &ports {
            if p.proto == addr::Proto::Sctp {
                return Err(NetworkError::UnsupportedProtocol(
                    p.proto.as_str().to_string(),
                ));
            }
            if mode == Some(NetworkDriver::Bridge)
                && matches!(p.host_ip, Some(IpAddr::V6(_)))
                && !nets.first().is_some_and(|n| n.subnet6.is_some())
            {
                return Err(NetworkError::InvalidConfig(format!(
                    "a port published on an IPv6 address needs an IPv6 network: `{p}`"
                )));
            }
        }
        let auto_ports: Vec<usize> = ports
            .iter()
            .enumerate()
            .filter(|(_, p)| p.host_port == 0)
            .map(|(i, _)| i)
            .collect();
        addr::resolve_free_ports(&mut ports)?;

        let mut aliases = Vec::new();
        if !req.name.is_empty() {
            aliases.push(req.name.clone());
        }
        if !req.aliases.is_empty()
            && matches!(
                mode,
                Some(NetworkDriver::Pasta) | Some(NetworkDriver::Host) | Some(NetworkDriver::None)
            )
        {
            return Err(NetworkError::InvalidConfig(
                "networks and static ip/mac address can only be used with Bridge mode networking"
                    .into(),
            ));
        }
        aliases.extend(req.aliases.iter().filter(|a| !a.is_empty()).cloned());
        if mode == Some(NetworkDriver::Bridge) {
            for a in req.implicit_aliases.iter().filter(|a| !a.is_empty()) {
                if !aliases.contains(a) {
                    aliases.push(a.clone());
                }
            }
        }

        let etc = match mode {
            Some(NetworkDriver::Bridge) => {
                let dns: Vec<String> = nets
                    .iter()
                    .filter(|n| n.dns)
                    .map(|n| n.gateway.to_string())
                    .collect();
                EtcInfo {
                    search: if dns.is_empty() {
                        Vec::new()
                    } else {
                        vec![DNS_SEARCH.to_string()]
                    },
                    keep_host_servers: dns.is_empty(),
                    ipv6: remote_v6 || nets.iter().any(|n| n.subnet6.is_some()),
                    nameservers: match dns.is_empty() {
                        false => dns,
                        // Rootless: the loopback of the host is the forwarder
                        // of pasta from the rootless namespace.
                        true if self.rootless => vec![pasta::PASTA_DNS.to_string()],
                        true => Vec::new(),
                    },
                    host_address: if self.rootless {
                        Some(pasta::PASTA_HOST.to_string())
                    } else {
                        nets.first().map(|n| n.gateway.to_string())
                    },
                    address: None,
                }
            }
            Some(NetworkDriver::Pasta) => {
                let p = pasta::require_pasta()?;
                // (the options of the user: their `--dns-forward` is the
                // name server, their `--map-guest-addr` the host)
                let plan = pasta::plan(&p, &[], None, &pasta_options, false);
                EtcInfo {
                    nameservers: vec![plan.nameserver],
                    keep_host_servers: true,
                    host_address: Some(plan.host_address),
                    address: pasta_address(&pasta_options).map(|a| a.to_string()),
                    ..EtcInfo::default()
                }
            }
            // `container:`, `ns:`, `cni:` and the rest: the host's resolvers.
            _ => EtcInfo {
                keep_host_servers: true,
                ipv6: remote_v6,
                ..EtcInfo::default()
            },
        };
        Ok(Planned {
            spec: NetSpec {
                mode,
                name: req.name.clone(),
                ports: ports.iter().map(|p| p.to_string()).collect(),
                mac,
                macs: nets
                    .iter()
                    .zip(&options)
                    .filter_map(|(n, o)| Some((n.id.clone(), addr::format_mac(&o.mac?))))
                    .collect(),
                ifnames: nets
                    .iter()
                    .zip(names)
                    .enumerate()
                    .filter(|(idx, (_, name))| *name != format!("eth{idx}"))
                    .map(|(_, (n, name))| (n.id.clone(), name))
                    .collect(),
                shareable,
                pasta: PastaOptions {
                    options: pasta_options,
                },
                cni: CniOptions {
                    network: cni,
                    pod: req
                        .annotations
                        .iter()
                        .filter(|(k, _)| CNI_POD_KEYS.contains(&k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    annotations: if mode == Some(NetworkDriver::Cni) {
                        req.cni_annotations.clone()
                    } else {
                        BTreeMap::new()
                    },
                    ip_ranges: if mode == Some(NetworkDriver::Cni) {
                        req.cni_ip_ranges.clone()
                    } else {
                        Vec::new()
                    },
                },
                remote: remote
                    .into_iter()
                    .map(|mut r| {
                        // (the names of the container on every network,
                        // then those of this one)
                        let own = std::mem::take(&mut r.options.aliases);
                        r.options.aliases = aliases.iter().cloned().chain(own).collect();
                        r
                    })
                    .collect(),
            },
            nets,
            options,
            aliases,
            etc,
            auto_ports,
        })
    }

    /// Record the host ports picked for the container, each for one
    /// container: a port another created container has since been given
    /// (the picks of two creates at once can be the same: the socket that
    /// found it is closed) is picked again.
    pub(super) async fn reserve_host_ports(
        &self,
        id: &str,
        spec: &mut NetSpec,
        auto: &[usize],
    ) -> NetworkResult<()> {
        const TRIES: usize = 64;
        let mut ports = spec.port_specs()?;
        for attempt in 1..=TRIES {
            let wanted: Vec<(String, String, u16)> = auto
                .iter()
                .flat_map(|i| {
                    let p = &ports[*i];
                    (0..p.range).map(move |k| {
                        (
                            p.host_ip.map(|a| a.to_string()).unwrap_or_default(),
                            p.proto.as_str().to_string(),
                            p.host_port + k,
                        )
                    })
                })
                .collect();
            match self.db.net_reserve_host_ports(id, &wanted).await {
                Ok(()) => {
                    spec.ports = ports.iter().map(|p| p.to_string()).collect();
                    return Ok(());
                }
                Err(velarx_types::DbError::AlreadyExists(_)) if attempt < TRIES => {
                    let mut again: Vec<PortSpec> = auto
                        .iter()
                        .map(|i| PortSpec {
                            host_port: 0,
                            ..ports[*i].clone()
                        })
                        .collect();
                    addr::resolve_free_ports(&mut again)?;
                    for (i, p) in auto.iter().zip(again) {
                        ports[*i] = p;
                    }
                }
                Err(velarx_types::DbError::AlreadyExists(m)) => {
                    return Err(NetworkError::InvalidConfig(m))
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Record the plan of the container ID: its settings and its addresses.
    /// The addresses on the first network are returned (none without
    /// one), for /etc/hosts.
    pub async fn commit(&self, id: &str, p: &Planned) -> NetworkResult<Vec<IpAddr>> {
        let mut planned = p.spec.clone();
        if !p.auto_ports.is_empty() {
            self.reserve_host_ports(id, &mut planned, &p.auto_ports)
                .await?;
        }
        // (the networks of drivers on a socket whose addresses are the
        // engine's: the setup records what it gave)
        let mut remote_ips = Vec::new();
        // (and those whose driver gives them, which only the setup names)
        let mut on = Vec::new();
        for (i, r) in planned.remote.iter_mut().enumerate() {
            let row = self.row(&r.network).await?;
            let Some(given) = remote_subnet(&row)? else {
                on.push(row.id.clone());
                continue;
            };
            let (ip, ip6) = self
                .db
                .net_attach_by(
                    id,
                    &row.id,
                    (p.nets.len() + i) as u32,
                    &r.options.aliases,
                    remote_choice(given, remote_subnet6(&row)?, r.options.ip, r.options.ip6),
                    Some(&r.driver),
                )
                .await
                .map_err(|e| remote_attach_error(&row.name, e))?;
            r.options.ip = Some(ip);
            r.options.ip6 = ip6;
            remote_ips.push((i, ip, ip6));
        }
        let spec = serde_json::to_string(&planned)
            .map_err(|e| NetworkError::InvalidConfig(e.to_string()))?;
        self.db
            .net_set_container_spec_on(id, &spec, &on)
            .await
            .map_err(|e| match e {
                velarx_types::DbError::NotFound(m) => NetworkError::NotFound(m),
                e => e.into(),
            })?;
        let mut first = Vec::new();
        if p.nets.is_empty() {
            if let Some((_, ip, ip6)) = remote_ips.iter().find(|(i, ..)| *i == 0) {
                first.push(IpAddr::V4(*ip));
                first.extend(ip6.map(IpAddr::V6));
            }
        }
        for (idx, (n, o)) in p.nets.iter().zip(&p.options).enumerate() {
            let mut aliases = p.aliases.clone();
            aliases.extend(o.aliases.iter().cloned());
            let (ip, ip6) = self
                .db
                .net_attach(id, &n.id, idx as u32, &aliases, choice(n, o.ip, o.ip6))
                .await
                .map_err(|e| match e {
                    velarx_types::DbError::AlreadyExists(m) => {
                        NetworkError::InvalidConfig(format!("network `{}`: {m}", n.name))
                    }
                    // (removed since the container resolved it)
                    velarx_types::DbError::NotFound(_) => NetworkError::NotFound(n.name.clone()),
                    e => e.into(),
                })?;
            if idx == 0 {
                first.push(IpAddr::V4(ip));
                first.extend(ip6.map(IpAddr::V6));
            }
        }
        Ok(first)
    }
}
