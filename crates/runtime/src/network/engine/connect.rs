// SPDX-License-Identifier: Apache-2.0
//! `network connect`, `network disconnect` and the firewall reload of a
//! running container.

use super::plan::{
    check_remote_ip, check_remote_ip6, check_static_ip, check_static_ip6, free_ifname,
    remote_attach_error, remote_choice, remote_subnet, remote_subnet6,
};
use super::*;
use velarx_db::NetworkRecord;

/// What `network connect` asks: the container, and the addresses it wants
/// on the network (parsed once, where the words are:
/// [`ConnectRequest::parse`]).
#[derive(Clone, Copy)]
pub struct ConnectRequest<'a> {
    pub container_id: &'a str,
    pub container_name: &'a str,
    pub ip: Option<Ipv4Addr>,
    pub ip6: Option<Ipv6Addr>,
    pub mac: Option<[u8; 6]>,
    /// Further names of the container on the network
    pub aliases: &'a [String],
}

impl<'a> ConnectRequest<'a> {
    /// The request of the words of the command (an empty word: none given).
    pub fn parse(
        container: (&'a str, &'a str),
        ip: Option<&str>,
        ip6: Option<&str>,
        mac: Option<&str>,
        aliases: &'a [String],
    ) -> NetworkResult<Self> {
        let invalid = |what: &str, w: &str| {
            NetworkError::InvalidConfig(format!("invalid {what} address `{w}`"))
        };
        Ok(Self {
            container_id: container.0,
            container_name: container.1,
            ip: ip
                .filter(|w| !w.is_empty())
                .map(|w| w.parse().map_err(|_| invalid("IPv4", w)))
                .transpose()?,
            ip6: ip6
                .filter(|w| !w.is_empty())
                .map(|w| w.parse().map_err(|_| invalid("IPv6", w)))
                .transpose()?,
            mac: mac
                .filter(|w| !w.is_empty())
                .map(|w| {
                    addr::parse_mac(w).ok_or_else(|| {
                        NetworkError::InvalidConfig(format!("address {w}: invalid MAC address"))
                    })
                })
                .transpose()?,
            aliases,
        })
    }
}

impl ContainerNetworks {
    /// Connect the container of `request` to the network NAME: its address,
    /// and the interface when it runs (its namespace is pinned).
    pub async fn connect(
        &self,
        name: &str,
        request: &ConnectRequest<'_>,
    ) -> NetworkResult<Ipv4Addr> {
        let ConnectRequest {
            container_id: id,
            container_name,
            ip,
            ip6,
            mac,
            aliases,
        } = *request;
        Self::check_id(id)?;
        if let Some((r, row)) = self.remote_network(name).await? {
            self.connect_remote(id, request, r, &row).await?;
            return Ok(Ipv4Addr::UNSPECIFIED);
        }
        let n = self.lookup(name).await?;
        let mut spec = self.spec(id).await?.unwrap_or_default();
        if !matches!(
            spec.mode,
            Some(NetworkDriver::Bridge) | Some(NetworkDriver::None)
        ) {
            return Err(NetworkError::InvalidConfig(format!(
                "the container `{container_name}` does not use bridge networks"
            )));
        }
        self.bridge_opts()?;
        let running = self.live_netns(id).await.is_some();
        if running && !self.drivers.network(n.net_def()).words()?.live {
            return Err(NetworkError::InvalidConfig(format!(
                "the network `{}` cannot connect a container that runs",
                n.name
            )));
        }
        if running && spec.shareable {
            return Err(NetworkError::InvalidConfig(format!(
                "the container `{container_name}` has a shareable network namespace, stop it first"
            )));
        }
        let rows = self.db.net_attachments_of_container(id).await?;
        if let Some(r) = rows.iter().find(|r| r.network_id == n.id) {
            // As podman: nothing to do for a container that does not run,
            // refused for one that runs.
            return match running {
                false => Ok(r.ip.unwrap_or(Ipv4Addr::UNSPECIFIED)),
                true => Err(NetworkError::AlreadyConnected),
            };
        }
        if running && spec.mode != Some(NetworkDriver::Bridge) {
            return Err(NetworkError::InvalidConfig(format!(
                "the container `{container_name}` runs without bridge networks, stop it first"
            )));
        }
        let idx = rows.iter().map(|r| r.idx + 1).max().unwrap_or(0);
        // (`eth<idx>`, else the first `ethN` the other networks do not have)
        let taken: Vec<String> = rows
            .iter()
            .map(|r| spec.ifname(&r.network_id, r.idx))
            // (the names the drivers on a socket gave: the engine chose them)
            .chain(spec.remote.iter().filter_map(|r| r.options.ifname.clone()))
            .collect();
        let mut ifname = format!("eth{idx}");
        if taken.contains(&ifname) {
            ifname = free_ifname(taken.iter().map(String::as_str));
        }
        if let Some(ip) = ip {
            check_static_ip(&n, ip)?;
        }
        if let Some(ip) = ip6 {
            check_static_ip6(&n, ip)?;
        }
        let mac = mac.map(|m| addr::format_mac(&m));
        let mut all = Vec::new();
        if !container_name.is_empty() {
            all.push(container_name.to_string());
        }
        all.extend(aliases.iter().filter(|a| !a.is_empty()).cloned());
        // (its short id is a name on this network too, as at its creation:
        // podman's getExtraNetworkAliases)
        let short: String = id.chars().take(12).collect();
        if !all.contains(&short) {
            all.push(short);
        }
        let got = self
            .db
            .net_attach(id, &n.id, idx, &all, choice(&n, ip, ip6))
            .await
            .map_err(|e| match e {
                velarx_types::DbError::AlreadyExists(m) => {
                    NetworkError::InvalidConfig(format!("network `{}`: {m}", n.name))
                }
                // (removed since the container resolved it)
                velarx_types::DbError::NotFound(_) => NetworkError::NotFound(n.name.clone()),
                e => e.into(),
            })?;
        let stored = spec.clone();
        let mut changed = mac.map(|m| spec.macs.insert(n.id.clone(), m)).is_some();
        if ifname != format!("eth{idx}") {
            changed = true;
            spec.ifnames.insert(n.id.clone(), ifname);
        }
        if spec.mode == Some(NetworkDriver::None) {
            changed = true;
            spec.mode = Some(NetworkDriver::Bridge);
            if spec.name.is_empty() {
                spec.name = container_name.to_string();
            }
        }
        if changed {
            let s = serde_json::to_string(&spec)
                .map_err(|e| NetworkError::InvalidConfig(e.to_string()))?;
            self.db.net_set_container_spec(id, &s).await?;
        }
        if running {
            if let Err(e) = self.hot_plug(id, &n.id, true).await {
                // (what was set up of the interface goes too)
                let _ = self.hot_plug(id, &n.id, false).await;
                let _ = self.db.net_detach(id, &n.id).await;
                if changed {
                    if let Ok(s) = serde_json::to_string(&stored) {
                        let _ = self.db.net_set_container_spec(id, &s).await;
                    }
                }
                return Err(e);
            }
        }
        Ok(got.0)
    }

    /// Disconnect the container ID from the network NAME; with FORCE the
    /// attachment goes even if the interface cannot be removed.
    pub async fn disconnect(
        &self,
        id: &str,
        name: &str,
        force: bool,
        container_name: &str,
    ) -> NetworkResult<()> {
        Self::check_id(id)?;
        if let Some((r, row)) = self.remote_network(name).await? {
            return self.disconnect_remote(id, container_name, r, &row).await;
        }
        let n = self.lookup(name).await?;
        let spec = self.spec(id).await?.unwrap_or_default();
        let live = self.live_netns(id).await;
        // (the networks of drivers on a socket are the drivers' own)
        let container_name = match container_name {
            "" => id,
            name => name,
        };
        let mut rows = self.db.net_attachments_of_container(id).await?;
        rows.retain(|r| r.remote.is_none());
        let attached = rows.iter().any(|r| r.network_id == n.id);
        if !attached {
            return Err(NetworkError::Missing(format!(
                "the container `{container_name}` is not connected to `{}`",
                n.name
            )));
        }
        if live.is_some() && spec.mode == Some(NetworkDriver::Bridge) {
            // The published ports go to the address of the first network:
            // they would point to an address given back to the network.
            if !spec.ports.is_empty() && rows.first().is_some_and(|r| r.network_id == n.id) {
                return Err(NetworkError::InvalidConfig(format!(
                    "the container `{container_name}` publishes its ports on `{}`, stop it first",
                    n.name
                )));
            }
            if spec.shareable {
                return Err(NetworkError::InvalidConfig(format!(
                    "the container `{container_name}` has a shareable network namespace, stop it first"
                )));
            }
            if let Err(e) = self.hot_plug(id, &n.id, false).await {
                if !force {
                    return Err(e);
                }
            }
        }
        self.db.net_detach(id, &n.id).await?;
        let mut spec = spec;
        let last = rows.len() == 1 && spec.mode == Some(NetworkDriver::Bridge);
        if last {
            // (nothing to set up at the next start: the loopback only)
            spec.mode = Some(NetworkDriver::None);
        }
        let named = spec.macs.remove(&n.id).is_some() | spec.ifnames.remove(&n.id).is_some();
        if named || last {
            let s = serde_json::to_string(&spec)
                .map_err(|e| NetworkError::InvalidConfig(e.to_string()))?;
            self.db.net_set_container_spec(id, &s).await?;
        }
        Ok(())
    }

    /// Apply the firewall rules of the bridge networks of the running
    /// container ID again.  False: it has no bridge network to do it for.
    pub async fn reload(&self, id: &str) -> NetworkResult<bool> {
        Self::check_id(id)?;
        let spec = self.spec(id).await?.unwrap_or_default();
        if spec.mode != Some(NetworkDriver::Bridge) || self.live_netns(id).await.is_none() {
            return Ok(false);
        }
        let on = self.networks_of(id, &spec, None).await?;
        if on.is_empty() {
            return Ok(false);
        }
        let opts = self.drivers.bridge.clone();
        tokio::task::spawn_blocking(move || {
            // (the bridges have a host side: rules a reload takes away)
            on.iter()
                .filter(|n| n.net.macvlan.is_none())
                .try_for_each(|n| Bridge::new(opts.clone(), n.net.clone()).reload(&n.at))
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))??;
        Ok(true)
    }

    /// Set up or tear down one network of a running container.
    async fn hot_plug(&self, id: &str, network_id: &str, up: bool) -> NetworkResult<()> {
        let spec = self.spec(id).await?.unwrap_or_default();
        let on = self.networks_of(id, &spec, Some(network_id)).await?;
        if on.is_empty() {
            return Ok(());
        }
        let Some(ns) = self.live_netns(id).await else {
            return Err(NetworkError::InvalidConfig(format!(
                "the container {id} is not running"
            )));
        };
        let all = self.drivers()?.on(&on);
        tokio::task::spawn_blocking(move || match up {
            true => attach_all(&ns.path(), &all),
            false => detach_all(Some(&ns.path()), &all, NetnsFate::Stays),
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// Store SPEC as the setup of the container ID.
    pub(super) async fn store_spec(&self, id: &str, spec: &NetSpec) -> NetworkResult<()> {
        let s =
            serde_json::to_string(spec).map_err(|e| NetworkError::InvalidConfig(e.to_string()))?;
        Ok(self.db.net_set_container_spec(id, &s).await?)
    }

    /// The driver of R, a network of a driver that is a process of its own,
    /// attaches and detaches the containers that were created (the word
    /// `live`): `network connect` and `disconnect` are refused else.
    async fn need_live(&self, r: &RemoteNet) -> NetworkResult<()> {
        if self.remote_words_of(r).await?.live {
            return Ok(());
        }
        Err(NetworkError::InvalidConfig(format!(
            "the driver `{}` of the network `{}` prepares the interface of a container when \
             the container is created: name the network in `--network` at `create` or `run` \
             (`network connect` and `network disconnect` need a driver with the word `live`)",
            r.driver, r.network
        )))
    }

    /// `connect` to R, a network of a driver that is a process of its own:
    /// a container that runs is attached now, one that does not when it
    /// starts.
    async fn connect_remote(
        &self,
        id: &str,
        request: &ConnectRequest<'_>,
        mut r: RemoteNet,
        row: &NetworkRecord,
    ) -> NetworkResult<()> {
        self.need_live(&r).await?;
        let container_name = request.container_name;
        r.options = RemoteOptions {
            aliases: std::iter::once(container_name)
                .chain(request.aliases.iter().map(String::as_str))
                .filter(|a| !a.is_empty())
                .map(String::from)
                .collect(),
            ip: request.ip,
            ip6: request.ip6,
            mac: request.mac.map(addr::Mac),
            ifname: None,
        };
        let mut spec = self.spec(id).await?.unwrap_or_default();
        let live = self.live_netns(id).await;
        if spec.remote.iter().any(|o| o.is(&r)) {
            return match live {
                None => Ok(()),
                Some(_) => Err(NetworkError::AlreadyConnected),
            };
        }
        let stored = spec.clone();
        if spec.name.is_empty() {
            spec.name = container_name.to_string();
        }
        // (the engine gives the address when the network has a subnet)
        let given = remote_subnet(row)?;
        let given6 = remote_subnet6(row)?;
        if let Some(given) = given {
            if let Some(ip) = r.options.ip {
                check_remote_ip(row, given, ip)?;
            }
            if let Some(ip) = r.options.ip6 {
                check_remote_ip6(row, given6, ip)?;
            }
            let idx = self
                .db
                .net_attachments_of_container(id)
                .await?
                .iter()
                .map(|a| a.idx + 1)
                .max()
                .unwrap_or(0);
            let (ip, ip6) = self
                .db
                .net_attach_by(
                    id,
                    &row.id,
                    idx,
                    &r.options.aliases,
                    remote_choice(given, given6, r.options.ip, r.options.ip6),
                    Some(&r.driver),
                )
                .await
                .map_err(|e| remote_attach_error(&row.name, e))?;
            r.options.ip = Some(ip);
            r.options.ip6 = ip6;
        }
        let own_row = given.is_some().then_some(row.id.as_str());
        // (a container that runs: the engine names the interface, as it
        // knows the names of the others; the driver uses it or fails)
        if let Some(ns) = &live {
            match self.live_ifname(id, &spec, ns).await {
                Ok(name) => r.options.ifname = Some(name),
                Err(e) => {
                    self.undo_remote(id, own_row, &stored).await?;
                    return Err(e);
                }
            }
        }
        spec.remote.push(r);
        if let Err(e) = self.store_spec(id, &spec).await {
            self.undo_remote(id, own_row, &stored).await?;
            return Err(e);
        }
        let Some(ns) = live else {
            return Ok(());
        };
        let attached = self.attach_last_remote(id, &spec, ns).await;
        if attached.is_err() {
            self.undo_remote(id, own_row, &stored).await?;
        }
        attached
    }

    /// Attach the container ID, which runs in NS, to the last of the
    /// networks of drivers on a socket of its setup SPEC.
    async fn attach_last_remote(&self, id: &str, spec: &NetSpec, ns: Netns) -> NetworkResult<()> {
        let Some((driver, at)) = self.remote(id, spec)?.pop() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || driver.attach(&ns.path(), &at))
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// The first `ethN` the container ID, which runs in NS, has not: not
    /// the interfaces it has, not the names its setup SPEC gave.
    async fn live_ifname(&self, id: &str, spec: &NetSpec, ns: &Netns) -> NetworkResult<String> {
        let rows = self.db.net_attachments_of_container(id).await?;
        let held = ns.duplicate().map_err(NetworkError::Io)?;
        let there = tokio::task::spawn_blocking(move || {
            bridge::in_netns(std::os::fd::AsFd::as_fd(&held), || {
                Ok(velarx_netkernel::netlink::Netlink::open()?
                    .links()?
                    .into_iter()
                    .map(|l| l.name)
                    .collect::<Vec<_>>())
            })
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))?
        .map_err(NetworkError::Io)?;
        Ok(free_remote_ifname(spec, &rows, &there))
    }

    /// Put back the setup STORED of the container ID, and give back its
    /// address on the network ROW (when the engine gave one).
    async fn undo_remote(
        &self,
        id: &str,
        row: Option<&str>,
        stored: &NetSpec,
    ) -> NetworkResult<()> {
        if let Some(row) = row {
            self.db.net_detach(id, row).await?;
        }
        self.store_spec(id, stored).await
    }

    /// `disconnect` from R, a network of a driver that is a process of its
    /// own.
    async fn disconnect_remote(
        &self,
        id: &str,
        container_name: &str,
        r: RemoteNet,
        row: &NetworkRecord,
    ) -> NetworkResult<()> {
        self.need_live(&r).await?;
        let mut spec = self.spec(id).await?.unwrap_or_default();
        let mut all = self.remote(id, &spec)?;
        let Some(at) = spec.remote.iter().position(|o| o.is(&r)) else {
            return Err(NetworkError::Missing(format!(
                "the container `{container_name}` is not connected to `{}`",
                r.network
            )));
        };
        if let Some(ns) = self.live_netns(id).await {
            let (driver, attachment) = all.swap_remove(at);
            tokio::task::spawn_blocking(move || {
                detach(&driver, Some(&ns.path()), &attachment, NetnsFate::Stays)
            })
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))??;
        }
        spec.remote.remove(at);
        self.store_spec(id, &spec).await?;
        // (the address the engine gave goes back to the network)
        self.db.net_detach(id, &row.id).await?;
        Ok(())
    }
}

/// The first `ethN` that is none of the names of the engine's networks ROWS
/// of a container (its setup SPEC has those it asked for), of the drivers'
/// that the engine named, and THERE (the interfaces the namespace has).
pub(super) fn free_remote_ifname(
    spec: &NetSpec,
    rows: &[velarx_db::network_ext::AttachmentRow],
    there: &[String],
) -> String {
    let taken: Vec<String> = rows
        .iter()
        .map(|r| spec.ifname(&r.network_id, r.idx))
        .chain(spec.remote.iter().filter_map(|r| r.options.ifname.clone()))
        .chain(there.iter().cloned())
        .collect();
    free_ifname(taken.iter().map(String::as_str))
}
