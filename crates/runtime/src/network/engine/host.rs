// SPDX-License-Identifier: Apache-2.0
//! The networks as the host sees them: the checks of a network create, the
//! removal of a network and the change of its DNS servers.

use super::*;
use velarx_db::NetworkRecord;

/// An overlap of a subnet is a refusal of it; any other error is the
/// failure of the check.
fn overlap_error(e: std::io::Error) -> NetworkError {
    if e.kind() == std::io::ErrorKind::AddrInUse {
        NetworkError::InvalidConfig(e.to_string())
    } else {
        NetworkError::Netlink(e.to_string())
    }
}

impl ContainerNetworks {
    /// Run `check` on a netlink socket where the bridges are: the rootless
    /// network namespace if one lives (kept from a release until `check` is
    /// done; it holds the routes of the host that pasta copied), else the
    /// namespace of the host, where podman checks too.  A check makes no
    /// rootless namespace: no container would be there to release it.
    async fn check_where_bridges(
        &self,
        check: impl FnOnce(&mut velarx_netkernel::netlink::Netlink) -> NetworkResult<()>
            + Send
            + 'static,
    ) -> NetworkResult<()> {
        let rootless = self.drivers.bridge.rootless.clone();
        tokio::task::spawn_blocking(move || -> NetworkResult<()> {
            let check = move || check(&mut velarx_netkernel::netlink::Netlink::open()?);
            let Some(r) = rootless else {
                return check();
            };
            // (kept from a release until the check is done)
            let _keep = velarx_netkernel::rootless_netns::keep(&r.run)?;
            match r.path()? {
                None => check(),
                Some(p) => {
                    let ns = std::fs::File::open(&p)?;
                    bridge::in_netns(std::os::fd::AsFd::as_fd(&ns), move || Ok(check()))?
                }
            }
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// Refuse a bridge name that is already a link and a subnet that
    /// overlaps an address or a route, where the bridges live.
    pub async fn check_host(&self, bridge: Option<&str>, subnet: &Subnet) -> NetworkResult<()> {
        let (bridge, subnet) = (bridge.map(String::from), *subnet);
        self.check_where_bridges(move |nl| {
            if let Some(bridge) = bridge.filter(|b| nl.link(b).ok().flatten().is_some()) {
                return Err(NetworkError::AlreadyExists(format!(
                    "the interface `{bridge}` exists on the host"
                )));
            }
            bridge::check_subnet_free(nl, &subnet, 0).map_err(overlap_error)
        })
        .await
    }

    /// Whether the interface NAME exists in the namespace of the host.
    pub async fn interface_exists(&self, name: &str) -> NetworkResult<bool> {
        let name = name.to_string();
        tokio::task::spawn_blocking(move || -> NetworkResult<bool> {
            let nl = velarx_netkernel::netlink::Netlink::open()?;
            Ok(nl.link_index(&name)? != 0)
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// The interface of the default route of the host, the parent of a
    /// macvlan network that names none.
    pub async fn default_route_interface(&self) -> NetworkResult<String> {
        tokio::task::spawn_blocking(|| -> NetworkResult<String> {
            let mut nl = velarx_netkernel::netlink::Netlink::open()?;
            let idx = nl.default_route_link()?;
            nl.links()?
                .into_iter()
                .find(|l| idx != 0 && l.index == idx)
                .map(|l| l.name)
                .ok_or_else(|| {
                    NetworkError::InvalidConfig(
                        "no default route: a macvlan network needs a parent interface".into(),
                    )
                })
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// Refuse an IPv6 subnet that a route of the host (or of the rootless
    /// network namespace) overlaps.
    pub async fn check_host6(&self, subnet: &Subnet6) -> NetworkResult<()> {
        let subnet = *subnet;
        self.check_where_bridges(move |nl| {
            bridge::check_subnet6_free(nl, &subnet, 0).map_err(overlap_error)
        })
        .await
    }

    /// The network N goes: its pooled namespaces, its bridge, rules, DNS
    /// records and attachments.
    pub async fn network_removed(&self, n: &NetworkDef) -> NetworkResult<()> {
        let def = n.net_def();
        // (a macvlan network leaves nothing on the host)
        let bridge = n.macvlan.is_none();
        self.network_gone(&n.id, &n.name, move |opts| match bridge {
            true => Bridge::new(opts, def).forget(),
            false => Ok(()),
        })
        .await
    }

    /// The network ID (NAME), whose record could not be read, goes: what its
    /// bridge (the one with its owner mark) was set up with is read from
    /// the bridge.
    pub async fn network_removed_by_mark(&self, id: &str, name: &str) -> NetworkResult<()> {
        let mark = id.to_string();
        self.network_gone(id, name, move |opts| Bridge::forget_by_id(&opts, &mark))
            .await
    }

    /// The network ID (NAME) goes: its pooled namespaces, what REMOVE takes
    /// down where the bridges are, its attachments.
    async fn network_gone(
        &self,
        id: &str,
        name: &str,
        remove: impl FnOnce(BridgeOptions) -> NetworkResult<()> + Send + 'static,
    ) -> NetworkResult<()> {
        self.pool_drain(Some(id)).await?;
        let opts = self.drivers.bridge.clone();
        let removed = tokio::task::spawn_blocking(move || remove(opts))
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?
            .map_err(|e| NetworkError::Netlink(format!("remove the network {name}: {e}")));
        self.db.net_forget_network(id).await?;
        removed
    }

    /// The network N, one a driver on a socket attaches and whose addresses
    /// the engine gave, was removed by force: the containers on it are
    /// detached from it (the driver is told for those that run), its row is
    /// gone from their setup, and its attachments with it.
    pub async fn remote_network_removed(&self, n: &NetworkRecord) -> NetworkResult<()> {
        for member in self.db.net_attachments_of_network(&n.id).await? {
            let id = member.owner;
            let Some(mut spec) = self.spec(&id).await? else {
                continue;
            };
            let Some(at) = spec.remote.iter().position(|r| r.network == n.name) else {
                continue;
            };
            // (the driver is told without a namespace too, one whose owner
            // is gone: what it keeps of the attachment goes)
            let ns = self.live_netns(&id).await;
            let (driver, attachment) = self.remote(&id, &spec)?.swap_remove(at);
            let detached = tokio::task::spawn_blocking(move || match ns {
                Some(ns) => detach(&driver, Some(&ns.path()), &attachment, NetnsFate::Stays),
                None => detach(&driver, None, &attachment, NetnsFate::Released),
            })
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?;
            // (its setup keeps the network until the driver detached it: the
            // release that comes, or the sweep of what an owner left, tries
            // again)
            if let Err(e) = detached {
                warn!("detach {id} from the removed network {}: {e}", n.name);
                continue;
            }
            spec.remote.remove(at);
            self.store_spec(&id, &spec).await?;
        }
        self.db.net_forget_network(&n.id).await?;
        Ok(())
    }

    /// The DNS servers of N changed: the running containers use them.
    pub async fn network_dns_updated(&self, n: &NetworkDef) -> NetworkResult<()> {
        if !n.dns || !self.bridge_available() {
            return Ok(());
        }
        let opts = self.drivers.bridge.clone();
        let def = n.net_def();
        tokio::task::spawn_blocking(move || Bridge::new(opts, def).update())
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// Tear down the pooled namespaces of the network NETWORK_ID (all of
    /// them when None).
    pub async fn pool_drain(&self, network_id: Option<&str>) -> NetworkResult<()> {
        let net = network_id.map(String::from);
        self.blocking(move |db, d| d.pool_drain(db, net.as_deref()))
            .await?
    }
}
