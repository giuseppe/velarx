// SPDX-License-Identifier: Apache-2.0
//! The networks of containers: what a container asks for when it is
//! created (checked, addresses allocated in the database), and the setup
//! and teardown of its network namespace (bridge networks, pasta, CNI, and
//! the networks of drivers that are processes of their own).
//!
//! This is the narrow interface of the container lifecycle:
//!
//! * `plan` and `commit` at create time (`plan` before the root file system
//!   is written: it gives the nameservers and host address of
//!   `/etc/resolv.conf` and `/etc/hosts`; `commit` once the container
//!   record exists), and `prepare_remote` before its spec is made;
//! * `before_create(id)` makes the namespace of a container before the
//!   runtime creates it, `for_monitor` and `monitor_started` around the
//!   start of its monitor, `setup(id, pid)` and `attach_remote` set its
//!   network up once it exists (from the daemon or the daemonless engine),
//!   `teardown(id)` once the container stopped;
//! * `connect`, `disconnect` for `network connect/disconnect`, and
//!   `network_removed` for `network rm/prune`.
//!
//! The namespace is held by descriptors (see `netns`): this engine's while it
//! sets the network up, the monitor's for the life of the container.  A
//! container with the annotation `io.velarx.shareableNetworkNamespace=true`
//! takes a namespace from the pool instead (see `pool`), the only
//! namespaces that are pinned.

mod connect;
mod host;
mod netns;
mod plan;
mod query;
mod setup;
#[cfg(test)]
mod tests;

pub use connect::ConnectRequest;
pub use netns::{BeforeCreate, ForMonitor, Shared};
use plan::choice;
pub use plan::{
    ifnames, parse_modes, pasta_address, EtcInfo, NetOptions, NetRequest, Planned, CNI_POD_KEYS,
};
pub use query::{outbound_address, Interface, SpecRead};

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use tracing::{info, warn};
use velarx_config::BridgeConfig;
use velarx_db::sync::BlockingDb;
use velarx_db::{Database, Ip6Choice, IpChoice};
use velarx_netdetach::def::NetworkDef;
use velarx_netdetach::input::CNI_IFNAME;
use velarx_netdetach::spec::{parse_spec, NetSpec, RemoteNet};
use velarx_netdetach::teardown::{check_id, Detach};
use velarx_netkernel::bridge::{self, Bridge, BridgeOptions, NetnsFate};
use velarx_netkernel::cni::CniOptions;
use velarx_netkernel::driver::{
    attach_all, detach, detach_all, Attached, Attachment, Drivers, NetDriver, OnNetwork, Words,
};
use velarx_netkernel::error::{NetworkError, NetworkResult};
use velarx_netkernel::firewall::Firewall;
use velarx_netkernel::netns::{Netns, Records};
use velarx_netkernel::pasta;
use velarx_netkernel::pasta::PastaOptions;
use velarx_netkernel::remote::{Prepared, Remote};
use velarx_netkernel::rootless_netns::Rootless;
use velarx_proto::workload::NetworkDriver;
use velarx_wire::addr::{self, PortSpec, Subnet, Subnet6};
use velarx_wire::request::NetworkMode;

/// The annotation that lets a container share a pooled network namespace.
pub const SHAREABLE_ANNOTATION: &str = "io.velarx.shareableNetworkNamespace";

/// The search domain of the containers on DNS networks.
pub const DNS_SEARCH: &str = velarx_netkernel::dns::DOMAIN;

/// What `setup` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkStatus {
    pub mode: Option<NetworkDriver>,
    pub interfaces: Vec<Interface>,
    /// `prepare` pinned and configured the namespace (a shareable one,
    /// maybe from the pool) before the runtime created the container.
    pub prepared: bool,
}

pub struct EngineOptions {
    /// The run root of the daemon: the network state goes below.
    pub state_dir: PathBuf,
    /// The store's database: its namespaces tables record the namespaces.
    pub db_path: PathBuf,
    pub bridge: BridgeConfig,
    /// The nftables table (`velarx`).
    pub table: String,
    /// `velarx`: the program of the helpers (the DNS server, the port
    /// relay).
    pub helper_exe: PathBuf,
    /// The CNI plugins and configurations.
    pub cni: velarx_config::CniConfig,
    /// The network drivers that are processes of their own: their sockets,
    /// by name
    pub remote: BTreeMap<String, PathBuf>,
}

pub struct ContainerNetworks {
    pub(super) db: Database,
    pub(super) cfg: BridgeConfig,
    /// The drivers, the bridges where the namespace of the engine is
    pub(super) drivers: Drivers,
    /// What releases a container's network: the engine and the monitors run it
    pub(super) detach: Detach,
    /// The links of the namespace of the engine are not its own (a rootless
    /// daemon): bridges live in the rootless network namespace.
    pub(super) rootless: bool,
    /// The rootless network namespace can be made: root in the user
    /// namespace of the rootless user (pasta, which connects it, is required
    /// where one is made: `bridge_opts`).
    rootless_netns: bool,
    pasta: std::sync::Arc<pasta::Supervisor>,
    /// The pasta started before the runtime created the container
    /// (`start_pasta`), by container.
    early_pasta: std::sync::Mutex<HashMap<String, tokio::task::JoinHandle<NetworkResult<()>>>>,
    /// The namespaces of the containers this process is setting up, held
    /// open from their creation (`prepare_netns`) until the setup is done
    /// (`release_held`): the monitor holds them after.
    held: std::sync::Mutex<HashMap<String, Netns>>,
    /// Containers whose network was set up before the runtime created them
    /// (`prepare`, `prepare_own`): `setup` has nothing left to do.
    prepared: std::sync::Mutex<std::collections::HashSet<String>>,
    /// The monitors of the containers this process is starting, by
    /// container (`monitor_started`): each holds the namespace of its
    /// container, and is recorded as its holder once it is recorded.
    monitors: std::sync::Mutex<HashMap<String, i32>>,
    /// The namespaces of the containers, who they are and who holds them.
    pub(super) records: Records,
}

/// Whether the process may manage the links of its network namespace: root
/// in the user namespace that owns it.
fn owns_network_namespace() -> Result<bool, velarx_base::ids::IdsError> {
    if !rustix::process::geteuid().is_root() {
        return Ok(false);
    }
    if !crate::userns::rootless::in_user_namespace()? {
        return Ok(true);
    }
    use std::os::unix::fs::MetadataExt;
    let (Ok(net), Ok(user)) = (
        std::fs::File::open("/proc/self/ns/net"),
        std::fs::metadata("/proc/self/ns/user"),
    ) else {
        return Ok(false);
    };
    let Ok(owner) = velarx_sys::ns::owner_user_namespace(std::os::fd::AsFd::as_fd(&net)) else {
        return Ok(false);
    };
    Ok(std::fs::File::from(owner)
        .metadata()
        .map(|m| m.ino() == user.ino())
        .unwrap_or(false))
}

impl ContainerNetworks {
    pub fn new(db: Database, opts: EngineOptions) -> Result<Self, velarx_base::ids::IdsError> {
        let run = opts.state_dir.join("networks");
        let rootless = !owns_network_namespace()?;
        let rootless_netns = rootless && rustix::process::geteuid().is_root();
        let pasta = std::sync::Arc::<pasta::Supervisor>::default();
        let bridge = BridgeOptions {
            state_dir: run.clone(),
            firewall: Firewall {
                table: opts.table.clone(),
            },
            helper_exe: opts.helper_exe.clone(),
            netns: None,
            rootless: rootless_netns.then(|| Rootless {
                run: run.clone(),
                db: opts.db_path.clone(),
                own_scope: false,
                supervisor: Some(pasta.clone()),
            }),
        };
        let cni = velarx_netkernel::cni::CniConfig {
            conf_dir: opts.cni.conf_dir,
            bin_dirs: opts.cni.bin_dirs,
            cache_dir: opts.cni.cache_dir,
            timeout: std::time::Duration::from_secs(opts.cni.timeout_secs),
        };
        let pool_dir = opts.state_dir.join("netns-pool");
        let drivers = Drivers {
            bridge,
            cni,
            remote: opts.remote,
            supervisor: Some(pasta.clone()),
        };
        let detach = Detach {
            run: run.clone(),
            pool_dir: pool_dir.clone(),
            state_dir: opts.state_dir.clone(),
            db: opts.db_path.clone(),
            drivers: drivers.clone(),
            cfg: opts.bridge.clone(),
        };
        Ok(Self {
            db,
            cfg: opts.bridge,
            drivers,
            detach,
            rootless,
            rootless_netns,
            pasta,
            early_pasta: std::sync::Mutex::new(HashMap::new()),
            held: std::sync::Mutex::new(HashMap::new()),
            prepared: std::sync::Mutex::new(std::collections::HashSet::new()),
            monitors: std::sync::Mutex::new(HashMap::new()),
            records: Records::new(&opts.db_path),
        })
    }

    /// Bridge networks can be set up: root where the links are (or the
    /// rootless network namespace, with the pasta it needs).
    pub fn bridge_available(&self) -> bool {
        self.bridge_opts().is_ok()
    }

    /// The options of the bridges, where bridges can be set up: a rootless
    /// engine needs the rootless network namespace, and pasta to connect it
    /// (else the error of `require_pasta`, as for a container's pasta).
    pub(super) fn bridge_opts(&self) -> NetworkResult<&BridgeOptions> {
        if self.rootless {
            if !self.rootless_netns {
                return Err(NetworkError::InvalidConfig(
                    "bridge networks need root, or root in the user namespace of a rootless engine"
                        .into(),
                ));
            }
            pasta::require_pasta()?;
        }
        Ok(&self.drivers.bridge)
    }

    /// Run `f` on a thread that may block, with the database as a
    /// connection of the sync code and what releases a network.
    pub(super) async fn blocking<R: Send + 'static>(
        &self,
        f: impl FnOnce(&BlockingDb<'_>, &Detach) -> R + Send + 'static,
    ) -> NetworkResult<R> {
        let (db, detach) = (self.db.clone(), self.detach.clone());
        tokio::task::spawn_blocking(move || f(&BlockingDb::new(&db), &detach))
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))
    }

    /// What the release of the network of a container needs: the engine
    /// builds it once, the plan of the monitor of a container carries it.
    pub fn detach(&self) -> &Detach {
        &self.detach
    }

    fn check_id(id: &str) -> NetworkResult<()> {
        check_id(id)
    }

    pub(super) async fn network_by_id(&self, id: &str) -> NetworkResult<NetworkDef> {
        let id = id.to_string();
        self.blocking(move |db, d| velarx_netdetach::input::network_by_id(db, &d.cfg, &id))
            .await?
    }

    /// The stored networks of the container, whose setup is SPEC: all of
    /// them, or ONLY one (connect/disconnect: without the published ports).
    pub(super) async fn networks_of(
        &self,
        id: &str,
        spec: &NetSpec,
        only: Option<&str>,
    ) -> NetworkResult<Vec<OnNetwork>> {
        let (id, spec, only) = (id.to_string(), spec.clone(), only.map(String::from));
        self.blocking(move |db, d| {
            velarx_netdetach::input::networks_of(db, &d.cfg, &id, &spec, only.as_deref())
        })
        .await?
    }

    /// The drivers, where the bridges can be set up (see `bridge_opts`):
    /// a rootless namespace made now has its holder where the caller says
    /// (`rootless_netns::in_caller_cgroup`).
    fn drivers(&self) -> NetworkResult<Drivers> {
        let mut bridge = self.bridge_opts()?.clone();
        if let Some(r) = &mut bridge.rootless {
            r.own_scope = super::rootless_netns::wants_own_scope();
        }
        Ok(Drivers {
            bridge,
            ..self.drivers.clone()
        })
    }

    /// The attachments of the container ID, whose setup is SPEC, each with
    /// its driver.
    async fn attachments(&self, id: &str, spec: &NetSpec) -> NetworkResult<Vec<Attached>> {
        let drivers = match spec.mode {
            Some(NetworkDriver::Bridge) => self.drivers()?,
            _ => self.drivers.clone(),
        };
        let (id, spec) = (id.to_string(), spec.clone());
        self.blocking(move |db, d| {
            velarx_netdetach::input::attachments(db, &d.cfg, &drivers, &id, &spec)
        })
        .await?
    }
}
