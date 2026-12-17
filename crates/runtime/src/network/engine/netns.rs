// SPDX-License-Identifier: Apache-2.0
//! The namespaces of the containers: made and held while a container is
//! set up, joined (`container:`, `ns:`), recorded with their holders.

use super::*;
use crate::container::ContainerConfig;
use std::os::fd::AsFd;
use velarx_base::sync::Locked;

/// What a container joins, from the database: its own file, or the namespace
/// of another container (a descriptor).
pub enum Shared {
    /// `ns:PATH`: the namespace of that file, joined by its path.
    Path(PathBuf),
    /// `container:ID`: the namespace of that container, opened.
    Held(Netns),
}

impl Shared {
    /// The path the spec of the container created now names (the monitor
    /// writes the one that is valid when the container starts).
    pub fn spec_path(&self) -> String {
        match self {
            Shared::Path(p) => p.to_string_lossy().into_owned(),
            Shared::Held(_) => velarx_nsid::HELD.to_string(),
        }
    }
}

/// The network of a container before the runtime creates it.
pub struct BeforeCreate {
    /// The namespace the monitor inherits and the runtime joins
    pub netns: Option<Netns>,
    /// The address of the container on its first network, set up already
    pub address: Option<Ipv4Addr>,
}

/// What the monitor of a container is given of its network.
pub struct ForMonitor {
    /// The rootless namespace of the bridge networks, which it holds
    pub bridge_netns: Option<std::os::fd::OwnedFd>,
    /// The published ports it holds
    pub hold_ports: Vec<String>,
}

impl ContainerNetworks {
    /// Before the runtime creates the container ID, whose mode is MODE: its
    /// namespace (made, maybe set up, and held: a shareable one from the
    /// pool, or one of bridge networks or CNI set up now, or one for pasta)
    /// or the one it joins.  OWN: the container is in the user namespace of
    /// the engine (one in a user namespace of its own needs the network
    /// namespace to be its own, to set the sysctls; a checkpoint restored
    /// into it is set up again).  The container whose network fails is
    /// never created.
    pub async fn before_create(
        &self,
        id: &str,
        mode: &NetworkMode,
        own: bool,
    ) -> NetworkResult<BeforeCreate> {
        let mut prepared = self.prepare(id).await?;
        if own && prepared.is_none() {
            prepared = self.prepare_own(id).await?;
        }
        let address = prepared
            .as_ref()
            .and_then(|s| s.interfaces.first())
            .and_then(|i| i.ip);
        let netns = match self.shared_netns(mode).await? {
            // (the monitor keeps what the runtime joins, as it keeps that of
            // `--network none`: the file may be gone or another's by then)
            Some(Shared::Path(path)) => {
                let ns = velarx_nsid::open_held(&path.to_string_lossy())
                    .map_err(|e| NetworkError::Missing(format!("{}: {e}", path.display())))?;
                Some(Netns::from(ns))
            }
            Some(Shared::Held(ns)) => Some(ns),
            None if prepared.is_some() => self.held(id),
            None if own => self.prepare_netns(id).await?,
            None => None,
        };
        Ok(BeforeCreate { netns, address })
    }

    /// Before the monitor of the container ID is started: what it holds of
    /// its network.
    pub async fn for_monitor(&self, id: &str) -> NetworkResult<ForMonitor> {
        Ok(ForMonitor {
            bridge_netns: self.bridge_netns_for(id).await?,
            hold_ports: self.held_ports(id).await?,
        })
    }

    /// Before the monitor of the container `id` is started: the rootless
    /// namespace of its bridge networks, made and connected (a rootless
    /// engine, bridge mode), opened.  The monitor holds the descriptor for
    /// as long as it lives: the namespace then outlives the process that
    /// holds it when that is killed.  None for the other modes.
    pub async fn bridge_netns_for(&self, id: &str) -> NetworkResult<Option<std::os::fd::OwnedFd>> {
        Self::check_id(id)?;
        if self.drivers.bridge.rootless.is_none() {
            return Ok(None);
        }
        let Some(spec) = self.spec(id).await? else {
            return Ok(None);
        };
        if spec.mode != Some(NetworkDriver::Bridge) {
            return Ok(None);
        }
        let Some(rootless) = self.drivers()?.bridge.rootless else {
            return Ok(None);
        };
        tokio::task::spawn_blocking(move || rootless.open())
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// The namespace a `container:ID` or `ns:PATH` mode joins, from the
    /// database (not from what this process remembers: it survives a
    /// restart of the daemon): the one of the target, see `live_netns`.
    /// None for the other modes.
    pub async fn shared_netns(&self, mode: &NetworkMode) -> NetworkResult<Option<Shared>> {
        if let NetworkMode::Ns(path) = mode {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(NetworkError::InvalidConfig(format!(
                    "the network namespace path in `{mode}` must be absolute"
                )));
            }
            if !path.exists() {
                return Err(NetworkError::Missing(format!(
                    "no network namespace at {}",
                    path.display()
                )));
            }
            return Ok(Some(Shared::Path(path)));
        }
        let NetworkMode::Container(target) = mode else {
            return Ok(None);
        };
        // (the sandbox of a pod is no container: its namespace is looked for.
        // An exact id first, a container's then a pod's, and a name last: a
        // container may be named as the id of a pod)
        let found = self.container_named(target).await;
        // (one that does not run, or stops, may still have its namespace,
        // held by another: it is not joined)
        if found.as_ref().is_some_and(|c| !c.state.is_alive()) {
            return Err(NetworkError::InvalidConfig(format!(
                "the container `{target}` is not running"
            )));
        }
        let id = found.as_ref().map_or(target.as_str(), |c| c.id.as_str());
        match self.live_netns(id).await {
            Some(ns) => Ok(Some(Shared::Held(ns))),
            None if found.is_none() => Err(NetworkError::Missing(format!(
                "no such container `{target}`"
            ))),
            None => Err(NetworkError::InvalidConfig(format!(
                "the container `{target}` is not running"
            ))),
        }
    }

    /// The network namespace of the running container ID, open in this
    /// process: the one this process holds for it, else the one its record
    /// names, opened through a descriptor a holder keeps, for root from its
    /// handle, else through its first process (its monitor died, it lives),
    /// and checked to be the recorded one.  A namespace that is
    /// held by nothing has none.  A container no namespace was recorded for
    /// is in that of the host, of a path or of another container, as it was
    /// made.
    pub async fn live_netns(&self, id: &str) -> Option<Netns> {
        let mut id = id.to_string();
        // (a chain of `--network container:` is short)
        for _ in 0..16 {
            if let Some(ns) = self.held(&id) {
                return Some(ns);
            }
            // (none for the sandbox of a pod, which has a record of its
            // namespace and nothing else here)
            let c = self.container_named(&id).await;
            let records = self.records.clone();
            let who = c.as_ref().map_or_else(|| id.clone(), |c| c.id.clone());
            let pids: Vec<i32> = (c.as_ref())
                .filter(|c| c.state.is_alive())
                .and_then(|c| c.pid)
                .into_iter()
                .collect();
            let (found, recorded) = tokio::task::spawn_blocking(move || {
                (records.open(&who, &pids), records.exists(&who))
            })
            .await
            .ok()?;
            if found.is_some() {
                return found;
            }
            let c = c.filter(|c| c.state.is_alive())?;
            let config: ContainerConfig = serde_json::from_str(&c.config).ok()?;
            // (that of the host it was made in, which its process is in: the
            // engine that asks may be in another)
            if NetworkMode::has(&config.networks, &config.network_mode, &NetworkMode::Host) {
                return c.pid.and_then(|pid| Netns::of_process(pid).ok());
            }
            match config.network_mode {
                NetworkMode::Container(target) => id = target,
                // (none recorded: that of its process, as it was made)
                _ if !recorded => return c.pid.and_then(|pid| Netns::of_process(pid).ok()),
                _ => return None,
            }
        }
        None
    }

    /// The container `target` names: the one of that exact id, else none
    /// when it is the id of a pod (the owner of network rows that is not a
    /// container: its sandbox, from the create of the pod to its removal,
    /// whether its namespaces live or not), else the one of that name (a
    /// container may be named as the id of a pod).
    async fn container_named(&self, target: &str) -> Option<velarx_db::ContainerRecord> {
        if let Ok(c) = self.db.get_container_by_id(target).await {
            return Some(c);
        }
        match self.db.net_is_owner(target).await {
            Ok(false) => self.db.get_container(target).await.ok(),
            _ => None,
        }
    }

    /// The records of the namespaces.
    pub fn records(&self) -> &Records {
        &self.records
    }

    /// Hold NS, a namespace made for the record ID, which is set up next
    /// (`setup`).
    pub async fn hold_made(&self, id: &str, ns: &Netns) -> NetworkResult<()> {
        Self::check_id(id)?;
        self.unwatch(id).await?;
        self.hold(id, ns);
        Ok(())
    }

    /// Hold NS again, the recorded namespace of the record ID, which this
    /// process did not make.
    pub fn hold_again(&self, id: &str, ns: &Netns) {
        self.held.locked().insert(id.to_string(), ns.clone());
        self.add_holder(
            id,
            std::process::id() as i32,
            std::os::fd::AsRawFd::as_raw_fd(&ns.fd()),
            "engine",
        );
    }

    /// Hold the namespace of the container ID no more: another process has
    /// stopped or remade it.
    pub fn let_go(&self, id: &str) {
        self.held.locked().remove(id);
    }

    /// The namespace this process holds for the container ID.
    pub fn held(&self, id: &str) -> Option<Netns> {
        self.held.locked().get(id).cloned()
    }

    /// Hold the namespace NS of the container ID, and record who it is
    /// (with its monitor as a holder, when it is started already: the
    /// runtime made the namespace, in a user namespace of the container's
    /// own, and the monitor opened it after the creation).
    pub(in crate::network) fn hold(&self, id: &str, ns: &Netns) {
        match ns.id() {
            Ok(who) => {
                if let Err(e) = self.records.record(id, &who) {
                    warn!("cannot record the network namespace of {id}: {e}");
                }
            }
            Err(e) => warn!("cannot tell which network namespace {id} has: {e}"),
        }
        self.held.locked().insert(id.to_string(), ns.clone());
        self.add_holder(
            id,
            std::process::id() as i32,
            std::os::fd::AsRawFd::as_raw_fd(&ns.fd()),
            "engine",
        );
        if let Some((monitor, Some(fd))) = self.monitor_of(id) {
            self.add_holder(id, monitor, fd, "monitor");
        }
    }

    /// The monitor of the container ID is process MONITOR (its pid for
    /// good: after it left its parent, see `MonitorConfig::leave_parent`),
    /// and NETNS the descriptor it has the namespace of the container as
    /// (`None`: it has none yet).  It holds it for as long as it lives: it is
    /// recorded as its holder, now if this process holds the namespace, else
    /// when the namespace is recorded (`hold`).  PASTA: the pasta of the
    /// container starts now, on that descriptor (`start_pasta`).
    pub async fn monitor_started(
        &self,
        id: &str,
        monitor: i32,
        netns: Option<i32>,
        pasta: bool,
    ) -> NetworkResult<()> {
        self.monitors
            .locked()
            .insert(id.to_string(), (monitor, netns));
        if let Some(fd) = netns {
            match self.held(id) {
                Some(_) => self.add_holder(id, monitor, fd, "monitor"),
                None => self.record_made(id, monitor, fd),
            }
        }
        match netns {
            Some(fd) if pasta => self.start_pasta(id, monitor, fd).await,
            _ => Ok(()),
        }
    }

    /// Record the namespace this process holds none of, which the monitor
    /// keeps as its descriptor `fd`: the one the runtime made (`--network
    /// none`), or that of the container it joins.
    fn record_made(&self, id: &str, monitor: i32, fd: i32) {
        let path = velarx_nsid::path_in(monitor as u32, fd);
        let recorded = velarx_nsid::open_held(&path)
            .and_then(|ns| velarx_nsid::id_of(ns.as_fd()))
            .and_then(|who| self.records.record(id, &who));
        match recorded {
            Ok(()) => self.add_holder(id, monitor, fd, "monitor"),
            Err(e) => warn!("cannot record the network namespace of {id}: {e}"),
        }
    }

    fn monitor_of(&self, id: &str) -> Option<(i32, Option<i32>)> {
        self.monitors.locked().get(id).copied()
    }

    /// The network of the container ID is set up already: `setup` has
    /// nothing to do.
    /// Whether the network of the container ID was set up before its
    /// creation (`prepare_own`) and waits for `setup`.
    pub fn is_prepared(&self, id: &str) -> bool {
        self.prepared.locked().contains(id)
    }

    pub(in crate::network) fn mark_prepared(&self, id: &str) {
        self.prepared.locked().insert(id.to_string());
    }

    /// This process holds no namespace for the container ID any more (its
    /// monitor does, or nobody needs it), and none is prepared.
    pub fn release_held(&self, id: &str) {
        self.prepared.locked().remove(id);
        self.held.locked().remove(id);
        self.monitors.locked().remove(id);
    }

    /// The process `pid` keeps the namespace of the container ID as its
    /// descriptor `fd`, as `role`.
    pub fn add_holder(&self, id: &str, pid: i32, fd: i32, role: &str) {
        if let Err(e) = self.records.add_holder(id, pid, fd, role) {
            warn!("cannot record the holder of the network namespace of {id}: {e}");
        }
    }

    /// Stop watching the pasta of the container ID (off the async threads:
    /// it waits for the watching thread).  The pasta of a namespace that
    /// ended is no death to repair: a watch that outlived it would start
    /// one for the next run of the container.
    async fn unwatch(&self, id: &str) -> NetworkResult<()> {
        let (supervisor, id) = (self.pasta.clone(), id.to_string());
        tokio::task::spawn_blocking(move || supervisor.unwatch(&id))
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))
    }

    /// Before the runtime creates a container whose network the engine
    /// sets up (pasta, bridge networks, CNI) in a namespace of its own: make
    /// the namespace, hold it, and record it.  The monitor inherits it and
    /// the runtime joins it (`/proc/PID/fd/N` of the monitor).  None for the
    /// other modes (a shareable namespace is `prepare`'s).
    pub(super) async fn prepare_netns(&self, id: &str) -> NetworkResult<Option<Netns>> {
        Self::check_id(id)?;
        let Some(spec) = self.spec(id).await? else {
            return Ok(None);
        };
        match spec.mode {
            Some(NetworkDriver::Pasta) => {
                pasta::require_pasta()?;
            }
            Some(NetworkDriver::Bridge) if !spec.shareable => {}
            Some(NetworkDriver::Cni) => {}
            _ => return Ok(None),
        }
        // (the exit of the last run is recorded, and its network torn down,
        // by the cleanup command of its monitor, another process: the watch
        // this process keeps of that run's pasta ends here)
        self.unwatch(id).await?;
        let ns = tokio::task::spawn_blocking(Netns::create)
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))??;
        self.hold(id, &ns);
        Ok(Some(ns))
    }
}
