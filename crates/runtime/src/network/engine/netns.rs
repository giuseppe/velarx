// SPDX-License-Identifier: Apache-2.0
//! The namespaces of the containers: made and held while a container is
//! set up, joined (`container:`, `ns:`), recorded with their holders.

use super::*;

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
    /// The file of `ns:PATH`, which the spec joins
    pub path: Option<PathBuf>,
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
        let (netns, path) = match self.shared_netns(mode).await? {
            Some(Shared::Path(path)) => (None, Some(path)),
            Some(Shared::Held(ns)) => (Some(ns), None),
            None if prepared.is_some() => (self.held(id), None),
            None if own => (self.prepare_netns(id).await?, None),
            None => (None, None),
        };
        Ok(BeforeCreate {
            netns,
            path,
            address,
        })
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
    async fn bridge_netns_for(&self, id: &str) -> NetworkResult<Option<std::os::fd::OwnedFd>> {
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
        let c = self
            .db
            .get_container(target)
            .await
            .map_err(|_| NetworkError::Missing(format!("no such container `{target}`")))?;
        self.live_netns(&c.id)
            .await
            .map(|ns| Some(Shared::Held(ns)))
            .ok_or_else(|| {
                NetworkError::InvalidConfig(format!("the container `{target}` is not running"))
            })
    }

    /// The network namespace of the running container ID, open in this
    /// process: the one this process holds for it, else the one its record
    /// names, opened through a process that lives in it (every process of the
    /// user lives in one user-namespace tree and may open
    /// `/proc/PID/ns/net`) or, for root, from its handle, and checked to be
    /// the recorded one.  A namespace that is held by nothing has none.
    pub async fn live_netns(&self, id: &str) -> Option<Netns> {
        if let Some(ns) = self.held(id) {
            return Some(ns);
        }
        let c = self.db.get_container(id).await.ok()?;
        let pid = c.pid.filter(|_| c.state.is_alive());
        let pids: Vec<i32> = pid.into_iter().collect();
        let records = self.records.clone();
        let who = id.to_string();
        let found = tokio::task::spawn_blocking(move || records.open(&who, &pids))
            .await
            .ok()?;
        // (no record: a container the engine set no network up for)
        found.or_else(|| pid.and_then(|p| Netns::of_process(p).ok()))
    }

    /// The namespace this process holds for the container ID.
    pub fn held(&self, id: &str) -> Option<Netns> {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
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
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), ns.clone());
        if let Some(monitor) = self.monitor_of(id) {
            self.add_holder(id, monitor, "monitor");
        }
    }

    /// The monitor of the container ID is process MONITOR (its pid for
    /// good: after it left its parent, see `MonitorConfig::leave_parent`).
    /// It holds the namespace of the container for as long as it lives: it
    /// is recorded as its holder, now if this process holds the namespace
    /// (the monitor inherited it), else when the namespace is recorded
    /// (`hold`, once the runtime made it).  PASTA: the descriptor of the
    /// namespace in the monitor, where the pasta of the container starts
    /// now (`start_pasta`).
    pub async fn monitor_started(
        &self,
        id: &str,
        monitor: i32,
        pasta: Option<i32>,
    ) -> NetworkResult<()> {
        self.monitors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), monitor);
        if self.held(id).is_some() {
            self.add_holder(id, monitor, "monitor");
        }
        match pasta {
            Some(fd) => self.start_pasta(id, monitor, fd).await,
            None => Ok(()),
        }
    }

    fn monitor_of(&self, id: &str) -> Option<i32> {
        self.monitors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .copied()
    }

    /// The network of the container ID is set up already: `setup` has
    /// nothing to do.
    /// Whether the network of the container ID was set up before its
    /// creation (`prepare_own`) and waits for `setup`.
    pub fn is_prepared(&self, id: &str) -> bool {
        self.prepared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    pub(in crate::network) fn mark_prepared(&self, id: &str) {
        self.prepared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string());
    }

    /// This process holds no namespace for the container ID any more (its
    /// monitor does, or nobody needs it), and none is prepared.
    pub fn release_held(&self, id: &str) {
        self.prepared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        self.monitors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    /// The process `pid` is in the namespace of the container ID, and keeps
    /// it, as `role`.
    pub fn add_holder(&self, id: &str, pid: i32, role: &str) {
        if let Err(e) = self.records.add_holder(id, pid, role) {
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
