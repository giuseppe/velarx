// SPDX-License-Identifier: Apache-2.0
//! The setup of the network of a container in its namespace and its
//! release: the attachments, each by its driver.

use super::*;

/// Whether the CNI attachment of the container ID may be in use: its
/// container runs, or its namespace is pinned in PINS (it is being made or
/// started, or its teardown is to come).
pub(super) fn cni_attachment_live(
    running: &std::collections::HashSet<String>,
    records: &Records,
    id: &str,
) -> bool {
    running.contains(id) || records.exists(id)
}

impl ContainerNetworks {
    /// Once the monitor of the container ID is started and holds its
    /// namespace as descriptor FD: start pasta in it, while the runtime
    /// creates the container, which joins the namespace; `setup` waits for
    /// it.  (Not before the monitor: it holds the namespace pasta joins.)
    pub(super) async fn start_pasta(&self, id: &str, monitor: i32, fd: i32) -> NetworkResult<()> {
        Self::check_id(id)?;
        let Some(spec) = self.spec(id).await? else {
            return Ok(());
        };
        if spec.mode != Some(NetworkDriver::Pasta) {
            return Ok(());
        }
        let netns = PathBuf::from(velarx_nsid::path_in(monitor as u32, fd));
        let all = self.attachments(id, &spec).await?;
        let started = tokio::task::spawn_blocking(move || attach_all(&netns, &all));
        self.early_pasta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), started);
        Ok(())
    }

    /// Before the runtime creates a container (or restores a checkpoint of
    /// one: the one of the checkpoint is not in its images) in a namespace of
    /// its own with bridge or CNI networks: make the namespace, set the
    /// networks up in it, hold it.  The container whose network fails is
    /// never created, and when it exits its network is complete.  None for
    /// the other modes (a shareable namespace is `prepare`'s, pasta's
    /// `prepare_netns`).
    pub(super) async fn prepare_own(&self, id: &str) -> NetworkResult<Option<NetworkStatus>> {
        Self::check_id(id)?;
        let Some(spec) = self.spec(id).await? else {
            return Ok(None);
        };
        if !matches!(
            spec.mode,
            Some(NetworkDriver::Bridge) | Some(NetworkDriver::Cni)
        ) {
            return Ok(None);
        }
        if spec.mode == Some(NetworkDriver::Bridge) {
            self.bridge_opts()?;
        }
        let Some(ns) = self.prepare_netns(id).await? else {
            return Ok(None);
        };
        let status = self.setup_in(id, &spec, &ns, None).await?;
        self.mark_prepared(id);
        Ok(status)
    }

    /// Set up the networks of the container ID in its network namespace:
    /// the one this process holds for it (`prepare_netns`), else the one of
    /// its process PID (a container in a user namespace of its own, which
    /// the runtime made).  Nothing to do for the modes not handled here
    /// (host, none, `container:`, overlays): `Ok(None)`.
    pub async fn setup(&self, id: &str, pid: Option<i32>) -> NetworkResult<Option<NetworkStatus>> {
        Self::check_id(id)?;
        let Some(spec) = self.spec(id).await? else {
            return Ok(None);
        };
        // The pasta that `start_pasta` started in the namespace the
        // container was created in.
        let early = self
            .early_pasta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if let Some(started) = early {
            started
                .await
                .map_err(|e| NetworkError::Netlink(e.to_string()))??;
            velarx_base::trace::point("network pasta started");
            return Ok(Some(NetworkStatus {
                mode: Some(NetworkDriver::Pasta),
                interfaces: Vec::new(),
                prepared: false,
            }));
        }
        // A namespace `prepare` or `prepare_own` set up before the
        // runtime created the container in it.
        let was_prepared = self
            .prepared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if was_prepared {
            if let Some(pid) = pid {
                self.add_holder(id, pid, "container");
            }
            return Ok(Some(NetworkStatus {
                mode: spec.mode,
                interfaces: self.interfaces(id).await?,
                prepared: true,
            }));
        }
        let ns = match self.held(id) {
            Some(ns) => ns,
            None => {
                let pid = pid.ok_or_else(|| {
                    NetworkError::InvalidConfig(format!("no network namespace for {id}"))
                })?;
                let ns = Netns::of_process(pid)?;
                self.hold(id, &ns);
                ns
            }
        };
        if let Some(pid) = pid {
            self.add_holder(id, pid, "container");
        }
        self.setup_in(id, &spec, &ns, pid).await
    }

    /// `setup` in the namespace NS of the container ID, whose process is
    /// PID when it exists.
    pub(in crate::network) async fn setup_in(
        &self,
        id: &str,
        spec: &NetSpec,
        ns: &Netns,
        pid: Option<i32>,
    ) -> NetworkResult<Option<NetworkStatus>> {
        let path = match spec.mode {
            Some(NetworkDriver::Bridge | NetworkDriver::Cni) => ns.path(),
            Some(NetworkDriver::Pasta) => self.lasting_path(id, ns, pid)?,
            _ => return Ok(None),
        };
        if spec.mode == Some(NetworkDriver::Bridge) {
            self.assign_missing_ips(id).await?;
        }
        let all = self.attachments(id, spec).await?;
        if all.is_empty() {
            return Err(NetworkError::InvalidConfig(
                "the container is not attached to any network".into(),
            ));
        }
        tokio::task::spawn_blocking(move || attach_all(&path, &all))
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))??;
        info!("the network of {id} is set up");
        Ok(Some(NetworkStatus {
            mode: spec.mode,
            // (pasta's: what the host has, read when asked)
            interfaces: match spec.mode {
                Some(NetworkDriver::Pasta) => Vec::new(),
                _ => self.interfaces(id).await?,
            },
            prepared: false,
        }))
    }

    /// The path of the namespace NS of the container ID that lasts as long
    /// as the container, for a pasta not started before the runtime (the
    /// container has a user namespace of its own, and its namespace is the
    /// process's): its monitor's descriptor, else, a pasta ending with the
    /// process of its path, the one of its init PID.
    fn lasting_path(&self, id: &str, ns: &Netns, pid: Option<i32>) -> NetworkResult<PathBuf> {
        let path = self.records.load(id).ok().and_then(|stored| {
            stored
                .holders
                .iter()
                .filter(|h| h.role == "monitor")
                .filter(|h| velarx_nsid::start_time(h.pid) == Some(h.start))
                .find_map(|h| {
                    let at = ns.fd_in(h.pid as u32)?;
                    Some(PathBuf::from(velarx_nsid::path_in(h.pid as u32, at)))
                })
        });
        match (path, pid) {
            (Some(path), _) => Ok(path),
            (None, Some(pid)) => Ok(PathBuf::from(format!("/proc/{pid}/ns/net"))),
            (None, None) => Err(NetworkError::InvalidConfig(format!(
                "no process for the network of {id}"
            ))),
        }
    }

    /// DEL of the CNI attachments the cache has for containers that do not
    /// run any more (the daemon was down when they stopped, or the host
    /// rebooted); the number released.  An attachment whose namespace is
    /// still recorded is not stale: its container is being made or started
    /// (its record is not `running` yet), or its teardown, which DELs it
    /// with the namespace, is to come; every process of the engine runs
    /// this at its start, while others make containers.
    pub async fn release_stale_cni(&self) -> usize {
        if self.rootless {
            return 0;
        }
        let Ok(containers) = self.db.list_containers(true).await else {
            return 0;
        };
        let running: std::collections::HashSet<String> = containers
            .into_iter()
            .filter(|c| c.state.is_alive())
            .map(|c| c.id)
            .collect();
        let cfg = self.drivers.cni.clone();
        let records = self.records.clone();
        let released = tokio::task::spawn_blocking(move || {
            velarx_netkernel::cni::gc(&cfg, &|id| cni_attachment_live(&running, &records, id))
        })
        .await
        .unwrap_or(0);
        if released > 0 {
            info!("released {released} CNI attachments of containers that are gone");
        }
        released
    }

    /// Give a new address to the attachments of ID that gave theirs to a
    /// pooled namespace.
    async fn assign_missing_ips(&self, id: &str) -> NetworkResult<()> {
        for row in self.db.net_attachments_of_container(id).await? {
            if row.ip.is_none() {
                let n = self.network_by_id(&row.network_id).await?;
                self.db
                    .net_reassign(id, &n.id, choice(&n, None, None))
                    .await?;
            }
        }
        Ok(())
    }

    /// Give the rootless network namespace and its pasta up when no bridge
    /// in it has a port (see `Rootless::release_if_unused`).
    pub async fn release_rootless_netns_if_unused(&self) {
        if let Some(r) = self.drivers.bridge.rootless.clone() {
            let _ = tokio::task::spawn_blocking(move || r.release_if_unused()).await;
        }
    }

    /// Undo `setup` once the container stopped: stop pasta, tear the bridge
    /// networks down (or give the namespace to the pool), forget the
    /// namespace, detach the networks of the drivers that are processes of
    /// their own.  Best effort.  The namespace is the one
    /// this process holds for the container, else the one its record names;
    /// the kernel destroys it with the last descriptor and process.  The
    /// monitor of the container runs the same release (`Detach`) itself when
    /// the container ends; this is for the paths where no monitor is.
    pub async fn teardown(&self, id: &str) -> NetworkResult<()> {
        Self::check_id(id)?;
        // A pasta started for a container that was not created: it is
        // waited for, to be stopped like the others.
        let early = self
            .early_pasta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if let Some(started) = early {
            let _ = started.await;
        }
        self.prepared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        let bridges = self
            .spec(id)
            .await
            .is_ok_and(|s| s.is_some_and(|s| s.mode == Some(NetworkDriver::Bridge)));
        let held = self.live_netns(id).await;
        let owned = id.to_string();
        let done = self
            .blocking(move |db, d| d.release(db, &owned, held))
            .await?;
        self.release_held(id);
        // (the release of a monitor, confined, cannot tell the rootless
        // namespace is still the recorded one: it is given up here)
        if bridges {
            self.release_rootless_netns_if_unused().await;
        }
        done.map(|_| ())
    }

    /// The attachments of the container ID (its setup SPEC) to the networks
    /// of drivers that are processes of their own.
    pub(super) fn remote(
        &self,
        id: &str,
        spec: &NetSpec,
    ) -> NetworkResult<Vec<(Remote, Attachment)>> {
        velarx_netdetach::input::remote_attachments(&self.drivers, id, spec)
    }

    /// Before the spec of the container ID is made: `Prepare` of the
    /// drivers of its networks that are processes of their own (SPEC, as
    /// planned): the interfaces of the host to move into it, and the name
    /// server of the first that has one.  OWN are the interface names the
    /// engine's own networks of the container have in it.  An answer that
    /// names an interface of the host that was there before the call, or a
    /// name that is not valid or is another's in the container, is refused
    /// (`Prepared::check`).  When one fails, it and those before it are
    /// detached.
    pub async fn prepare_remote(
        &self,
        id: &str,
        spec: &NetSpec,
        own: Vec<String>,
    ) -> NetworkResult<Prepared> {
        let all = self.remote(id, spec)?;
        tokio::task::spawn_blocking(move || {
            let mut prepared = Prepared::default();
            if all.is_empty() {
                return Ok(prepared);
            }
            // (the interfaces of the host that are not the drivers': those
            // there before the first call, and then those of the answers)
            let mut host: Vec<String> = velarx_netkernel::netlink::Netlink::open()
                .and_then(|mut nl| nl.links())
                .map_err(|e| NetworkError::Netlink(e.to_string()))?
                .into_iter()
                .map(|l| l.name)
                .collect();
            let mut own = own;
            for (i, (driver, at)) in all.iter().enumerate() {
                match driver.prepare(at, &own, &host) {
                    Ok(p) => {
                        own.extend(p.devices.iter().map(|d| d.container.clone()));
                        host.extend(p.devices.iter().map(|d| d.host.clone()));
                        prepared.devices.extend(p.devices);
                        prepared.dns = prepared.dns.or(p.dns);
                    }
                    Err(e) => {
                        // (this one made its interfaces, too)
                        for (driver, at) in &all[..=i] {
                            let _ = detach(driver, None, at, NetnsFate::Released);
                        }
                        return Err(e);
                    }
                }
            }
            Ok(prepared)
        })
        .await
        .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }

    /// Detach the container ID (its setup SPEC) from its networks of
    /// drivers that are processes of their own: a container that was not
    /// made after all.  The errors are logged.
    pub async fn release_remote(&self, id: &str, spec: &NetSpec) {
        let all = match self.remote(id, spec) {
            Ok(all) => all,
            Err(e) => return warn!("the networks of {id}: {e}"),
        };
        let id = id.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            for (driver, at) in &all {
                if let Err(e) = detach(driver, None, at, NetnsFate::Released) {
                    warn!("the networks of {id}: {e}");
                }
            }
        })
        .await;
    }

    /// Once the container ID runs as PID: attach it to its networks of
    /// drivers that are processes of their own, after the others, in the
    /// network namespace of its process.
    pub async fn attach_remote(&self, id: &str, pid: i32) -> NetworkResult<()> {
        Self::check_id(id)?;
        let Some(spec) = self.spec(id).await? else {
            return Ok(());
        };
        let all: Vec<Attached> = self
            .remote(id, &spec)?
            .into_iter()
            .map(|(driver, at)| Attached {
                driver: Box::new(driver),
                at,
            })
            .collect();
        if all.is_empty() {
            return Ok(());
        }
        let netns = PathBuf::from(format!("/proc/{pid}/ns/net"));
        tokio::task::spawn_blocking(move || attach_all(&netns, &all))
            .await
            .map_err(|e| NetworkError::Netlink(e.to_string()))?
    }
}
