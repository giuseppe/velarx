// SPDX-License-Identifier: Apache-2.0
//! What the members of a pod with no infra container share that is not a
//! namespace: the user mappings, the SELinux level, the network, the `/etc`
//! files.  It is made here by the steps that make them for a container,
//! owned by the pod and kept with it as the configuration the members look
//! at where those of another pod look at its infra container's.

use super::*;
use velarx_db::{ContainerRecord, RecordState};
use velarx_nsid::Kind;

/// The lock of the sandbox of a pod without an infra container, held until
/// it is dropped (the file `.<pod>.sandbox.lock` of the pods, of every
/// process of the engine).  What makes, holds again or ends the namespaces
/// of the sandbox, or a monitor in them, does it under this lock:
///
/// - it is taken by the entry point and held until what it did is
///   published: a pod start (`open_sandbox`, from before the sandbox is held
///   again to the state `Running`; not across the starts of the members), a
///   pod stop or the close of an engine (`close_sandbox`), the start of an
///   engine (`adopt_sandboxes`), a removal (`begin_removal`, then the stop),
///   the create of a container that joins it (until its record is written),
///   the init, start and restore of one (until the monitor runs and is
///   recorded as a holder, through the state written), and the staging of a
///   checkpoint (`hold_in_monitor`, under the start lock of the container,
///   until the record of the staging is written);
/// - what does it takes the lock as an argument, so that nothing reaches it
///   without the lock: `sandbox_open`, `sandbox_adopt`, `sandbox_close`,
///   and the join of a container (`sandbox_join`);
/// - under it a container that joins the sandbox is refused when the pod
///   is being removed (the flag `removing`, which the removal sets under
///   it), and finds the sandbox as it is (made, held, or stopped: the
///   records of its namespaces say, read under it);
/// - under it what stops, removes or makes the sandbox again looks for what
///   depends on it, by one rule (`sandbox_dependent`), and leaves it when
///   one does: what made a dependent recorded it before it let go.  One
///   exception: a sandbox an engine cannot hold again as it starts, as its
///   published ports are another process's now, is stopped all the same
///   (`adopt_sandboxes`);
/// - the order: the operation lock of the pod, then the lock of the start
///   of a container, then this one, then the lock of the store.  Nothing
///   that waits for an operation lock or a start lock is done under it,
///   and one process holds one such lock at a time (a lock file is no lock
///   against its own holder);
/// - not under it: what only reads (the inspect of a pod, a dial into its
///   namespace) and what only lets go of what this process held of a
///   sandbox another process ended (the prune of the watch of the
///   database); and what is done for a pod that has no file any more, which
///   no entry point reaches (the sweep, a create of a pod that failed).
pub(in crate::services) struct SandboxGate {
    pod: String,
    /// Whether the container it was taken for joins the sandbox itself, not
    /// through a container that joins it.
    direct: bool,
    _lock: std::fs::File,
}

impl SandboxGate {
    /// The pod whose sandbox it is.
    pub(in crate::services) fn pod(&self) -> &str {
        &self.pod
    }

    /// Whether the container it was taken for joins the sandbox itself
    /// (`sandbox_join`): one that joins a container that joins it gets its
    /// namespaces from the processes of that one.
    pub(in crate::services) fn direct(&self) -> bool {
        self.direct
    }

    pub(in crate::services) fn indirect(mut self) -> Self {
        self.direct = false;
        self
    }
}

/// The namespaces of a pod's sandbox that the container of `config` joins
/// as those of another container or pod (`container:<target>`), by kind.
pub(in crate::services) fn joined_targets(config: &ContainerConfig) -> [(Kind, Option<&str>); 4] {
    let o = &config.options;
    let network = match &config.network_mode {
        NetworkMode::Container(target) => Some(target.as_str()),
        _ => None,
    };
    let user = match &config.userns_mode {
        crate::container::UsernsMode::Container(target) => Some(target.as_str()),
        _ => None,
    };
    [
        (Kind::User, user),
        (Kind::Net, network),
        (Kind::Ipc, o.ipc_ns.strip_prefix("container:")),
        (Kind::Uts, o.uts_ns.strip_prefix("container:")),
    ]
}

/// How many containers a chain of `container:` joins goes through at most
/// before a sandbox: one longer, or a loop, reaches none.
const JOIN_CHAIN: usize = 32;

/// Whether a container whose record says `state` and whose monitor says
/// `monitor` (none: no monitor answers) keeps the sandbox it joins: it runs
/// or is paused, it was initialized (its monitor holds the namespaces and
/// starts it in them), or its monitor runs it, stops it or restarts it by
/// its policy while the record says it ended.
pub(in crate::services) fn keeps_sandbox(
    state: RecordState,
    monitor: Option<&velarx_wire::monitor::proto::Status>,
) -> bool {
    use velarx_wire::monitor::proto::RunState;
    matches!(
        state,
        RecordState::Running | RecordState::Paused | RecordState::Initialized
    ) || monitor.is_some_and(|s| {
        s.restarting.is_some()
            || matches!(
                s.state,
                RunState::Created | RunState::Running | RunState::Paused | RunState::Stopping
            )
    })
}

/// The resolv.conf `text` of a sandbox whose network driver gives the name
/// server `dns` now: that one in place of those it had (the file made at
/// the create has the driver's of then alone).  None when it names none.
fn with_name_server(text: &str, dns: std::net::Ipv4Addr) -> Option<String> {
    let server = |l: &&str| l.split_whitespace().next() == Some("nameserver");
    let first = text.lines().position(|l| server(&l))?;
    let mut out = String::new();
    for (i, line) in text.lines().enumerate() {
        if i == first {
            out.push_str(&format!("nameserver {dns}\n"));
        } else if !server(&line) {
            out.push_str(line);
            out.push('\n');
        }
    }
    Some(out)
}

/// The resolv.conf a start of a sandbox writes: `driver`, the saved one for
/// a name server of its network driver, with `dns` in it, else `own`.
fn resolv_at_start(own: &str, driver: &str, dns: Option<std::net::Ipv4Addr>) -> Option<String> {
    match dns {
        Some(dns) => with_name_server(driver, dns),
        None => Some(own.to_string()),
    }
}

/// The first sysctl of `req`, the request of a sandbox, that is of an IPC
/// namespace when the members share none: the sandbox makes none to set
/// it in.
fn unshared_ipc_sysctl(req: &CreateContainerRequest) -> Option<&str> {
    (req.ipc_mode != NsMode::Shareable)
        .then(|| {
            req.sysctls
                .keys()
                .find(|k| crate::services::sandbox::of_ipc(k))
        })
        .flatten()
        .map(String::as_str)
}

/// Take the default sysctls of the configuration that are of an IPC namespace
/// out of `req`, the request of a sandbox, when the members share none.  Those
/// that were `asked` for stay: they are refused.
fn drop_unshared_ipc_defaults(
    req: &mut CreateContainerRequest,
    asked: &std::collections::BTreeMap<String, String>,
) {
    if req.ipc_mode != NsMode::Shareable {
        req.sysctls
            .retain(|k, _| asked.contains_key(k) || !crate::services::sandbox::of_ipc(k));
    }
}

impl ContainerService {
    /// What a sandbox made of `req` has: its configuration and its files,
    /// owned by the pod `pod`.  Nothing of it is a container.
    pub async fn sandbox_create(
        self: &Arc<Self>,
        pod: &str,
        mut req: CreateContainerRequest,
    ) -> ContainerResult<ContainerConfig> {
        let asked = req.sysctls.clone();
        self.prepared(&mut req)?;
        drop_unshared_ipc_defaults(&mut req, &asked);
        let _store = self.lock_store().await?;
        create::retry_on_level_taken(|| async {
            let made = Box::pin(self.sandbox_make_files(pod, req.clone())).await;
            if made.is_err() {
                self.sandbox_remove(pod).await;
            }
            made
        })
        .await
    }

    async fn sandbox_make_files(
        &self,
        pod: &str,
        mut req: CreateContainerRequest,
    ) -> ContainerResult<ContainerConfig> {
        options::check_dns(&req)?;
        if let Some(mode) = options::dns_conflict(&req) {
            return Err(ContainerError::InvalidArgument(format!(
                "conflicting options: dns and the network mode: {mode}"
            )));
        }
        if let Some(key) = unshared_ipc_sysctl(&req) {
            return Err(ContainerError::InvalidArgument(format!(
                "the sysctl `{key}` cannot be set in a pod whose members share no IPC namespace"
            )));
        }
        let userns = self
            .userns_manager
            .resolve(&UsernsRequest {
                mode: req.userns_mode.clone(),
                uidmap: req.uidmap.clone(),
                gidmap: req.gidmap.clone(),
                uid_mappings: req.uid_mappings.clone(),
                gid_mappings: req.gid_mappings.clone(),
                subuidname: req.subuidname.clone(),
                subgidname: req.subgidname.clone(),
                image_max_id: 0,
            })
            .await?;
        let userns_mode = match &userns.spec {
            UsernsSpec::Host => UsernsMode::Host,
            UsernsSpec::Container(_) | UsernsSpec::Ns(_) => {
                return Err(ContainerError::InvalidArgument(
                    "a pod cannot join a user namespace".into(),
                ))
            }
            _ if userns.mode == "custom" => UsernsMode::Custom,
            _ => UsernsMode::Private,
        };
        let (uid_mappings, gid_mappings) =
            (userns.uid_mappings.clone(), userns.gid_mappings.clone());
        // (the ranges are in use for as long as the pod is there, those a
        // member of `auto` is not given among them)
        if !uid_mappings.is_empty() || !gid_mappings.is_empty() {
            self.take_sandbox_ids(pod, &uid_mappings, &gid_mappings)
                .await?;
        }
        let hostname = if req.hostname.is_empty() {
            fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|h| h.trim().to_string())
                .unwrap_or_default()
        } else {
            req.hostname.clone()
        };
        for entry in &req.add_hosts {
            crate::services::etc_files::parse_extra_host(entry)
                .map_err(ContainerError::InvalidArgument)?;
        }
        let mut so = req.security_opt.clone();
        for o in &req.security_opts {
            so.apply(o).map_err(ContainerError::InvalidArgument)?;
        }
        let host_ns = req.pid_mode == NsMode::Host || req.ipc_mode == NsMode::Host;
        let (selinux, fresh_level) = self
            .selinux_config(
                &so,
                req.privileged,
                host_ns,
                None,
                req.preferred_selinux_level.as_deref(),
            )
            .await?;
        if let Some(level) = selinux
            .as_ref()
            .and_then(|s| s.level.as_deref().or(s.file_level.as_deref()))
        {
            let distinct: Option<fn(&str, &str) -> bool> =
                fresh_level.then_some(crate::container::selinux::level_taken);
            self.db.take_sandbox_level(pod, level, distinct).await?;
        }

        // keep-id: the user of the host, unless one is given (the members
        // that give none take it from here)
        let user = match userns.user.filter(|_| req.user.is_empty()) {
            Some((uid, gid)) => format!("{uid}:{gid}"),
            None => req.user.clone(),
        };
        let mut config = ContainerConfig {
            id: pod.to_string(),
            user,
            hostname,
            userns_mode,
            uid_mappings: uid_mappings.clone(),
            gid_mappings: gid_mappings.clone(),
            options: self
                .create_options(&req, !uid_mappings.is_empty(), false, false)
                .await?,
            selinux,
            privileged: req.privileged,
            sysctls: options::validate_sysctls(&req.sysctls, &req)?,
            resources: req.resources.as_ref().map(|r| ResourceConfig {
                shm_size: r.shm_size,
                ..Default::default()
            }),
            network_mode: req.network_mode.clone(),
            networks: req.networks.clone(),
            ..Default::default()
        };

        let net = self.network.plan(&create::net_request(&req, pod)?).await?;
        self.apply_default_dns(&net.etc, &mut req);
        let dir = self.make_bundle_dir(pod)?;
        self.db.net_add_sandbox(pod).await?;
        // (the drivers that are processes of their own make the interfaces,
        // and say their name server, as the sandbox starts, each time: its
        // resolv.conf is made then from the choices saved here)
        let etc = self.setup_etc_files(&dir, &config, &req, None, &net.etc, None)?;
        bundle::save_resolv_choices(&dir, &config, &req, &net.etc)?;
        if let (Some(uid), Some(gid)) = (
            velarx_base::idmap::to_parent(&uid_mappings, 0),
            velarx_base::idmap::to_parent(&gid_mappings, 0),
        ) {
            for m in &etc {
                crate::services::volcopy::chown_path(Path::new(&m.source), uid, gid)?;
            }
        }
        config.mounts = etc;
        self.relabel_mounts(&config, &dir).await?;
        // (what a runtime would set in the namespaces: the engine does, and
        // reads it where the runtime would)
        let spec = self.runtime.generate_spec_json(&config, &dir)?;
        crate::container::spec_file::write(&dir.join("config.json"), &spec)?;
        let ips = self.network.commit(pod, &net).await?;
        if !ips.is_empty() && !req.no_hosts {
            let hosts = self.hosts_content(&config, &req, &net.etc, &ips)?;
            self.rewrite_hosts(&dir, &hosts)?;
        } else if !req.no_hosts && net.spec.mode == Some(velarx_proto::workload::NetworkDriver::Cni)
        {
            // (a network that gives the address as it attaches, CNI's: the
            // names go on it then)
            let hosts = self.hosts_config(&config, &req, &net.etc, &[])?;
            config.hosts_names = hosts.container_names();
        }
        Ok(config)
    }

    /// Write the resolv.conf of the sandbox of `pod` for a start whose
    /// network driver gives the name server `dns`, or none: made again from
    /// what its create saved, not from what a start before left.
    pub(in crate::services) async fn sandbox_name_server(
        &self,
        pod: &str,
        dns: Option<std::net::Ipv4Addr>,
    ) {
        let dir = self.bundle_dir(pod);
        let done = tokio::task::spawn_blocking(move || -> ContainerResult<()> {
            let read = |f| fs::read_to_string(dir.join(f));
            // (none saved: the image's, the user's or the host's, as it is)
            let (Ok(own), Ok(driver)) = (
                read(bundle::ETC_RESOLV_OWN),
                read(bundle::ETC_RESOLV_DRIVER),
            ) else {
                return Ok(());
            };
            let text = resolv_at_start(&own, &driver, dns);
            bundle::edit_bundle_file(&dir, bundle::ETC_RESOLV, |_| text)
        })
        .await;
        if !matches!(done, Ok(Ok(()))) {
            warn!("Cannot put the name server of the network of the pod {pod} in its resolv.conf");
        }
        self.sandbox_resolv_copies(pod).await;
    }

    /// The copies of the resolv.conf of the sandbox of `pod` that the
    /// containers in its network namespace with a user namespace of their
    /// own were given (`inherited_etc`: they cannot share the file) made
    /// again from it: its members, and the containers of their own that
    /// join it.  A container's own mount, or the image's file, is no file
    /// of its bundle, and one that shares the file is the file.
    async fn sandbox_resolv_copies(&self, pod: &str) {
        use std::os::unix::fs::MetadataExt;
        let copies: Vec<PathBuf> = (self.sandbox_net_joiners(pod).await.into_iter())
            .map(|(dir, _)| dir)
            .collect();
        let dir = self.bundle_dir(pod);
        let done = tokio::task::spawn_blocking(move || -> ContainerResult<()> {
            let file = dir.join(bundle::ETC_RESOLV);
            let (Ok(text), Ok(meta)) = (fs::read_to_string(&file), fs::metadata(&file)) else {
                return Ok(());
            };
            // (each, whatever became of one before)
            let mut done = Ok(());
            for copy in copies {
                let same = fs::symlink_metadata(copy.join(bundle::ETC_RESOLV))
                    .map(|m| (m.dev(), m.ino()) == (meta.dev(), meta.ino()));
                if same.is_ok_and(|same| !same) {
                    let edited =
                        bundle::edit_bundle_file(&copy, bundle::ETC_RESOLV, |_| Some(text.clone()));
                    done = done.and(edited);
                }
            }
            done
        })
        .await;
        if !matches!(done, Ok(Ok(()))) {
            warn!("Cannot put the resolv.conf of the pod {pod} in those of its members");
        }
    }

    /// The bundles and configurations of the containers in the network
    /// namespace of the sandbox of `pod` (`--network container:POD`): its
    /// members, and the containers of their own that join it.
    async fn sandbox_net_joiners(&self, pod: &str) -> Vec<(PathBuf, ContainerConfig)> {
        let Some(mut members) = self.sandbox_pod(pod).await.map(|p| p.container_ids) else {
            return Vec::new();
        };
        match self.db.container_dependents(pod, "").await {
            Ok(joined) => members.extend(joined),
            Err(e) => warn!("The containers that join the pod {pod} are not listed: {e}"),
        }
        members.sort();
        members.dedup();
        let theirs = NetworkMode::Container(pod.to_string());
        let mut found = Vec::new();
        for id in members {
            let Ok(rec) = self.db.get_container_by_id(&id).await else {
                continue;
            };
            match serde_json::from_str::<ContainerConfig>(&rec.config) {
                Ok(c) if c.network_mode == theirs => found.push((self.bundle_dir(&id), c)),
                _ => {}
            }
        }
        found
    }

    /// The /etc/hosts of their own of the containers in the network
    /// namespace of the sandbox of `pod` (with a user namespace of their own,
    /// or an --add-host) with their names on the address the sandbox has in
    /// its file, as a CNI network gave it at its start (`hosts_names`).
    pub(in crate::services) async fn sandbox_hosts_copies(&self, pod: &str) {
        let copies: Vec<(PathBuf, String)> = (self.sandbox_net_joiners(pod).await.into_iter())
            .filter_map(|(dir, c)| Some((dir, c.hosts_names?)))
            .collect();
        if !copies.is_empty() {
            self.sandbox_hosts_copy(pod, copies).await;
        }
    }

    /// The same, for the bundles and names of `copies`.
    pub(super) async fn sandbox_hosts_copy(&self, pod: &str, copies: Vec<(PathBuf, String)>) {
        use std::os::unix::fs::MetadataExt;
        let Some(names) = self
            .sandbox_config_of(pod)
            .await
            .and_then(|c| c.hosts_names)
        else {
            return;
        };
        let file = self.bundle_dir(pod).join(bundle::ETC_HOSTS);
        let done = tokio::task::spawn_blocking(move || -> ContainerResult<()> {
            let (Ok(text), Ok(meta)) = (fs::read_to_string(&file), fs::metadata(&file)) else {
                return Ok(());
            };
            let Some(ip) = crate::services::HostsConfig::address_of(&text, &names) else {
                return Ok(());
            };
            // (each, whatever became of one before; one that shares the
            // file of the sandbox is that file)
            let mut done = Ok(());
            for (copy, own) in copies {
                let same = fs::symlink_metadata(copy.join(bundle::ETC_HOSTS))
                    .map(|m| (m.dev(), m.ino()) == (meta.dev(), meta.ino()));
                if same.is_ok_and(|same| !same) {
                    let edited = bundle::edit_bundle_file(&copy, bundle::ETC_HOSTS, |c| {
                        crate::services::HostsConfig::with_names_on(c, &own, &ip)
                    });
                    done = done.and(edited);
                }
            }
            done
        })
        .await;
        if !matches!(done, Ok(Ok(()))) {
            warn!("Cannot put the address of the pod {pod} in the /etc/hosts of its members");
        }
    }

    /// Record the ids of the user namespace of the sandbox of `pod` as
    /// taken.
    async fn take_sandbox_ids(
        &self,
        pod: &str,
        uids: &[IdMapping],
        gids: &[IdMapping],
    ) -> ContainerResult<()> {
        let range = |m: Option<&IdMapping>| m.map_or((0, 0), |m| (m.host_id, m.size));
        for i in 0..uids.len().max(gids.len()) {
            let ((uid_start, uid_count), (gid_start, gid_count)) =
                (range(uids.get(i)), range(gids.get(i)));
            self.db
                .insert_userns_allocation(&velarx_db::UsernsAllocation {
                    id: format!("{pod}.{i}"),
                    label: Some("pod".into()),
                    uid_start,
                    uid_count,
                    gid_start,
                    gid_count,
                    container_id: None,
                    created_at: chrono::Utc::now().to_rfc3339(),
                })
                .await?;
        }
        Ok(())
    }

    /// Remove what is left of the sandbox of the pod `pod`: its network,
    /// what it took and its files.  Its namespaces are gone first
    /// (`sandbox_close`).  Best effort: when the network
    /// is not released what it took stays, with the record of its
    /// namespaces, for the sweep of what no pod names to try again; its
    /// descriptors go with the pod all the same, and its published ports
    /// stay reserved until the network is released: a pod that bound one
    /// would not get what the rules left send to the old address.
    pub async fn sandbox_remove(&self, pod: &str) {
        // (only a network whose setup began and was not released since: the
        // drivers are not asked to detach what they never prepared, or what
        // a stop detached)
        let marker = self.sandbox_setup_marker(pod);
        let began = crate::off_thread(move || marker.try_exists()).await;
        if !matches!(began, Ok(false)) {
            if let Err(e) = self.network.teardown(pod).await {
                warn!("The network of the pod {pod} is not released: {e}");
                self.sandbox_strand(pod);
                return;
            }
        }
        self.sandbox_give_back(pod).await;
        self.sandbox_drop(pod).await;
        let dirs = [self.bundle_dir(pod), self.mon_dir(pod)];
        let removed = crate::off_thread(move || {
            dirs.iter()
                .try_for_each(|d| velarx_runtime::settle::remove::remove_tree(d))
        })
        .await;
        if let Err(e) = removed {
            warn!("Cannot remove the files of the sandbox of the pod {pod}: {e}");
        }
    }

    /// The containers that join the namespaces of the sandbox of the pod
    /// `pod`: themselves, or as those of a container that joins them.
    pub async fn sandbox_dependents(&self, pod: &str) -> ContainerResult<Vec<String>> {
        let mut found: Vec<String> = Vec::new();
        let mut next = self.db.container_dependents(pod, "").await?;
        while let Some(id) = next.pop() {
            if found.contains(&id) {
                continue;
            }
            let rec = match self.db.get_container_by_id(&id).await {
                Ok(rec) => rec,
                // (removed: it is in no namespace)
                Err(velarx_types::DbError::NotFound(_)) => continue,
                // (one that cannot be looked at is one: the sandbox stays)
                Err(_) => {
                    found.push(id);
                    continue;
                }
            };
            let reached = match serde_json::from_str::<ContainerConfig>(&rec.config) {
                Ok(config) => self.sandbox_reached(&config).await?,
                Err(_) => Some(pod.to_string()),
            };
            if reached.as_deref() != Some(pod) {
                continue;
            }
            next.extend(
                self.db
                    .container_dependents(&rec.id, rec.name.as_deref().unwrap_or(""))
                    .await?,
            );
            found.push(id);
        }
        Ok(found)
    }

    /// The pod whose sandbox has the namespace `kind` of `target` (a pod or
    /// a container): the pod itself, or the one a container reaches whose
    /// namespace of that kind is that of another (`container:`), and so on.
    pub(in crate::services) async fn sandbox_through(
        &self,
        kind: Kind,
        target: &str,
    ) -> ContainerResult<Option<String>> {
        let mut target = target.to_string();
        for _ in 0..JOIN_CHAIN {
            if self.sandbox_config_of(&target).await.is_some() {
                return Ok(Some(target));
            }
            let rec = match self.db.get_container(&target).await {
                Ok(rec) => rec,
                Err(velarx_types::DbError::NotFound(_)) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let config: ContainerConfig = serde_json::from_str(&rec.config)?;
            let next = joined_targets(&config)
                .into_iter()
                .find(|(k, _)| *k == kind)
                .and_then(|(_, t)| t.map(str::to_string));
            match next {
                Some(next) => target = next,
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    /// The pod whose sandbox has a namespace the container of `config`
    /// joins, itself or through other containers.
    pub(in crate::services) async fn sandbox_reached(
        &self,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<String>> {
        let mut found: Option<String> = None;
        for (kind, target) in joined_targets(config) {
            let Some(target) = target else {
                continue;
            };
            if let Some(pod) = self.sandbox_through(kind, target).await? {
                if found.as_deref().is_some_and(|f| f != pod) {
                    return Err(ContainerError::InvalidArgument(
                        "the namespaces the container joins are those of one pod's sandbox".into(),
                    ));
                }
                found = Some(pod);
            }
        }
        Ok(found)
    }

    /// The members of the pod `pod` and the containers of their own that
    /// join its sandbox, as [`Self::sandbox_dependent`] counts them: those
    /// whose monitors may hold what the sandbox has (its `/dev/shm`).
    /// An error when they cannot be listed.
    pub(in crate::services) async fn sandbox_joiners(
        &self,
        pod: &str,
    ) -> ContainerResult<Vec<String>> {
        let mut ids = (self.sandbox_pod_read(pod).await?)
            .map(|p| p.container_ids)
            .unwrap_or_default();
        ids.extend(self.sandbox_dependents(pod).await?);
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    /// Give back what the sandbox of the pod `pod` took in the database: its
    /// ids, its SELinux level, its addresses and ports.
    pub(in crate::services) async fn sandbox_give_back(&self, pod: &str) {
        if let Err(e) = self.db.delete_sandbox_ids(pod).await {
            warn!("The ids of the pod {pod} are not given back: {e}");
        }
        if let Err(e) = self.db.drop_sandbox_level(pod).await {
            warn!("The SELinux level of the pod {pod} is not given back: {e}");
        }
        if let Err(e) = self.db.net_remove_sandbox(pod).await {
            warn!("The network of the pod {pod} is not forgotten: {e}");
        }
    }

    /// The lock of the sandbox of the pod `pod` ([`SandboxGate`]).
    pub(in crate::services) async fn sandbox_gate(
        &self,
        pod: &str,
    ) -> ContainerResult<SandboxGate> {
        let store = velarx_runtime::pods::store::PodStore {
            dir: self.root_dir.join("pods"),
        };
        let at = pod.to_string();
        let lock = crate::off_thread(move || {
            store
                .lock_file(&at, "sandbox.lock")
                .map_err(std::io::Error::other)
        })
        .await
        .map_err(ContainerError::Io)?;
        Ok(SandboxGate {
            pod: pod.to_string(),
            direct: true,
            _lock: lock,
        })
    }

    /// What depends on the sandbox of the pod of `gate`, whose members are
    /// `members`: the first of them, or of the containers of its own that
    /// join it, that may be in its namespaces or be put in them by its
    /// monitor ([`keeps_sandbox`]).  None: the sandbox can go.  The one rule
    /// of every stop, removal and remake of a sandbox: under its lock, which
    /// what makes a dependent (a create that joins it, an init, a start, a
    /// restore, a staging) holds until the dependent is recorded, so that
    /// none comes between this look and what the caller does.  What cannot
    /// be looked at is a dependent: the sandbox stays.
    pub(in crate::services) async fn sandbox_dependent(
        &self,
        gate: &SandboxGate,
        members: &[String],
    ) -> Option<String> {
        let mut ids = members.to_vec();
        match self.sandbox_dependents(gate.pod()).await {
            Ok(joined) => ids.extend(joined),
            Err(e) => return Some(format!("a container that joins it (not listed: {e})")),
        }
        ids.sort();
        ids.dedup();
        for id in ids {
            let state = match self.db.get_container_by_id(&id).await {
                Ok(rec) => rec.state,
                // (removed: it is in no namespace)
                Err(velarx_types::DbError::NotFound(_)) => continue,
                Err(e) => return Some(format!("{id} (its record is not read: {e})")),
            };
            if keeps_sandbox(state, self.monitor_status(&id).await.as_ref()) {
                return Some(id);
            }
        }
        None
    }

    /// The pod `id`, if it has a sandbox.
    async fn sandbox_pod(&self, id: &str) -> Option<velarx_runtime::pods::store::Pod> {
        let store = velarx_runtime::pods::store::PodStore {
            dir: self.root_dir.join("pods"),
        };
        let id = id.to_string();
        let pod = crate::off_thread(move || store.read(&id).map_err(std::io::Error::other))
            .await
            .ok()??;
        pod.sandbox.is_some().then_some(pod)
    }

    /// The pod `id`, if it has a sandbox; an error when its record cannot be
    /// read (what it says is not known).
    pub(in crate::services) async fn sandbox_pod_read(
        &self,
        id: &str,
    ) -> ContainerResult<Option<velarx_runtime::pods::store::Pod>> {
        let store = velarx_runtime::pods::store::PodStore {
            dir: self.root_dir.join("pods"),
        };
        let id = id.to_string();
        let pod = crate::off_thread(move || store.read(&id).map_err(std::io::Error::other))
            .await
            .map_err(ContainerError::Io)?;
        Ok(pod.filter(|p| p.sandbox.is_some()))
    }

    /// The configuration of the sandbox of the pod `id`, if it has one.
    pub(in crate::services) async fn sandbox_config_of(&self, id: &str) -> Option<ContainerConfig> {
        self.sandbox_pod(id).await?.sandbox.map(|c| *c)
    }

    /// Whether a stop of the sandbox of the pod `id` did not end
    /// (`Pod::closing`).
    pub(in crate::services) async fn sandbox_is_closing(&self, id: &str) -> bool {
        self.sandbox_pod(id).await.is_some_and(|p| p.closing)
    }

    /// Whether the start of the pod `id` was recorded (it runs, or it is
    /// paused) and no stop of its sandbox is under way: what a start that
    /// was not recorded left, the engine ended in it, may be half set up.
    pub(in crate::services) async fn sandbox_is_up(&self, id: &str) -> bool {
        use velarx_runtime::pods::store::PodState;
        self.sandbox_pod(id)
            .await
            .is_some_and(|p| !p.closing && matches!(p.state, PodState::Running | PodState::Paused))
    }

    /// Whether the pod `id` is being removed: a container does not start in
    /// the namespaces of its sandbox from the moment it is.
    pub(in crate::services) async fn sandbox_is_removed(&self, id: &str) -> bool {
        self.sandbox_pod(id).await.is_some_and(|p| p.removing)
    }

    /// Refuse a container made to join the namespaces of the sandbox of a pod
    /// that is being removed: the removal gives back what it took.
    /// The locks of those sandboxes, held by the create until its record is
    /// written: a removal that looks for the containers that join them
    /// comes before (the create is refused) or after (it finds this one).
    pub(in crate::services) async fn check_sandbox_joins(
        &self,
        req: &CreateContainerRequest,
    ) -> ContainerResult<Vec<SandboxGate>> {
        let mut targets = Vec::new();
        if let NetworkMode::Container(t) = &req.network_mode {
            targets.push((Kind::Net, t));
        }
        for (kind, mode) in [(Kind::Ipc, &req.ipc_mode), (Kind::Uts, &req.uts_mode)] {
            if let NsMode::Container(t) = mode {
                targets.push((kind, t));
            }
        }
        if let UsernsChoice::Container(t) = &req.userns_mode {
            targets.push((Kind::User, t));
        }
        let mut pods = Vec::new();
        for (kind, target) in targets {
            if let Some(pod) = self.sandbox_through(kind, target).await? {
                pods.push(pod);
            }
        }
        pods.sort();
        pods.dedup();
        if pods.len() > 1 {
            return Err(ContainerError::InvalidArgument(
                "the namespaces the container joins are those of one pod's sandbox".into(),
            ));
        }
        let mut gates = Vec::new();
        for pod in pods {
            gates.push(self.sandbox_gate(&pod).await?);
            if self.sandbox_is_removed(&pod).await {
                return Err(ContainerError::InvalidArgument(format!(
                    "the pod {pod}, whose namespaces the container joins, is being removed"
                )));
            }
        }
        Ok(gates)
    }

    /// What a container that shares with `target` looks at: the record of
    /// that container, or, for the id of a pod with no infra container, one
    /// made of the configuration of its sandbox, which the store has none of.
    pub(in crate::services) async fn share_target(
        &self,
        target: &str,
    ) -> ContainerResult<ContainerRecord> {
        // (an exact id first, a container's then a pod's, and a name last: a
        // container may be named as the id of a pod)
        if let Ok(rec) = self.db.get_container_by_id(target).await {
            return Ok(rec);
        }
        let Some(config) = self.sandbox_config_of(target).await else {
            return self.db.get_container(target).await.map_err(|e| match e {
                velarx_types::DbError::NotFound(_) => ContainerError::NotFound(target.to_string()),
                e => e.into(),
            });
        };
        Ok(ContainerRecord {
            id: config.id.clone(),
            config: serde_json::to_string(&config)?,
            state: if self.sandbox(target).is_some() {
                RecordState::Running
            } else {
                RecordState::Created
            },
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_wire::monitor::proto::Status;

    fn monitor(state: &str, restarting: bool) -> Status {
        let restarting = restarting.then(|| serde_json::json!({"code": 1, "finished_ns": 1}));
        serde_json::from_value(serde_json::json!({
            "state": state,
            "pid": null,
            "started_ns": null,
            "exit": null,
            "restarting": restarting,
        }))
        .unwrap()
    }

    #[test]
    fn a_default_sysctl_never_stands_for_the_one_a_pod_asks_for() {
        let made = |mode: NsMode, asked: &[&str]| {
            let sysctls = |l: &[&str]| -> std::collections::BTreeMap<_, _> {
                l.iter().map(|k| (k.to_string(), "1".to_string())).collect()
            };
            let asked = sysctls(asked);
            let mut req = CreateContainerRequest {
                ipc_mode: mode,
                sysctls: sysctls(&["kernel.msgmax", "net.ipv4.ip_default_ttl"]),
                ..Default::default()
            };
            req.sysctls.extend(asked.clone());
            drop_unshared_ipc_defaults(&mut req, &asked);
            let refused = unshared_ipc_sysctl(&req).map(str::to_string);
            (req.sysctls.into_keys().collect::<Vec<_>>(), refused)
        };
        let ttl = "net.ipv4.ip_default_ttl".to_string();
        assert_eq!(made(NsMode::Default, &[]), (vec![ttl.clone()], None));
        // (msgmax sorts before it)
        let shmmax = "kernel.shmmax".to_string();
        assert_eq!(
            made(NsMode::Default, &["kernel.shmmax"]),
            (vec![shmmax.clone(), ttl.clone()], Some(shmmax))
        );
        let (all, refused) = made(NsMode::Shareable, &[]);
        assert_eq!((all.len(), refused), (2, None));
    }

    /// The name server a driver gives at a start replaces those of the
    /// resolv.conf of the sandbox, the rest stays.
    #[test]
    fn the_name_server_of_a_start_replaces_that_of_the_create() {
        let dns = "10.9.0.1".parse().unwrap();
        let text = "search a.example\nnameserver 10.8.0.1\noptions ndots:2\n";
        assert_eq!(
            with_name_server(text, dns).unwrap(),
            "search a.example\nnameserver 10.9.0.1\noptions ndots:2\n"
        );
        assert_eq!(with_name_server("options ndots:2\n", dns), None);
    }

    /// Each start writes the resolv.conf of the sandbox again: the server
    /// of the driver of now, or the one of no driver (not one a start
    /// before left), also into a file that names no server.
    #[test]
    fn a_start_writes_the_resolv_conf_of_its_driver_or_of_none() {
        let own = "search a.example\nnameserver 10.0.2.3\n";
        let driver = "search a.example\nnameserver 0.0.0.0\noptions ndots:2\n";
        let dns = "10.9.0.1".parse().unwrap();
        assert_eq!(
            resolv_at_start(own, driver, Some(dns)).unwrap(),
            "search a.example\nnameserver 10.9.0.1\noptions ndots:2\n"
        );
        assert_eq!(resolv_at_start(own, driver, None).unwrap(), own);
        assert_eq!(
            resolv_at_start("options ndots:1\n", driver, None).unwrap(),
            "options ndots:1\n"
        );
    }

    /// A sysctl of an IPC namespace is refused for a sandbox that makes
    /// none: its members share no IPC namespace, or that of the host.
    #[test]
    fn a_sandbox_that_makes_no_ipc_namespace_has_no_ipc_sysctl() {
        let req = |ipc_mode, key: &str| CreateContainerRequest {
            ipc_mode,
            sysctls: [(key.to_string(), "1".to_string())].into(),
            ..Default::default()
        };
        for key in ["kernel.shmmax", "fs.mqueue.msg_max", "kernel/sem"] {
            assert_eq!(unshared_ipc_sysctl(&req(NsMode::Default, key)), Some(key));
            assert_eq!(unshared_ipc_sysctl(&req(NsMode::Host, key)), Some(key));
            assert_eq!(unshared_ipc_sysctl(&req(NsMode::Shareable, key)), None);
        }
        assert_eq!(
            unshared_ipc_sysctl(&req(NsMode::Default, "net.ipv4.ip_forward")),
            None
        );
    }

    /// What keeps a sandbox: a container its record says is in it, or one
    /// its monitor has in it or puts in it again (a restart by its policy,
    /// which the record says ended), whatever the record says.
    #[test]
    fn a_sandbox_is_kept_by_what_the_record_or_the_monitor_says() {
        for state in [
            RecordState::Running,
            RecordState::Paused,
            RecordState::Initialized,
        ] {
            assert!(keeps_sandbox(state, None), "{state}");
        }
        for state in [
            RecordState::Created,
            RecordState::Stopped,
            RecordState::Exited,
        ] {
            assert!(!keeps_sandbox(state, None), "{state}");
            assert!(!keeps_sandbox(state, Some(&monitor("exited", false))));
            assert!(keeps_sandbox(state, Some(&monitor("exited", true))));
            for runs in ["created", "running", "paused", "stopping"] {
                assert!(keeps_sandbox(state, Some(&monitor(runs, false))), "{runs}");
            }
        }
    }
}
