// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::container::PinnedImage;
use velarx_base::sync::Locked;
use velarx_lazy_policy_core as lazy_core;
use velarx_lock_core::store::{create_verdict, Create};
use velarx_proto::health::{Healthcheck, OnFailure};

/// What a create that fails halfway made and must undo.  The cleanup is
/// async, so it cannot be a `Drop`.
#[derive(Default)]
pub(super) struct CreateUndo {
    /// The volumes made for a container that was not created.
    volumes: Vec<String>,
    /// The bundle and the writable layer.
    writable: Option<Writable>,
    /// The container and its network setup, prepared by drivers that are
    /// processes of their own.
    remote: Option<(String, velarx_netdetach::spec::NetSpec)>,
}

impl CreateUndo {
    async fn rollback(self, svc: &ContainerService) {
        // What those drivers made for a container that was not created
        if let Some((id, spec)) = &self.remote {
            svc.network.release_remote(id, spec).await;
        }
        if let Some(writable) = self.writable {
            // What a create that failed halfway mounted and made.
            let (driver, b) = (svc.storage().clone(), writable.bundle().to_path_buf());
            let removed = crate::off_thread(move || {
                if !velarx_runtime::settle::mounts::detach_mounts_below(&b) {
                    warn!("{} stays mounted: the bundle is kept", b.display());
                    Ok(false)
                } else {
                    if let Err(e) = driver.writable_remove(&writable) {
                        warn!("Cannot remove the writable layer of {}: {e}", writable.id());
                    }
                    match velarx_base::tree::remove_dir_all_confined(&b) {
                        Ok(()) => Ok(true),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                        Err(e) => {
                            warn!("Cannot remove {}: {e}", b.display());
                            Ok(false)
                        }
                    }
                }
            })
            .await;
            // (a bundle that stays mounted, or that cannot be removed, is not removed)
            if removed.is_ok_and(|removed| removed) {
                velarx_lock_core::traced!(did_claim(velarx_lock_core::claim::Op::RemoveBundle));
            }
        }
        // The volumes made for a container that was not created, unless a
        // container uses them: the volumes lock was let go, and another
        // create may have found one since (the volume of a name, or the
        // anonymous one of an id another create of that id claimed).
        for v in self.volumes {
            match svc.volume_service.remove(&v, false).await {
                Ok(()) | Err(VolumeError::InUse(_)) => {}
                Err(e) => warn!("Could not remove the volume {v} of a failed create: {e}"),
            }
        }
    }
}

/// The lock of the store, held shared by a create (a process that has none
/// to hold, an engine with no `store_lock`, holds nothing); its release is
/// noted for the replay of the steps through `velarx_lock_core` (a test
/// with the feature `trace`), as the release of the volumes lock is.
struct StoreShared {
    held: Option<velarx_storage::StoreHeld>,
}

impl StoreShared {
    fn new(held: Option<velarx_storage::StoreHeld>) -> Self {
        if held.is_some() {
            velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Lock(
                velarx_lock_core::volume::Lock::Storage,
                velarx_lock_core::Mode::Shared
            )));
        }
        Self { held }
    }
}

impl Drop for StoreShared {
    fn drop(&mut self) {
        if self.held.is_some() {
            velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Unlock(
                velarx_lock_core::volume::Lock::Storage
            )));
        }
    }
}

/// How many attempts a create makes when its SELinux level is taken by
/// another create at the same time: each picks a level again.
const LEVEL_ATTEMPTS: u32 = 8;

/// Run `attempt` (which undoes what it made when it fails) until it does
/// not fail with a taken SELinux level, at most `LEVEL_ATTEMPTS` times.
/// The store is locked shared: creates run at the same time and one may
/// record the level another chose.  That is rare and the next pick is
/// another level, so the create is made again, from nothing.
pub(super) async fn retry_on_level_taken<T, F, Fut>(mut attempt: F) -> ContainerResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ContainerResult<T>>,
{
    for _ in 0..LEVEL_ATTEMPTS {
        velarx_lock_core::traced!(again_claim());
        match attempt().await {
            Err(ContainerError::Database(velarx_types::DbError::LevelTaken(_))) => {}
            result => return result,
        }
    }
    Err(ContainerError::LevelsTaken(LEVEL_ATTEMPTS))
}

/// What `req` asks of the network for `owner`, a container or the sandbox
/// of a pod.
pub(super) fn net_request(
    req: &CreateContainerRequest,
    owner: &str,
) -> ContainerResult<crate::network::engine::NetRequest> {
    Ok(crate::network::engine::NetRequest {
        name: req.name.clone().unwrap_or_default(),
        network_mode: req.network_mode.clone(),
        networks: req.networks.clone(),
        ports: req
            .ports
            .iter()
            .map(|p| {
                velarx_wire::addr::PortSpec::single(
                    &p.host_ip,
                    p.host_port,
                    p.container_port,
                    &p.protocol,
                )
            })
            .collect::<Result<_, _>>()
            .map_err(|e| {
                ContainerError::Network(velarx_netkernel::error::NetworkError::InvalidConfig(e))
            })?,
        ip: req.ip_address.clone(),
        ip6: req.ip6_address.clone(),
        mac: req.mac_address.clone(),
        aliases: req.network_aliases.clone(),
        implicit_aliases: std::iter::once(owner.chars().take(12).collect())
            .chain(Some(req.hostname.clone()))
            .collect(),
        annotations: req.annotations.clone().into_iter().collect(),
        cni_annotations: req.cni_annotations.clone(),
        cni_ip_ranges: req.cni_ip_ranges.clone(),
    })
}

/// The refusal of a name that a container has.
fn name_in_use(name: &str, by: &str) -> String {
    format!(
        "creating container storage: the container name \"{name}\" is already in use by {by}. You have to remove that container to be able to reuse that name: that name is already in use"
    )
}

impl ContainerService {
    /// The request made ready to create a container from: its name checked,
    /// the cgroups mode it has.
    pub(super) fn prepared(&self, req: &mut CreateContainerRequest) -> ContainerResult<()> {
        if let Some(name) = &req.name {
            let bare = name.strip_prefix('/').unwrap_or(name);
            if !valid_container_name(bare) {
                return Err(ContainerError::InvalidArgument(
                    "running container create option: names must match [a-zA-Z0-9][a-zA-Z0-9_.-]*: invalid argument"
                        .into(),
                ));
            }
            req.name = Some(bare.to_string());
        }
        // (`[containers] cgroups` of the configuration; an explicit mode wins,
        // and the RUN containers of a build do not take it: buildah does not)
        if req.cgroups.is_unset() && req.build_hold.is_none() {
            req.cgroups = self.default_cgroups;
        }
        self.apply_defaults(req)?;
        self.resolve_cpu_tuning(req)?;
        self.resolve_cgroups(
            &mut req.cgroups,
            &mut req.cgroup_mode,
            req.cgroup_parent.as_deref(),
        )
        .map_err(ContainerError::InvalidArgument)
    }

    /// Make the bundle directory of `id`, the engine's only; it is the claim
    /// on the id: who finds it made has lost.
    pub(super) fn make_bundle_dir(&self, id: &str) -> ContainerResult<PathBuf> {
        let bundle_path = self.bundle_dir(id);
        if let Some(parent) = bundle_path.parent() {
            fs::create_dir_all(parent)?;
        }
        match fs::create_dir(&bundle_path) {
            Ok(()) => {
                velarx_lock_core::traced!(saw_claim(|s| s.bundle_free = Some(true)));
                velarx_lock_core::traced!(did_claim(velarx_lock_core::claim::Op::ClaimBundle));
                // (the bundle is what the create makes of its own, for the store program)
                velarx_lock_core::traced!(did_store(velarx_lock_core::store::Op::MakeDir));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                velarx_lock_core::traced!(saw_claim(|s| s.bundle_free = Some(false)));
                return Err(ContainerError::AlreadyExists(format!(
                    "container already exists: {id}"
                )));
            }
            Err(e) => return Err(e.into()),
        }
        use std::os::unix::fs::PermissionsExt;
        // (their requests, images of checkpoints, secrets' sources: the
        // engine's only)
        if let Some(parent) = bundle_path.parent() {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        // the bundle is the base of a `directory` plan, which the monitor
        // refuses when its group or others can write it: a umask of 002 (a
        // user private group) must not make it so
        let mode = fs::metadata(&bundle_path)?.permissions().mode() & 0o7777;
        if mode & 0o022 != 0 {
            fs::set_permissions(&bundle_path, fs::Permissions::from_mode(mode & !0o022))?;
        }
        Ok(bundle_path)
    }

    pub async fn create(
        self: &Arc<Self>,
        mut req: CreateContainerRequest,
    ) -> ContainerResult<String> {
        velarx_base::trace::point("create start");
        self.prepared(&mut req)?;
        // (a step of a build that ended is not made: nothing would remove
        // it but a prune)
        if let Some(hold) = &req.build_hold {
            if !self.image_service.build_hold_live(hold)? {
                return Err(ContainerError::InvalidArgument(format!(
                    "the hold of the build {} ended",
                    velarx_types::printable(hold)
                )));
            }
        }
        // (the container it replaces goes before the locks of the sandboxes
        // it joins are taken: its removal waits for a start of it, which
        // may wait for one of them.  One that takes the name meanwhile is
        // in the way, not replaced under them)
        let mut store = None;
        if std::mem::take(&mut req.replace) {
            if let Some(name) = &req.name {
                if let Ok(old) = self.db.get_container(name).await {
                    // (the store from the look at its image on, as below: a
                    // removal of the image waits for the row of the new one)
                    store = Some(StoreShared::new(self.lock_store().await?));
                    // (only for a create that can be made: what it is
                    // refused for before it makes anything, refuses it
                    // before the container it replaces goes)
                    self.check_replacement(&req, &old.id).await?;
                    info!("Replacing the container {name}");
                    // (the one looked at: the name may be another's by now)
                    match self.delete(&old.id, true).await {
                        Ok(()) | Err(ContainerError::NotFound(_)) => {}
                        Err(ContainerError::Database(e)) if e.is_not_found() => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        let _joins = self.check_sandbox_joins(&req).await?;
        // The store is held shared from here to the end, not narrowed to
        // the read of the image and the commit of the layers: from the
        // first thing the create makes (the bundle, a volume, the root of
        // the container) to its row nothing names it, and a collection
        // (exclusive) or `sweep_unowned` (try-exclusive) that came in
        // between would take it for a leftover; the order store, then
        // volumes, that the proofs of `velarx-lock-core` rest on needs the
        // store held where the volumes are.  Shared holders never wait for
        // each other.
        let _store = match store {
            Some(held) => held,
            None => StoreShared::new(self.lock_store().await?),
        };
        let image_name = req.image.clone();
        let result = retry_on_level_taken(|| async {
            let mut undo = CreateUndo::default();
            // (boxed: the future of a create is large, and the stack of a
            // thread that polls it is not)
            let result = Box::pin(self.create_inner(req.clone(), &mut undo, None)).await;
            if result.is_err() {
                undo.rollback(self).await;
            }
            result
        })
        .await;
        // (a storage error: if a layer of the image lost its EROFS image, the
        // layer is marked incomplete and the error says so; only this path
        // looks)
        let result = match result {
            Err(ContainerError::Image(velarx_types::ImageError::Storage(why))) => Err(self
                .damaged_image(&image_name)
                .await
                .unwrap_or(ContainerError::Image(velarx_types::ImageError::Storage(
                    why,
                )))),
            other => other,
        };
        if let Ok(id) = &result {
            self.notify_action_of(id, "create", Vec::new()).await;
        }
        velarx_base::trace::point("create end");
        result
    }

    /// What a create of `req` would make, and does not make: everything it
    /// made is undone.
    pub async fn preview(
        self: &Arc<Self>,
        mut req: CreateContainerRequest,
    ) -> ContainerResult<super::nri::Previewed> {
        self.prepared(&mut req)?;
        let _store = self.lock_store().await?;
        let (spec, image_id) = retry_on_level_taken(|| async {
            let mut undo = CreateUndo::default();
            let mut seen = None;
            let result = Box::pin(self.create_inner(req.clone(), &mut undo, Some(&mut seen))).await;
            undo.rollback(self).await;
            result.map(|_| seen.expect("a preview stops with the configuration"))
        })
        .await?;
        let draft = super::nri::draft_of(&spec, &image_id);
        Ok(super::nri::Previewed {
            spec,
            image_id,
            draft,
        })
    }

    pub(super) async fn create_inner(
        self: &Arc<Self>,
        mut req: CreateContainerRequest,
        undo: &mut CreateUndo,
        preview: Option<&mut Option<(serde_json::Value, String)>>,
    ) -> ContainerResult<String> {
        check_request(&req)?;

        if let Some(handler) = self.handler(req.runtime.as_deref().unwrap_or_default()) {
            for (k, v) in &handler.default_annotations {
                req.annotations
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
        }

        // (before the network of the host is taken for that of a container
        // that has it)
        let joins = req.joins_network_of_container();
        self.resolve_joined_network(&mut req).await?;
        let network_mode = req.network_mode.clone();

        let mut rootfs_dir = req
            .rootfs
            .then(|| crate::container::RootfsDir::parse(&req.image))
            .transpose()
            .map_err(ContainerError::InvalidArgument)?;
        let image = if rootfs_dir.is_some() {
            self.rootfs_image().await?
        } else {
            let (image, staged) = self.image_for_create(&req).await?;
            velarx_base::trace::point("create image");
            self.verify_signatures(&req, &image, staged.as_ref())
                .await?;
            velarx_base::trace::point("create signatures");
            if image.is_lazy {
                // (the monitor of the container fetches the files, the ones
                // the container asks for first; a progressive pull is
                // completed in the background, an on-demand one is not)
                info!("Running with an image being pulled: files will be fetched on-demand");
            }
            // (the program of the container and what its loader reads come
            // while the container is made)
            // (an on-demand pull fetches what the container reads: not the
            // program ahead of it, nor its libraries)
            let ahead = staged.as_ref().filter(|pull| {
                self.image_service
                    .pull_policy(&pull.id)
                    .may_fetch(velarx_proto::lazy::Reason::Program)
            });
            if let Some(pull) = ahead {
                let config: velarx_types::OciConfig = serde_json::from_str(&image.config)?;
                let (entrypoint, command) = process_args(&req, &config.config);
                if let Some(program) = entrypoint.into_iter().chain(command).next() {
                    let path = (req.env.iter().chain(&config.config.env))
                        .find_map(|e| e.strip_prefix("PATH="))
                        .map(str::to_string);
                    self.image_service.fetch_program(pull, program, path);
                }
            }
            image
        };

        let container_id = req
            .id
            .clone()
            .or_else(super::super::scope::early_id)
            .unwrap_or_else(new_id);

        if self.db.get_container(&container_id).await.is_ok() {
            return Err(ContainerError::AlreadyExists(format!(
                "container already exists: {container_id}"
            )));
        }

        if let Some(name) = &req.name {
            if let Ok(old) = self.db.get_container(name).await {
                if !req.replace {
                    return Err(ContainerError::AlreadyExists(name_in_use(name, &old.id)));
                }
                info!("Replacing the container {name}");
                self.delete(name, true).await?;
            }
        }

        // (the images of the layers say what a container needs)
        let layers = if rootfs_dir.is_some() {
            Vec::new()
        } else {
            self.image_layers(&image).await?
        };

        // The image is read through one view for the whole create (a mount
        // of it for a driver that has no tables of contents to read), dropped
        // when the create ends.
        let _image_view = (rootfs_dir.is_none() && !layers.is_empty())
            .then(|| self.image_view(&layers))
            .transpose()?;

        // The user namespace: its mappings, and a range reserved until the
        // container is in the database.
        let image_max_id = if matches!(req.userns_mode, UsernsChoice::Auto(_)) {
            self.image_max_id(&layers)?
        } else {
            0
        };
        let mut userns = self
            .userns_manager
            .resolve(&UsernsRequest {
                mode: req.userns_mode.clone(),
                uidmap: req.uidmap.clone(),
                gidmap: req.gidmap.clone(),
                uid_mappings: req.uid_mappings.clone(),
                gid_mappings: req.gid_mappings.clone(),
                subuidname: req.subuidname.clone(),
                subgidname: req.subgidname.clone(),
                image_max_id,
            })
            .await?;
        let mut userns_path = None;
        let userns_mode = match &userns.spec {
            UsernsSpec::Host => UsernsMode::Host,
            UsernsSpec::Container(target) => {
                let (id, path, uid, gid) = self.userns_of_container(target).await?;
                (userns.uid_mappings, userns.gid_mappings) = (uid, gid);
                userns_path = Some(path);
                UsernsMode::Container(id)
            }
            UsernsSpec::Ns(path) => {
                let (uid, gid) = crate::userns::maps_of_namespace(path)?;
                (userns.uid_mappings, userns.gid_mappings) = (uid, gid);
                userns_path = Some(path.clone());
                UsernsMode::Path(path.clone())
            }
            _ if userns.mode == "custom" => UsernsMode::Custom,
            _ => UsernsMode::Private,
        };
        let (uid_mappings, gid_mappings) =
            (userns.uid_mappings.clone(), userns.gid_mappings.clone());
        let id_maps = IdMaps {
            uid: &uid_mappings,
            gid: &gid_mappings,
        };
        if let Some(dir) = rootfs_dir.as_mut() {
            if let Some(opt) = dir.idmap.clone() {
                if uid_mappings.is_empty() {
                    return Err(ContainerError::InvalidArgument(
                        "the idmap option of the rootfs needs a user namespace (--userns or --uidmap)"
                            .into(),
                    ));
                }
                let invalid = |e: velarx_base::idmap::IdMapError| {
                    ContainerError::InvalidArgument(e.to_string())
                };
                let (u, g) =
                    velarx_base::idmap::parse_mount_idmap(&opt, &uid_mappings, &gid_mappings)
                        .map_err(invalid)?;
                velarx_base::idmap::validate(&u).map_err(invalid)?;
                velarx_base::idmap::validate(&g).map_err(invalid)?;
                (dir.uid_mappings, dir.gid_mappings) = (u, g);
            }
        }
        velarx_base::trace::point("create userns");
        let mut req = req;
        for d in &req.chroot_dirs {
            let clean = d.starts_with('/')
                && Path::new(d)
                    .components()
                    .all(|c| !matches!(c, std::path::Component::ParentDir));
            if !clean {
                return Err(ContainerError::InvalidArgument(format!(
                    "--chrootdirs {d:?}: an absolute path without .. is expected"
                )));
            }
        }
        if let Some(f) = req.hosts_file.as_deref() {
            if !matches!(f, "" | "none" | "image") {
                if !f.starts_with('/') {
                    return Err(ContainerError::InvalidArgument(format!(
                        "--hosts-file {f:?}: it is an absolute path, \"none\" or \"image\""
                    )));
                }
                if !Path::new(f).is_file() {
                    return Err(ContainerError::InvalidArgument(format!(
                        "--hosts-file {f:?}: not a file"
                    )));
                }
            }
        }
        // keep-id: the user of the host, unless one is given
        let keep_id_user = userns.user.filter(|_| req.user.is_empty());
        if let Some((uid, gid)) = keep_id_user {
            req.user = format!("{uid}:{gid}");
        }

        let image_config: velarx_types::OciConfig = serde_json::from_str(&image.config)?;
        let stop_signal_valid = super::super::lifecycle::parse_signal(&req.stop_signal).is_some();
        if !req.stop_signal.is_empty() && !stop_signal_valid {
            return Err(ContainerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid stop signal: {}", req.stop_signal),
            )));
        }

        if req.publish_all {
            publish_exposed(&mut req, image_config.config.exposed_ports.keys())?;
        }

        // What can be checked before anything is made.
        req.user = effective_user(&req.user, &image_config.config.user);
        let umask = req
            .umask
            .as_deref()
            .map(crate::container::userspec::parse_umask)
            .transpose()?;
        crate::container::userspec::keep_groups(&req.group_add)?;
        let localtime = match req.timezone.as_deref() {
            Some(zone) => Some((zone.to_string(), read_zoneinfo(zone)?)),
            None => None,
        };

        // The volumes the mounts name stay as they are until the row is
        // stored: a rename takes this lock exclusive, after it looks at the
        // containers that use the volume.
        let _volumes = self.volume_service.changing().await?;
        let artifact_volumes = self.artifact_volumes(&req.image_mounts).await?;
        let gathered = self
            .gather_mounts(
                &req,
                &container_id,
                &image_config.config.volumes,
                &artifact_volumes,
                &mut undo.volumes,
            )
            .await?;

        for entry in &req.add_hosts {
            crate::services::etc_files::parse_extra_host(entry)
                .map_err(ContainerError::InvalidArgument)?;
        }
        // podman's default hostname: the short id, the host's for a
        // container that shares the host's UTS namespace or network
        let hostname = if req.hostname.is_empty()
            && (req.uts_mode == NsMode::Host || req.has_network_mode(&NetworkMode::Host))
        {
            fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|h| h.trim().to_string())
                .unwrap_or_default()
        } else if req.hostname.is_empty() {
            container_id.chars().take(12).collect()
        } else {
            req.hostname.clone()
        };
        let default_env = self.default_env(&req)?;
        let mut env = velarx_wire::options::merge_env(&velarx_wire::options::EnvSources {
            image: &image_config.config.env,
            defaults: &default_env,
            user: &req.env,
            merge: &req.env_merge,
            unset: &req.unsetenv,
            unset_all: req.unsetenv_all,
            tty: req.tty,
            hostname: &hostname,
        });
        let mut mounts = gathered;
        if req.sdnotify == "container" {
            // The monitor forwards what the container sends to this socket.
            mounts.push(MountConfig {
                source: self
                    .mon_dir(&container_id)
                    .join(velarx_wire::monitor::proto::NOTIFY_DIR)
                    .to_string_lossy()
                    .into_owned(),
                target: "/run/notify".to_string(),
                mount_type: Some("bind".to_string()),
                options: vec!["rbind".into(), "rw".into(), "nosuid".into(), "nodev".into()],
                engine: true,
                ..Default::default()
            });
            env.push(format!(
                "NOTIFY_SOCKET=/run/notify/{}",
                velarx_wire::monitor::proto::NOTIFY_SOCKET
            ));
        }

        let (mut entrypoint, mut command) = process_args(&req, &image_config.config);
        if entrypoint.is_empty() && command.is_empty() {
            // (as podman's: the container is made, and the runtime says that
            // it cannot run it when it starts)
            command = vec![String::new()];
        }

        if req.init {
            use crate::container::{InitConfig, InitSystem};

            let init_config = if let Some(ref path) = req.init_path {
                InitConfig {
                    system: InitSystem::Custom,
                    custom_path: Some(std::path::PathBuf::from(path)),
                }
            } else {
                InitConfig::default()
            };

            // (asked for: no init binary is an error, not a container
            // without init; podman's words)
            let Some(init_path) = init_config.init_path() else {
                return Err(ContainerError::InvalidArgument(
                    "container-init binary not found on the host: none of catatonit, tini or \
                     dumb-init is installed; give one with --init-path"
                        .into(),
                ));
            };
            let mut full_cmd = entrypoint.clone();
            full_cmd.extend(command.clone());
            // The binary of the host, bound read only where podman
            // binds it (the image does not have it)
            const INIT_TARGET: &str = "/run/podman-init";
            let source = std::fs::canonicalize(&init_path).map_err(|e| {
                ContainerError::InvalidArgument(format!(
                    "container-init binary not found on the host: {}: {e}",
                    init_path.display()
                ))
            })?;
            mounts.push(MountConfig {
                source: source.to_string_lossy().into_owned(),
                target: INIT_TARGET.into(),
                mount_type: Some("bind".into()),
                options: vec!["bind".into(), "ro".into(), "nosuid".into(), "nodev".into()],
                engine: true,
                ..Default::default()
            });
            entrypoint = vec![INIT_TARGET.to_string()];

            command = init_config.build_args(&full_cmd);

            info!("Using init process: {:?} {:?}", entrypoint, command);
        }

        for p in [&req.pidfile, &req.conmon_pidfile].into_iter().flatten() {
            // the monitor writes them: no relative path, which would be
            // its directory's
            if !p.starts_with('/') || p.contains('\0') || p.ends_with('/') {
                return Err(ContainerError::InvalidArgument(format!(
                    "the pid file `{p}` is not an absolute file path"
                )));
            }
        }

        // systemd as the init (--systemd): podman's detection on the
        // command as it runs
        let argv: Vec<String> = entrypoint.iter().chain(&command).cloned().collect();
        let systemd = velarx_wire::options::systemd_mode(req.systemd.as_deref(), &argv)
            .map_err(ContainerError::InvalidArgument)?;
        if systemd && !env.iter().any(|e| e.starts_with("container_uuid=")) {
            // what systemd takes as the machine id of the container
            env.push(format!(
                "container_uuid={}",
                container_id.chars().take(32).collect::<String>()
            ));
        }

        let working_dir = if req.working_dir.is_empty() {
            if image_config.config.working_dir.is_empty() {
                "/".to_string()
            } else {
                image_config.config.working_dir.clone()
            }
        } else {
            req.working_dir.clone()
        };

        velarx_base::trace::point("create checks");
        let mut so = req.security_opt.clone();
        for o in &req.security_opts {
            so.apply(o).map_err(ContainerError::InvalidArgument)?;
        }
        match req.seccomp_policy.as_deref() {
            None | Some("" | "default") => {}
            // as podman's: the label wins over --security-opt seccomp=
            Some("image") => {
                let profile = image_config
                    .config
                    .labels
                    .get("io.containers.seccomp.profile")
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| {
                        ContainerError::InvalidArgument(
                            "no seccomp policy defined by image".to_string(),
                        )
                    })?;
                // (the label is the profile itself, as podman's LoadProfile
                // takes it: never a path of the engine's or `unconfined`)
                if !profile.trim_start().starts_with('{') {
                    return Err(ContainerError::InvalidArgument(
                        "loading seccomp profile failed: the label io.containers.seccomp.profile \
                         of the image is not a JSON profile"
                            .to_string(),
                    ));
                }
                so.seccomp_unconfined = false;
                so.seccomp_profile = Some(profile.clone());
            }
            Some(p) => {
                return Err(ContainerError::InvalidArgument(format!(
                    "invalid seccomp policy {p:?}: valid policies are \"default\", \"image\""
                )))
            }
        }
        if !so.seccomp_unconfined
            && so.seccomp_profile.is_none()
            && so.seccomp_bpf.is_none()
            && !req.privileged
        {
            so.seccomp_profile = self
                .handler(req.runtime.as_deref().unwrap_or_default())
                .and_then(|h| h.default_seccomp_profile.as_ref())
                .map(|p| p.to_string_lossy().into_owned());
        }
        if let Some(action) = req
            .annotations
            .get(crate::services::lifecycle::notifier::ACTION_ANNOTATION)
        {
            crate::services::lifecycle::notifier::action_of(action)
                .map_err(ContainerError::InvalidArgument)?;
            if so.seccomp_unconfined || req.privileged {
                return Err(ContainerError::InvalidArgument(
                    "the seccomp notifier needs a seccomp profile: this container has none".into(),
                ));
            }
        }
        let security_config = SecurityConfig {
            seccomp: if so.seccomp_unconfined {
                "unconfined".to_string()
            } else {
                so.seccomp_profile.clone().unwrap_or_default()
            },
            apparmor: if so.apparmor_unconfined {
                "unconfined".to_string()
            } else {
                so.apparmor_profile.clone().unwrap_or_default()
            },
            selinux_label: so.selinux_label.clone().unwrap_or_default(),
            no_new_privileges: so.no_new_privileges,
            mask_paths: so.mask_paths.clone(),
            readonly_paths: so.readonly_paths.clone(),
            unmask_paths: so.unmask_paths.clone(),
            proc_opts: so.proc_opts.clone(),
            verity_enforce: so.verity_enforce,
            verity_off: so.verity_off,
            seccomp_bpf: match so.seccomp_bpf.clone() {
                Some(p) => Some(
                    tokio::task::spawn_blocking(move || read_bpf_filter(&p))
                        .await
                        .map_err(|e| ContainerError::Io(std::io::Error::other(e)))??,
                ),
                None => None,
            },
            signature_require: so.signature.as_deref() == Some("require"),
            signature_check: so.signature.as_deref() == Some("check"),
            apparmor_profile: {
                let value = match (so.apparmor_unconfined, so.apparmor_profile.clone()) {
                    (true, _) => Some("unconfined".to_string()),
                    (false, p) => p,
                };
                let privileged = req.privileged;
                tokio::task::spawn_blocking(move || {
                    crate::container::apparmor::resolve(value.as_deref(), privileged)
                })
                .await
                .map_err(|e| ContainerError::Io(std::io::Error::other(e)))?
                .map_err(ContainerError::InvalidArgument)?
            },
        };
        // The profile is read now, once (its JSON goes in the config), and
        // one that does not parse fails the create.
        let mut security_config = security_config;
        let seccomp_opt = security_config.seccomp.clone();
        let mode = tokio::task::spawn_blocking(move || {
            crate::container::SeccompMode::from_security_opt(&seccomp_opt)
        })
        .await
        .map_err(|e| ContainerError::Io(std::io::Error::other(e)))?
        .map_err(|e| ContainerError::InvalidArgument(e.to_string()))?;
        if let crate::container::SeccompMode::Custom(json) = mode {
            security_config.seccomp = json;
        }
        let sysctls = validate_sysctls(&req.sysctls, &req)?;
        crate::container::caps::build_capabilities_with_ambient(
            self.containers_config.default_capabilities.as_deref(),
            req.privileged,
            &req.cap_add,
            &req.cap_drop,
            &req.cap_ambient,
            true,
        )
        .map_err(ContainerError::InvalidArgument)?;

        let resources = req.resources.as_ref().map(|r| ResourceConfig {
            memory: r.memory,
            memory_swap: r.memory_swap,
            memory_reservation: r.memory_reservation,
            cpu_shares: r.cpu_shares,
            cpu_quota: r.cpu_quota,
            cpu_period: r.cpu_period,
            cpuset_cpus: r.cpuset_cpus.clone(),
            cpuset_mems: r.cpuset_mems.clone(),
            shm_size: r.shm_size,
            cgroup_conf: r.cgroup_conf.clone().map(|c| c.into_iter().collect()),
        });

        // `container:ID` and `ns:PATH` join a namespace: checked now, and
        // resolved again when the container starts (the target may restart,
        // and so may the daemon).
        let network_namespace_path = match &network_mode {
            NetworkMode::Container(target) => {
                let joined = self.share_target(target).await?;
                // (a target that does not run has no namespace yet)
                if joined.state.is_alive() {
                    self.network
                        .shared_netns(&network_mode)
                        .await?
                        .map(|p| p.spec_path())
                } else {
                    None
                }
            }
            NetworkMode::Ns(_) => self
                .network
                .shared_netns(&network_mode)
                .await?
                .map(|p| p.spec_path()),
            _ => None,
        };

        // The networks: checked, the free host ports picked; the addresses
        // are allocated once the record exists.
        let net_plan = self
            .network
            .plan(&net_request(&req, &container_id)?)
            .await?;
        if !joins {
            self.apply_default_dns(&net_plan.etc, &mut req);
        }
        // A shareable namespace is made by the network setup before the
        // runtime creates the container, which joins it (the monitor writes
        // the path the runtime finds it at).
        let network_namespace_path = if net_plan.spec.shareable {
            Some(velarx_nsid::HELD.to_string())
        } else {
            network_namespace_path
        };

        // The cgroup of the container, by its `--cgroups` mode.
        let cgroups_path = self
            .container_cgroup(&req, &container_id)
            .map_err(ContainerError::InvalidArgument)?;

        let (log_driver, log_opts) = match &req.log_config {
            Some(lc) => (lc.driver.clone(), lc.config.clone().into_iter().collect()),
            None => (String::new(), HashMap::new()),
        };
        // the default is the one of now: a container keeps its driver
        let log_driver = if log_driver.is_empty() {
            self.containers_config.effective_log_driver().to_string()
        } else {
            log_driver
        };
        super::super::logs::validate_log_config(&log_driver, &log_opts)?;
        super::super::logs::allowed_log_path(
            &self.containers_config.log_path_allowlist,
            &log_opts,
        )?;
        let invalid = |m: String| {
            ContainerError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, m))
        };
        let Some(sdnotify) = crate::monitor::notify::SdNotify::parse(&req.sdnotify) else {
            return Err(invalid(format!(
                "unknown sdnotify mode `{}` (container, conmon, healthy, ignore)",
                req.sdnotify
            )));
        };
        if sdnotify == crate::monitor::notify::SdNotify::Healthy && req.healthcheck.is_none() {
            return Err(ContainerError::InvalidArgument(
                "invalid argument: sdnotify policy \"healthy\" requires a healthcheck to be set"
                    .into(),
            ));
        }
        // The monitor of a container the server starts is not in the cgroup
        // of the caller, whose service manager it must talk to, and its
        // output is not the caller's.
        if !self.caller_supervised {
            if sdnotify != crate::monitor::notify::SdNotify::Ignore {
                return Err(invalid(format!(
                    "--sdnotify={} needs the monitor to run in the caller's cgroup; \
                     the daemon's server cannot do that (run the container without the server)",
                    req.sdnotify
                )));
            }
            if log_driver == "passthrough" {
                return Err(invalid(
                    "--log-driver=passthrough writes to the caller's output; \
                     the daemon's server cannot do that (run the container without the server)"
                        .into(),
                ));
            }
        }
        // The HEALTHCHECK of the image unless one is given or none wanted
        // (a check without a command takes the image's, and the times it
        // does not give); podman's defaults complete the image's, a check
        // with its own command is kept as given
        let image_check = image_config
            .config
            .healthcheck
            .as_ref()
            .filter(|h| !req.no_healthcheck && !h.test.is_empty() && h.test[0] != "NONE");
        let pick = |own: u64, image: u64| if own == 0 { image } else { own };
        let healthcheck = match (&req.healthcheck, image_check) {
            (Some(h), Some(i)) if h.test.is_empty() => Some(
                Healthcheck {
                    test: i.test.clone(),
                    interval_ns: pick(h.interval_ns, i.interval),
                    timeout_ns: pick(h.timeout_ns, i.timeout),
                    start_period_ns: pick(h.start_period_ns, i.start_period),
                    retries: if h.retries == 0 { i.retries } else { h.retries },
                    start_interval_ns: pick(h.start_interval_ns, i.start_interval),
                    ..h.clone()
                }
                .completed(),
            ),
            (Some(h), _) if h.test.is_empty() => {
                if h.on_failure != OnFailure::None {
                    return Err(ContainerError::InvalidArgument(format!(
                        "cannot set on-failure action to {} without a health check",
                        h.on_failure.word()
                    )));
                }
                None
            }
            (Some(h), _) => Some(h.clone()),
            (None, Some(h)) => Some(
                Healthcheck {
                    test: h.test.clone(),
                    interval_ns: h.interval,
                    timeout_ns: h.timeout,
                    start_period_ns: h.start_period,
                    retries: h.retries,
                    start_interval_ns: h.start_interval,
                    ..Default::default()
                }
                .completed(),
            ),
            (None, None) => None,
        };
        if req.no_monitor && self.supervision.in_process.is_none() {
            return Err(ContainerError::InvalidArgument(
                "--no-monitor: the container is monitored by the process that runs it, \
                 which only `velarx run` in the foreground does"
                    .into(),
            ));
        }
        if let Some(h) = &healthcheck {
            match h.log_destination.as_str() {
                "" | "local" | "events_logger" => {}
                dir if Path::new(dir).is_absolute() && Path::new(dir).is_dir() => {}
                dir => {
                    return Err(ContainerError::InvalidArgument(format!(
                        "the health log destination `{dir}` is not local, events_logger or \
                         an absolute path of a directory"
                    )))
                }
            }
        }
        let stop_signal = match (
            req.stop_signal.as_str(),
            image_config.config.stop_signal.as_str(),
        ) {
            ("", "") if systemd => "SIGRTMIN+3".to_string(),
            ("", image) => image.to_string(),
            (given, _) => given.to_string(),
        };
        // the containers it needs, by id: they must exist
        let mut requires = Vec::new();
        for r in &req.requires {
            let rec = self.db.get_container(r).await.map_err(|_| {
                ContainerError::InvalidArgument(format!(
                    "`{r}` is not a valid container, cannot be used as a dependency"
                ))
            })?;
            if !requires.contains(&rec.id) {
                requires.push(rec.id);
            }
        }
        let joined_userns = matches!(userns_mode, UsernsMode::Container(_) | UsernsMode::Path(_));
        let mut options = self
            .create_options(&req, !uid_mappings.is_empty(), joined_userns, systemd)
            .await?;
        options.privileged = req.privileged;
        // the specs are read now, at each create
        let cdi_edits = self.cdi_edits(&req)?;
        if !stop_signal.is_empty() {
            options.engine_annotations.insert(
                "org.opencontainers.image.stopSignal".into(),
                stop_signal.clone(),
            );
        }
        // podman's record of the options in the spec, what hooks and
        // inspect read
        for (on, key) in [
            (req.privileged, "privileged"),
            (req.auto_remove, "autoremove"),
            (req.auto_remove_image, "autoremove-image"),
            (req.init, "init"),
        ] {
            if on {
                options
                    .engine_annotations
                    .insert(format!("io.podman.annotations.{key}"), "TRUE".into());
            }
        }
        if let Some(f) = req.cidfile.as_ref().filter(|f| !f.is_empty()) {
            options
                .engine_annotations
                .insert("io.podman.annotations.cid-file".into(), f.clone());
        }
        options
            .engine_annotations
            .extend(podman_security_annotations(&req.security_opts));
        // (kept also when none is asked for: the default of a later
        // command or of a restarted daemon can be another one)
        let (runtime, runtime_name) = match req.runtime.as_deref().filter(|r| !r.is_empty()) {
            None => (
                self.runtime.runtime_path().to_path_buf(),
                velarx_runtime::container::configured_runtime_name(),
            ),
            Some(name) => (
                self.find_runtime(name)
                    .map_err(ContainerError::InvalidArgument)?,
                Some(name.to_string()),
            ),
        };
        let mut config = ContainerConfig {
            runtime: Some(runtime),
            runtime_name,
            runtime_flags: req
                .runtime_flags
                .iter()
                .map(|f| velarx_config::runtime_flag(f))
                .collect(),
            id: container_id.clone(),
            name: req.name.clone(),
            image: req.image.clone(),
            rootfs: rootfs_dir.clone(),
            command,
            entrypoint,
            working_dir,
            env,
            labels: super::bundle::container_labels(&image_config.config.labels, &req.labels),
            build_hold: req.build_hold.clone(),
            hostname,
            hosts_names: None,
            user: req.user.clone(),
            group_add: req.group_add.clone(),
            process_user: None,
            spec_user: None,
            umask,
            options,
            selinux: None,
            requires,
            mounts,
            pinned_sources: Vec::new(),
            read_only_rootfs: req.read_only_rootfs,
            privileged: req.privileged,
            // (of an import too: its archive is not asked what is the default)
            default_caps: self.containers_config.default_capabilities.clone(),
            cap_add: req.cap_add.clone(),
            cap_drop: req.cap_drop.clone(),
            cap_ambient: req.cap_ambient.clone(),
            caps_any_user: req.caps_any_user,
            groups_strict: req.groups_strict,
            groups_image_first: req.groups_image_first,
            userns_mode,
            userns_path,
            uid_mappings: uid_mappings.clone(),
            gid_mappings: gid_mappings.clone(),
            tty: req.tty,
            stdin_open: req.stdin_open,
            security_opt: security_config,
            resources,
            // (the configured default only where the container has a cgroup
            // of its own: in that of its monitor it would limit the monitor;
            // not for the RUN containers of a build: buildah has none)
            pids_limit: req.pids_limit.or_else(|| {
                (cgroups_path.is_some()
                    && self.containers_config.pids_limit > 0
                    && req.build_hold.is_none())
                .then_some(self.containers_config.pids_limit)
            }),
            oom_score_adj: req.oom_score_adj,
            sysctls,
            network_mode,
            networks: req.networks.clone(),
            network_namespace_path,
            stop_signal,
            log_driver,
            log_opts,
            timeout: req.timeout.filter(|&t| t > 0).map(u64::from),
            stop_timeout: req.stop_timeout,
            healthcheck,
            start_error: None,
            user_error: None,
            restart_policy: req.restart_policy.as_ref().map(|r| {
                velarx_wire::monitor::proto::RestartSettings {
                    policy: velarx_wire::monitor::proto::RestartPolicy::from_word(&r.name)
                        .unwrap_or_default(),
                    max_retries: r.maximum_retry_count,
                }
            }),
            sdnotify,
            cgroups: req.cgroups,
            cgroup_mode: req.cgroup_mode,
            no_monitor: req.no_monitor,
            cgroups_path,
            auto_remove: req.auto_remove,
            auto_remove_image: req.auto_remove_image,
            volatile: req.volatile,
            pid_file: req.pidfile.clone(),
            conmon_pid_file: req.conmon_pidfile.clone(),
            cid_file: req.cidfile.clone().filter(|f| !f.is_empty()),
            pinned: None,
            cpu_tuning: req.cpu_tuning.clone(),
            monitor_cpuset: req.monitor_cpuset.clone().filter(|c| !c.is_empty()),
        };
        // What only crun's annotations (`run.oci.*`) give: refused for a
        // runtime whose features do not allow them, which would ignore them.
        let crun_only = [
            (
                config.security_opt.seccomp_bpf.is_some(),
                "--security-opt seccomp-bpf",
            ),
            (
                crate::container::userspec::keep_groups(&req.group_add)?,
                "--group-add keep-groups",
            ),
        ];
        if let Some((_, what)) = crun_only.iter().find(|(asked, _)| *asked) {
            let runtime = config
                .runtime
                .as_deref()
                .unwrap_or(self.runtime.runtime_path());
            if !crate::container::has_crun_options(runtime) {
                return Err(ContainerError::InvalidArgument(format!(
                    "{what} needs an OCI runtime with crun's run.oci. annotations: the \
                     features of {} do not list them (crun and krun do)",
                    runtime.display()
                )));
            }
        }

        // The user, from the passwd and group files of the image (the root
        // file system is mounted by the monitor when the container starts).
        let (passwd, group) = match &rootfs_dir {
            Some(dir) => dir.users()?,
            None => self.image_users(&layers, &config)?,
        };
        // (keep-id with ids of its own keeps no user of the host)
        let host_ids = userns.user.filter(
            |_| matches!(&userns.spec, UsernsSpec::KeepId(o) if o.uid.is_none() && o.gid.is_none()),
        );
        let host_names = host_ids.and_then(|(uid, gid)| host_identity(uid, gid));
        let host_user = host_ids
            .zip(host_names.as_ref())
            .map(|((uid, gid), (name, group))| HostUser {
                uid,
                gid,
                name,
                group,
            });
        let with_hosts = if req.host_users.is_empty() {
            passwd.clone()
        } else {
            let host = fs::read("/etc/passwd")?;
            let mounts = &config.mounts;
            crate::container::userspec::with_host_users(
                &passwd,
                &host,
                &req.host_users,
                &config.working_dir,
                |home| {
                    let mut dir = home;
                    while dir != "/" && !dir.is_empty() {
                        if mounts.iter().any(|m| m.target == dir) {
                            return true;
                        }
                        dir = dir.rsplit_once('/').map_or("", |(parent, _)| parent);
                    }
                    false
                },
            )?
        };
        let (mut user, user_error) =
            resolve_container_user_later(&with_hosts, &group, &config, &req, host_user.as_ref())?;
        config.user_error = user_error;
        // keep-id: a volume mounted at the home of the user of the host (the
        // HOME of this process, as podman reads it) makes it the home of the
        // user in the container too
        if host_user
            .as_ref()
            .is_some_and(|h| (h.uid, h.gid) == (user.user.uid, user.user.gid))
            && user.user.home.is_none()
        {
            if let Some(home) = std::env::var("HOME")
                .ok()
                .filter(|h| h.starts_with('/') && config.mounts.iter().any(|m| m.target == *h))
            {
                user.user.home = Some(home);
            }
        }
        if user.passwd.is_none() && with_hosts != passwd {
            user.passwd = Some(with_hosts);
        }

        // As podman: the PID or IPC namespace of the host is not separated
        let host_ns = req.pid_mode == NsMode::Host || req.ipc_mode == NsMode::Host;
        // and the processes of a container whose PID or IPC namespace is
        // joined are reachable with its label only
        let share = [&config.options.pid_ns, &config.options.ipc_ns]
            .iter()
            .find_map(|n| n.strip_prefix("container:"))
            .map(str::to_string)
            // the containers of a pod have the label of its infra container
            .or_else(|| req.selinux_share_with.clone());
        let (selinux, fresh_level) = self
            .selinux_config(
                &so,
                req.privileged,
                host_ns,
                share.as_deref(),
                req.preferred_selinux_level.as_deref(),
            )
            .await?;
        config.selinux = selinux;
        if !req.privileged && so.selinux_type.is_none() {
            // as podman: a VM has the domain of VMs, and systemd needs the
            // init domain of the policy (it manages cgroups, mounts and its
            // own journal)
            if let Some(s) = config.selinux.as_mut().filter(|s| !s.disable) {
                let runtime = match &config.runtime_name {
                    Some(name) => Path::new(name),
                    None => self.runtime.runtime_path(),
                };
                let runtime = velarx_runtime::container::runtime_name_of(runtime);
                let contexts = crate::container::selinux::Contexts::host();
                if let Some(typ) = contexts.kind_type(&runtime, systemd) {
                    s.typ = Some(typ.to_string());
                }
            }
        }

        let bundle_path = self.make_bundle_dir(&container_id)?;
        // (the bundle and the writable layer of the container: what a create
        // that fails from here on removes)
        undo.writable = Some(self.writable(&container_id));
        if layers.is_empty() && rootfs_dir.is_none() {
            return Err(ContainerError::ImageNotFound(
                "Image has no layers".to_string(),
            ));
        }
        // the root file system from the images of the layers; with a user
        // namespace, its mapping (idmapped layers)
        let mapping =
            (!uid_mappings.is_empty()).then(|| self.translation(&uid_mappings, &gid_mappings));
        if rootfs_dir.is_none() {
            // what the driver cannot do of what the container asks is refused
            // before anything is made
            self.image_service
                .check_container_request(mapping.is_some(), false)?;
        }
        // an image named by its digest: the digest is the root of what an
        // enforced start verifies (what the container took from the image
        // is recorded with the container, below)
        if rootfs_dir.is_none() {
            config.pinned = pinned_digest(&req.image).map(|digest| PinnedImage {
                digest,
                taken: Default::default(),
            });
        }
        if config.security_opt.verity_enforce {
            self.image_service
                .check_verity_request(false, true)
                .map_err(|e| {
                    ContainerError::InvalidArgument(format!("--security-opt verity=enforce: {e}"))
                })?;
        }
        self.verity_off(&config)?;
        let enforce = self.digests_enforced(&config);
        if let (Some(why), Some(p)) = (enforce, &config.pinned) {
            self.image_service
                .verify_pinned(&req.image, &p.digest, why, &image, &layers)
                .await?;
        }
        if let (Some(why), Some(_)) = (enforce, &rootfs_dir) {
            return Err(ContainerError::InvalidArgument(format!(
                "{why}: --rootfs is a directory, not an image whose layers state fs-verity digests"
            )));
        }
        // (an image whose layers state none could never start: refused now,
        // and again at every start)
        let accepted = if enforce.is_some() {
            Some(self.image_service.create_digests(
                &image,
                &layers,
                config.security_opt.verity_enforce,
            )?)
        } else {
            None
        };
        // the writable layer of the container, from its image (made before
        // the engine writes its own files into the root file system)
        let root_plan = if rootfs_dir.is_none() {
            let ask = super::bundle::RootAsk {
                mapping: mapping.clone(),
                translate: self.translation(&uid_mappings, &gid_mappings),
                idmap_mount: crate::services::lifecycle::root_fd::may_idmap_mounts(
                    mapping.is_some(),
                ),
                label: crate::services::lifecycle::mount_label(&config),
                accepted,
                volatile: config.throw_away(),
            };
            self.make_writable(&container_id, &bundle_path, &image, &layers, id_maps, ask)
                .await?
        } else {
            None
        };
        // a writable root file system of an image gets the entries itself
        // (in a block: nothing of it is kept across the awaits below)
        {
            let view = (rootfs_dir.is_none()
                && !req.read_only_rootfs
                && (user.passwd.is_some()
                    || user.group.is_some()
                    || localtime.as_ref().is_some_and(|(zone, _)| zone != "local")))
            .then(|| self.image_view(&layers))
            .transpose()?;
            let translate = view
                .as_ref()
                .map(|_| self.translation(&uid_mappings, &gid_mappings));
            let root_fd = view
                .as_ref()
                .map(|_| self.storage().writable_root(&self.writable(&container_id)))
                .transpose()
                .map_err(|e| ContainerError::Io(e.into_io()))?;
            let root = view
                .as_ref()
                .zip(translate.as_ref())
                .zip(root_fd.as_ref())
                .map(|((view, translate), fd)| WritableRoot {
                    view: &**view,
                    translate,
                    root: std::os::fd::AsFd::as_fd(fd),
                });
            add_user_files(
                &mut config,
                &bundle_path,
                user,
                localtime
                    .as_ref()
                    .map(|(zone, data)| (zone.as_str(), data.as_slice())),
                root.as_ref(),
            )?;
        }
        if req.image_volume == "mkdir" && rootfs_dir.is_none() {
            self.make_image_volumes(&config, &layers, &image_config.config.volumes)?;
        }
        // the image id as podman shows it: the digest of the config (a
        // container of a directory has the id of its pseudo-image)
        let image_id = if image.id == velarx_db::ROOTFS_IMAGE_ID {
            image.id.clone()
        } else {
            image.config_digest.hex()
        };
        add_containerenv(&mut config, &bundle_path, &req.image, &image_id)?;
        if !config.options.bind_devices {
            own_device_nodes(&mut config.options.devices, &bundle_path.join("devices"))?;
        }

        let rootfs_path = bundle_path.join("rootfs");
        fs::create_dir_all(&rootfs_path)?;

        velarx_base::trace::point("create composefs");
        // a --workdir the image lacks is not made (podman's), unless a
        // mount is there
        if !req.working_dir.is_empty() && !req.image_working_dir && rootfs_dir.is_none() {
            let view = self.image_view(&layers)?;
            // (podman makes the container, and its start says so)
            match check_workdir(
                &req.working_dir,
                &config,
                &req.tmpfs,
                Some(&*view),
                &config.id,
            ) {
                Err(ContainerError::InvalidArgument(why)) => config.start_error = Some(why),
                other => other?,
            }
        }
        if let Some(dir) = &rootfs_dir {
            self.setup_rootfs_dir(&container_id, &bundle_path, dir, id_maps)?;
        }
        velarx_base::trace::point("create rootfs");

        // Volumes: first use, owners, idmapped mounts, image mounts
        self.prepare_mounts(&mut config, &bundle_path, &layers)
            .await?;
        // `--mount type=artifact` and the image mounts of artifacts: the files, read-only
        let volumes: Vec<_> = req
            .image_mounts
            .iter()
            .zip(&artifact_volumes)
            .filter_map(|(m, a)| a.as_ref().map(|a| (m, a)))
            .collect();
        let artifacts = self
            .artifact_mounts(&req.mount, &volumes, &layers, &bundle_path)
            .await?;
        if let (Some(why), false) = (enforce, artifacts.is_empty()) {
            return Err(ContainerError::InvalidArgument(format!(
                "{why}: an artifact mounted (`--mount type=artifact`, or an image volume that names one) is files, which state no fs-verity digest to check"
            )));
        }
        config.mounts.extend(artifacts);
        // (a descriptor with the plan is the driver's for this one call: the
        // start asks again, the monitor uses a descriptor once)
        if let Some(m) = &root_plan {
            velarx_fuse::plan::write(
                &bundle_path,
                "",
                &crate::services::lifecycle::root_fd::plan_of(&m.plan, m.idmap, None, false),
            )?;
        }

        // The network drivers that are processes of their own make their
        // interfaces ready, before the spec is made: the interfaces are
        // moved into the container with netDevices, and the first name
        // server is the container's.
        let prepared = self
            .network
            .prepare_remote(&container_id, &net_plan.spec, net_plan.own_ifnames())
            .await
            .map_err(|e| ContainerError::Io(std::io::Error::other(e.to_string())))?;
        if !net_plan.spec.remote.is_empty() {
            undo.remote = Some((container_id.clone(), net_plan.spec.clone()));
        }

        if req.hosts_file.as_deref() == Some("image") && !req.no_hosts {
            let hosts = match &rootfs_dir {
                Some(dir) => dir.file("etc/hosts")?,
                None => self
                    .image_files(
                        &layers,
                        &self.translation(&config.uid_mappings, &config.gid_mappings),
                        &["etc/hosts"],
                    )?
                    .pop()
                    .unwrap_or_default(),
            };
            req.hosts_image = Some(String::from_utf8_lossy(&hosts).into_owned());
        }
        let inherited = self
            .inherited_etc(
                &req,
                !uid_mappings.is_empty(),
                velarx_base::idmap::to_parent(&uid_mappings, 0),
            )
            .await?;
        let etc_mounts = self.setup_etc_files(
            &bundle_path,
            &config,
            &req,
            prepared.dns,
            &net_plan.etc,
            inherited,
        )?;
        if !uid_mappings.is_empty() {
            // They belong to the root of the container, which may edit them.
            if let (Some(u), Some(g)) = (
                velarx_base::idmap::to_parent(&uid_mappings, 0),
                velarx_base::idmap::to_parent(&gid_mappings, 0),
            ) {
                for m in &etc_mounts {
                    crate::services::volcopy::chown_path(Path::new(&m.source), u, g)?;
                }
            }
        }
        config.mounts.extend(etc_mounts);
        // (a file of its own in the network of a sandbox whose address a CNI
        // network gives: its names go on that address, now and as the
        // sandbox starts again)
        if let NetworkMode::Container(target) = &req.network_mode {
            let cni =
                (self.sandbox_config_of(target).await).is_some_and(|c| c.hosts_names.is_some());
            if cni && !req.no_hosts {
                let hosts = self.hosts_config(&config, &req, &net_plan.etc, &[])?;
                config.hosts_names = hosts.container_names();
                if let Some(names) = config.hosts_names.clone() {
                    self.sandbox_hosts_copy(target, vec![(bundle_path.clone(), names)])
                        .await;
                }
            }
        }
        self.relabel_mounts(&config, &bundle_path, false).await?;

        // the path the runtime is given for the root file system
        let spec_root = crate::userns::rootless::public_rootfs(
            &bundle_path,
            &container_id,
            &config.uid_mappings,
        )?
        .unwrap_or_else(|| rootfs_path.clone());
        let mut spec_value = self.runtime.generate_spec_json(&config, &spec_root)?;
        let spec_path = bundle_path.join("config.json");

        apply_mount_idmaps(&mut spec_value, &config.mounts);
        crate::cdi::apply(&mut spec_value, &cdi_edits, config.options.bind_devices);

        // The interfaces of those drivers, with those CDI added
        add_net_devices(&mut spec_value, &prepared.devices)?;

        // A preview stops here: what the plugins of NRI are shown.
        if let Some(seen) = preview {
            *seen = Some((spec_value, image.id.clone()));
            return Ok(container_id);
        }
        // What the plugins of NRI asked for, before the OCI hooks of the
        // engine (the order of CRI-O).
        let has_bind_mounts = !req.volumes.is_empty()
            || !req.mount.is_empty()
            || !req.bind_mounts.is_empty()
            || !req.volume_mounts.is_empty()
            || !req.image_mounts.is_empty();
        // (what chooses the hooks of hooks.d, and what they see: before the
        // plugins)
        let mut chosen = crate::services::hooks::Chooser::of(&spec_value, has_bind_mounts);
        let seen_before = crate::services::hooks::seen_by_hooks(&spec_value);
        if let Some(nri) = &req.nri {
            let before = spec_value.clone();
            self.apply_nri(nri, &req, &config, &image.id, &mut spec_value)
                .await?;
            super::nri::follow_annotations(
                &before,
                &spec_value,
                &mut config.options.annotations,
                &config.options.engine_annotations,
            )
            .map_err(ContainerError::InvalidArgument)?;
            // A hook of hooks.d is chosen by the annotations and the command;
            // plugins that may not add hooks may not choose one either (nor
            // silence one), so the container as it was before them chooses.
            if self.nri_policy.allow_hooks {
                chosen = crate::services::hooks::Chooser::of(&spec_value, has_bind_mounts);
            }
        }

        // The OCI hooks of the hooks.d directories that apply.
        let hooks_dirs = if req.hooks_dirs.is_empty() {
            &self.containers_config.hooks_dir
        } else {
            &req.hooks_dirs
        };
        let hooks = crate::services::hooks::load(&crate::services::hooks::hook_dirs(hooks_dirs)?)
            .map_err(ContainerError::InvalidArgument)?;
        if !hooks.is_empty() {
            // The hooks that run read the environment, the arguments and the
            // annotations of the container (its state and its config.json),
            // which cannot be held back from them: where plugins may not
            // add hooks, they may not change what a hook that runs reads
            // (the environment, the arguments, the annotations, the mounts
            // and the devices).
            if req.nri.is_some()
                && !self.nri_policy.allow_hooks
                && crate::services::hooks::changed_what_hooks_read(
                    &hooks,
                    &chosen,
                    &seen_before,
                    &spec_value,
                )
            {
                return Err(ContainerError::InvalidArgument(
                    "NRI plugins changed the environment, the arguments, the annotations, the \
                     mounts or the devices of a container that hooks of hooks.d run for, and \
                     nri.allow_hooks is off"
                        .into(),
                ));
            }
            let precreate = crate::services::hooks::inject(&mut spec_value, &hooks, &chosen);
            if !precreate.is_empty() {
                let (hooks_dir, mut v) = (bundle_path.clone(), spec_value);
                spec_value = tokio::task::spawn_blocking(move || {
                    crate::services::hooks::run_precreate(&precreate, &mut v, &hooks_dir).map(|_| v)
                })
                .await
                .map_err(|e| ContainerError::Io(std::io::Error::other(e)))?
                .map_err(ContainerError::InvalidArgument)?;
            }
        }

        // The binds from inside a volume are looked up in it at the start
        // (after the plugins and the hooks: they see the paths they gave)
        self.pin_spec_mounts(&mut config, &mut spec_value, &bundle_path)
            .await?;
        crate::container::spec_file::write(&spec_path, &spec_value)?;
        velarx_lock_core::traced!(did_claim(velarx_lock_core::claim::Op::MakeFiles));
        velarx_base::trace::point("create spec");

        // Save container record first so it can be inspected/deleted even if start fails
        let now = chrono::Utc::now().to_rfc3339();
        // the variables of secrets are in the bundle's specification only:
        // not in the database, its inspect, a commit or a kube YAML
        let recorded = ContainerConfig {
            env: config
                .env
                .iter()
                .filter(|e| !req.secret_env.contains(e))
                .cloned()
                .collect(),
            ..config.clone()
        };
        let mut recorded = recorded;
        // (the user of the final specification, after the CDI edits and
        // the hooks: what the process runs as)
        recorded.spec_user = crate::container::SpecUser::of_spec(&spec_value);
        if let Some(p) = recorded.pinned.clone() {
            recorded.pinned = Some(PinnedImage {
                taken: crate::services::taken_of(&image_config, &recorded),
                ..p
            });
        }
        let record = ContainerRecord {
            id: container_id.clone(),
            name: req.name.clone(),
            image_id: image.id.clone(),
            config: serde_json::to_string(&recorded)?,
            state: RecordState::Created,
            created_at: now.clone(),
            ..Default::default()
        };

        // The layers stay while the container does, whatever becomes of
        // the images.
        let mut used: Vec<velarx_db::LayerKey> = layers.iter().map(|l| l.key).collect();
        // (the images that must still be rows, with the names they were
        // asked for by)
        let mut rows: Vec<(String, String)> = Vec::new();
        if !image.is_lazy && image.id != velarx_db::ROOTFS_IMAGE_ID {
            rows.push((image.id.clone(), req.image.clone()));
        }
        for m in config.mounts.iter().filter_map(|m| m.image.as_ref()) {
            // (resolved to its id with the mounts: one removed since then,
            // by the `--rmi` of a container that ended, is refused as the
            // insert refuses one removed from here on)
            let img = self
                .image_service
                .get(&m.image)
                .await
                .map_err(|_| ContainerError::ImageNotFound(m.image.clone()))?;
            used.extend(self.image_layers(&img).await?.into_iter().map(|l| l.key));
            if !img.is_lazy {
                rows.push((img.id.clone(), m.image.clone()));
            }
        }
        // The row, its layers and the check that the image is still there
        // are one step (an image removed with force since it was resolved
        // is not seen by anything else); a level chosen here is judged by
        // it too: a create that chose it at the same time may have been
        // recorded first.  (an image that is being pulled is not a row)
        // What finds the files of a container after a crash of the machine
        // is its row: a container that stays is made durable, its files
        // first (a `syncfs` of each file system it wrote, resolved as the
        // writes resolved them), then its row; one thrown away is not.  The
        // row is a claim on its files: it never reaches the disk before them.
        let durable = !(config.throw_away() || req.build_hold.is_some());
        if durable {
            // (a directory, and the sub path of a volume in it)
            let mut dirs: Vec<(PathBuf, Option<String>)> = vec![
                (bundle_path.clone(), None),
                (self.secrets_dir_of(&container_id), None),
                // (the engine's own directory, which a link may name: no
                // link is followed only inside a volume)
                (
                    std::fs::canonicalize(self.volume_service.volumes_dir())?,
                    None,
                ),
            ];
            // (the driver says where the writable layer is, also the one
            // over a directory, and a volume's data or a sub path of it may
            // be a file system of its own)
            if rootfs_dir.as_ref().is_none_or(|d| d.overlay) {
                let w = self.writable_paths(&container_id)?;
                dirs.extend(std::iter::once(w.upper).chain(w.work).map(|p| (p, None)));
            }
            for m in config.mounts.iter() {
                if let Some(name) = &m.volume {
                    let data = self.volume_service.get(name).await?.mountpoint;
                    dirs.push((data.clone(), None));
                    dirs.extend(m.subpath.clone().map(|sub| (data, Some(sub))));
                }
            }
            let opened = tokio::task::spawn_blocking(move || open_to_sync(dirs))
                .await
                .map_err(|e| ContainerError::Io(std::io::Error::other(e)))??;
            self.db.sync_file_systems(opened).await?;
        }
        let distinct: Option<fn(&str, &str) -> bool> =
            fresh_level.then_some(crate::container::selinux::level_taken);
        let ids = rows.iter().map(|(id, _)| id.clone()).collect();
        match self
            .db
            .insert_new_container(
                &record,
                velarx_db::NewContainer {
                    layers: used,
                    images: ids,
                    secrets: req.secret_ids.clone(),
                    needs: recorded
                        .dependencies()
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                },
                distinct,
            )
            .await
        {
            Ok(()) => {
                velarx_lock_core::traced!(saw_claim(|s| {
                    s.name_free = Some(true);
                    s.id_free = Some(true);
                }));
                velarx_lock_core::traced!(did_claim(velarx_lock_core::claim::Op::InsertRow));
                velarx_lock_core::traced!(did_store(velarx_lock_core::store::Op::StoreRow));
                // (the row names the volumes in its mounts: the user of the
                // volume program; a create with none is no actor of it)
                if config.mounts.iter().any(|m| m.volume.is_some()) {
                    velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::InsertUser));
                }
            }
            Err(velarx_types::DbError::NotFound(what)) if what.starts_with("secret ") => {
                return Err(ContainerError::InvalidArgument(format!("no such {what}")));
            }
            Err(velarx_types::DbError::NotFound(what)) => {
                let gone = rows
                    .iter()
                    .find(|(id, _)| *what == format!("image {id}"))
                    .map_or(&req.image, |(_, name)| name);
                return Err(ContainerError::ImageNotFound(gone.clone()));
            }
            // (the loser of a race for the name: what it made is its own)
            Err(velarx_types::DbError::AlreadyExists(why)) if why.contains("containers.name") => {
                velarx_lock_core::traced!(saw_claim(|s| {
                    s.name_free = Some(false);
                    s.id_free = Some(true);
                }));
                let name = req.name.as_deref().unwrap_or_default();
                let by = self.db.get_container(name).await.map(|c| c.id);
                return Err(ContainerError::AlreadyExists(name_in_use(
                    name,
                    by.as_deref().unwrap_or("another container"),
                )));
            }
            Err(velarx_types::DbError::AlreadyExists(_)) => {
                velarx_lock_core::traced!(saw_claim(|s| {
                    s.name_free = Some(true);
                    s.id_free = Some(false);
                }));
                return Err(ContainerError::AlreadyExists(format!(
                    "container already exists: {container_id}"
                )));
            }
            Err(e) => return Err(e.into()),
        }
        // what `restore --import` makes it again from: the secrets by
        // name, not their values
        let mut kept = req.without_secret_values(&self.secrets_dir_of(&container_id));
        kept.env.extend(defaults::env_of_defaults(
            &default_env,
            &image_config.config.env,
            &req.env,
            &config.env,
        ));
        if let Err(e) = super::super::crcheckpoint::save_create_request(
            &bundle_path,
            &kept,
            &req.resolved_secrets,
        ) {
            warn!("Cannot keep the request of {}: {}", container_id, e);
        }
        match self.network.commit(&container_id, &net_plan).await {
            Ok(ips) if !ips.is_empty() && !req.no_hosts => {
                // The address is known once the record exists.
                match self.hosts_content(&config, &req, &net_plan.etc, &ips) {
                    Ok(content) => {
                        if let Err(e) = self.rewrite_hosts(&bundle_path, &content, durable) {
                            let _ = self.delete(&container_id, true).await;
                            return Err(e);
                        }
                    }
                    Err(e) => {
                        let _ = self.delete(&container_id, true).await;
                        return Err(e);
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                let _ = self.delete(&container_id, true).await;
                return Err(e.into());
            }
        }

        // (the row and what goes with it are durable when the create
        // returns: its files were synced before it)
        if durable {
            if let Err(e) = self.db.sync_commits().await {
                let _ = self.delete(&container_id, true).await;
                return Err(e.into());
            }
        }
        info!("Created container {}", container_id);
        Ok(container_id)
    }

    /// The layers of an image, the lowest first.
    /// The image a container is made of: the image of the store `req.image`
    /// names, or the pull in progress that has the name when that one is the
    /// more recent (a `pull --lazy` over an older image of the store makes
    /// `run --lazy` run the new one).  A container without `--lazy` does not
    /// run on a pull in progress: the pull is completed first, as fast as
    /// it goes, and the container runs from the store.  An image that is
    /// neither is the client's to pull (with its options: `--lazy` pulls
    /// lazily).
    /// What refuses the create of `req` before it makes anything, checked
    /// before the container `old` it replaces goes: the request, the
    /// sandboxes it joins, its root (a directory or an image and its
    /// signatures) and an id another container has.
    async fn check_replacement(
        &self,
        req: &CreateContainerRequest,
        old: &str,
    ) -> ContainerResult<()> {
        check_request(req)?;
        // (their locks are let go: the removal may wait for a start that
        // waits for one, and the create takes them again)
        drop(self.check_sandbox_joins(req).await?);
        if req.rootfs {
            crate::container::RootfsDir::parse(&req.image)
                .map_err(ContainerError::InvalidArgument)?;
        } else {
            let (image, staged) = self.image_for_create(req).await?;
            self.verify_signatures(req, &image, staged.as_ref()).await?;
        }
        if let Some(id) = &req.id {
            if self.db.get_container(id).await.is_ok_and(|c| c.id != old) {
                return Err(ContainerError::AlreadyExists(format!(
                    "container already exists: {id}"
                )));
            }
        }
        Ok(())
    }

    /// The signature policy of now, for the image of `req`.
    async fn verify_signatures(
        &self,
        req: &CreateContainerRequest,
        image: &velarx_db::ImageRecord,
        staged: Option<&velarx_content::pull::staged::StagedPull>,
    ) -> ContainerResult<()> {
        let judging = self.signature_judging(&req.security_opt, &req.security_opts)?;
        match staged {
            Some(pull) => {
                self.image_service
                    .verify_staged(&req.image, pull, judging)
                    .await?
            }
            None => {
                let tags = self.image_service.get_tags(&image.id).await?;
                self.image_service
                    .verify_stored(&req.image, image, &tags, judging)
                    .await?
            }
        }
        Ok(())
    }

    async fn image_for_create(
        &self,
        req: &CreateContainerRequest,
    ) -> ContainerResult<(
        velarx_db::ImageRecord,
        Option<velarx_content::pull::staged::StagedPull>,
    )> {
        use velarx_types::ImageError;
        let images = &self.image_service;
        for _ in 0..2 {
            let stored = match images.get_with_tags(&req.image).await {
                Ok((image, _)) => Some(image),
                Err(ImageError::NotFound(_) | ImageError::Pulling(_)) => None,
                Err(ImageError::Invalid(why)) => return Err(ContainerError::InvalidArgument(why)),
                // (a store that cannot be read, or a prefix of several ids,
                // is told as it is: not as an image that is not there)
                Err(e) => return Err(e.into()),
            };
            let staged = images
                .staged_image(&req.image)
                .await?
                .map(|(_, _, pull)| pull);
            // (the store is held shared: what a stored row or a staged pull
            // shows now stays until the row of the container is written.  A
            // staged pull is an image there too, though it has no row: its
            // layers are held by the pull and the container)
            let there = stored.is_some() || staged.is_some();
            velarx_lock_core::traced!(saw_store(|s| s.image = Some(there)));
            match (create_verdict(there), stored, staged) {
                (Create::Go, Some(image), Some(pull))
                    if !newer(&pull.started_at, &image.created_at) =>
                {
                    return Ok((image, None))
                }
                (Create::Go, Some(image), None) => return Ok((image, None)),
                (Create::Go, _, Some(pull)) => match lazy_core::run_on(req.lazy.core()) {
                    lazy_core::Run::OnThePull => {
                        // (the policy belongs to the pull: a container never
                        // changes it, and one that names another is not
                        // refused)
                        let policy = images.pull_policy(&pull.id);
                        if lazy_core::run_differs(policy.core(), req.lazy.core()) {
                            info!(
                                "The pull of {} is {}: the container runs on it as it is, not {}",
                                req.image, policy, req.lazy
                            );
                        }
                        return Ok((pull.image_record(), Some(pull)));
                    }
                    lazy_core::Run::CompleteFirst => {
                        // run without --lazy: the pull is finished first
                        images.complete_staged(&pull.id).await?;
                        continue;
                    }
                },
                (Create::Refuse, ..) | (Create::Go, None, None) => {
                    return Err(ContainerError::ImageNotFound(req.image.clone()))
                }
            }
        }
        Err(ContainerError::ImageNotFound(req.image.clone()))
    }

    /// The layers of an image.
    pub async fn image_layers(
        &self,
        image: &velarx_db::ImageRecord,
    ) -> ContainerResult<Vec<LayerRecord>> {
        self.layers_of(image).await
    }

    /// The root file system of the image of `layers` as its containers see
    /// it, read a lookup at a time (a create reads its users, a working
    /// directory, the content of its volumes).  A view is shared while
    /// someone holds it (a create holds one for all its reads) and dropped
    /// with the last holder: for a driver that reads a mount of the image
    /// (`MountImage`) the mount goes with it.  An image of a layer that is
    /// missing or cannot be read is an error that names the layer and the
    /// remedy.
    pub fn image_view(
        &self,
        layers: &[LayerRecord],
    ) -> ContainerResult<Arc<dyn velarx_fuse::view::ImageTree>> {
        use std::sync::Weak;
        type Views = Vec<(String, Weak<dyn velarx_fuse::view::ImageTree>)>;
        static VIEWS: std::sync::Mutex<Views> = std::sync::Mutex::new(Vec::new());
        let key = layers
            .iter()
            .map(|l| l.key.to_string())
            .collect::<Vec<_>>()
            .join(",");
        {
            let mut views = VIEWS.locked();
            views.retain(|(_, v)| v.strong_count() > 0);
            if let Some(view) = views
                .iter()
                .find(|(k, _)| *k == key)
                .and_then(|(_, v)| v.upgrade())
            {
                return Ok(view);
            }
        }
        let view = self.image_service.image_view("", layers)?;
        VIEWS.locked().push((key, Arc::downgrade(&view)));
        Ok(view)
    }

    /// Setup container networking based on network_mode and networks list
    pub(crate) async fn setup_container_network(
        &self,
        container_id: &str,
        pid: i32,
        config: &ContainerConfig,
    ) -> ContainerResult<()> {
        let modes = networks_to_set_up(config);

        info!(
            "Setting up {} network(s) for container {}: {:?}",
            modes.len(),
            container_id,
            modes.iter().map(|m| m.to_string()).collect::<Vec<_>>()
        );

        // The first network the engine sets up (it sets up all of them at
        // once)
        let mut by_engine: Option<&NetworkMode> = None;
        for mode in modes.iter() {
            match mode {
                NetworkMode::Ns(path) if !path.starts_with('/') => {
                    return Err(ContainerError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "Invalid network mode '{mode}': invalid network mode: the network \
                             namespace path in `{mode}` must be absolute"
                        ),
                    )));
                }
                // (the spec joined the namespace, resolved from the database
                // when the container starts)
                NetworkMode::Host | NetworkMode::Container(_) | NetworkMode::Ns(_) => {}
                // (a `none` container given a network by `network connect`:
                // the engine set it up before the creation, from its own
                // record)
                NetworkMode::Off if !self.network.is_prepared(container_id) => {}
                _ => {
                    by_engine.get_or_insert(mode);
                }
            }
        }

        if let Some(mode) = by_engine {
            // (nothing asked for is the default network, whichever it is)
            let named = if *mode == NetworkMode::Unset {
                "default".to_string()
            } else {
                mode.to_string()
            };
            self.network
                .setup(container_id, Some(pid))
                .await
                .map_err(|e| ContainerError::network_failed(e, Some(&named)))?;
            // (the monitor of the container holds the namespace now)
            self.network.release_held(container_id);
            info!("Network '{named}' configured for container {container_id}");
        }

        // (the networks of drivers that are processes of their own, after
        // the others)
        self.network
            .attach_remote(container_id, format!("/proc/{pid}/ns/net").into())
            .await
            .map_err(|e| ContainerError::Io(std::io::Error::other(e.to_string())))?;

        Ok(())
    }
}

/// Add the interfaces of the network drivers that are processes of their
/// own to the `netDevices` of the spec, next to those CDI put there: a
/// host interface both name, or a name in the container that another one
/// has, is refused (an interface moves into the container once, and a
/// name is one interface's).  The names were checked when the driver gave
/// them (`Prepared::check`); the names of an interface that does not pass
/// `valid_ifname` are refused here too.
pub(super) fn add_net_devices(
    spec: &mut serde_json::Value,
    devices: &[velarx_netkernel::remote::Device],
) -> ContainerResult<()> {
    use velarx_wire::addr::valid_ifname;
    if devices.is_empty() {
        return Ok(());
    }
    // (those there already: CDI's, and the earlier ones of the drivers)
    let mut there: Vec<(String, String)> = spec["linux"]["netDevices"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(host, d)| {
                    let name = d.get("name").and_then(|n| n.as_str()).unwrap_or_default();
                    (host.clone(), name.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    for d in devices {
        if !valid_ifname(&d.host) || !valid_ifname(&d.container) {
            return Err(ContainerError::InvalidArgument(format!(
                "the interface {} of a network driver, named {}, has a name that is not valid",
                d.host, d.container
            )));
        }
        if there.iter().any(|(host, _)| *host == d.host) {
            return Err(ContainerError::InvalidArgument(format!(
                "the interface {} of a network driver is also a CDI device",
                d.host
            )));
        }
        if there.iter().any(|(_, name)| *name == d.container) {
            return Err(ContainerError::InvalidArgument(format!(
                "the interface {} of a network driver is named {} in the container, as another is",
                d.host, d.container
            )));
        }
        there.push((d.host.clone(), d.container.clone()));
    }
    if spec.get("linux").is_none() {
        spec["linux"] = serde_json::json!({});
    }
    let linux = &mut spec["linux"];
    if !linux.get("netDevices").is_some_and(|v| v.is_object()) {
        linux["netDevices"] = serde_json::json!({});
    }
    let Some(map) = linux["netDevices"].as_object_mut() else {
        return Ok(());
    };
    for d in devices {
        map.insert(d.host.clone(), serde_json::json!({ "name": d.container }));
    }
    info!("Added netDevices to OCI spec: {:?}", devices);
    Ok(())
}

/// The digest of an image reference that has one (`NAME@sha256:...`), as
/// the user typed it.
pub(super) fn pinned_digest(reference: &str) -> Option<velarx_types::digest::Digest> {
    reference
        .contains('@')
        .then(|| velarx_types::ImageReference::parse(reference).ok())
        .flatten()
        .and_then(|r| r.digest)
}

/// Whether the time `a` (RFC 3339) is after `b`.
fn newer(a: &str, b: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(a),
        chrono::DateTime::parse_from_rfc3339(b),
    ) {
        (Ok(a), Ok(b)) => a > b,
        _ => a > b,
    }
}

/// The entrypoint and the command of the process of a container: those of
/// the request or of the image.  An entrypoint given drops the command of
/// the image; `[""]` (as `--entrypoint ""` sends it) drops the entrypoint of
/// the image.
fn process_args(
    req: &CreateContainerRequest,
    config: &velarx_types::OciImageConfig,
) -> (Vec<String>, Vec<String>) {
    let command = if !req.command.is_empty() {
        req.command.clone()
    } else if req.entrypoint.is_empty() {
        config.cmd.clone().unwrap_or_default()
    } else {
        Vec::new()
    };
    let entrypoint = match req.entrypoint.as_slice() {
        [] if req.reset_entrypoint => Vec::new(),
        [] => config.entrypoint.clone().unwrap_or_default(),
        [e] if e.is_empty() => Vec::new(),
        e => e.to_vec(),
    };
    (entrypoint, command)
}

/// The directories of `dirs` opened as the copy-up opened them (a volume
/// with no link followed at its end, its sub path looked up inside it), for
/// the syncs of a create; one that is not there holds nothing of it.
fn open_to_sync(
    dirs: Vec<(PathBuf, Option<String>)>,
) -> std::io::Result<Vec<(PathBuf, std::os::fd::OwnedFd)>> {
    use crate::services::volcopy::{open_dir, open_dir_in_root};
    use std::os::fd::AsFd;
    let mut opened = Vec::new();
    for (dir, sub) in dirs {
        let fd = match open_dir(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            fd => fd?,
        };
        match sub {
            None => opened.push((dir, fd)),
            Some(sub) => {
                if let Some(fd) = open_dir_in_root(fd.as_fd(), &sub)? {
                    opened.push((dir.join(sub.trim_start_matches('/')), fd));
                }
            }
        }
    }
    Ok(opened)
}

/// What a create of `req` is refused for whatever the store has: the form
/// of its id, the annotations of the engine, the options that conflict.
fn check_request(req: &CreateContainerRequest) -> ContainerResult<()> {
    // The id names the bundle and is the runtime's last argument: only
    // the form the engine makes.
    if let Some(id) = &req.id {
        if !valid_container_id(id) {
            return Err(ContainerError::InvalidArgument(format!(
                "invalid container id {id:?}: 64 lowercase hexadecimal digits"
            )));
        }
    }
    // the engine's own way to talk to CRIU
    if let Some(k) = req.annotations.keys().find(|k| k.starts_with("org.criu.")) {
        return Err(ContainerError::InvalidArgument(format!(
            "the annotation {k} is the engine's"
        )));
    }
    check_dns(req)?;
    if let Some(mode) = dns_conflict(req) {
        return Err(ContainerError::InvalidArgument(format!(
            "conflicting options: dns and the network mode: {mode}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod net_device_tests {
    use super::*;
    use velarx_netkernel::remote::Device;

    fn device(host: &str, container: &str) -> Device {
        Device {
            host: host.into(),
            container: container.into(),
        }
    }

    /// The interfaces of a network driver go next to the CDI ones, and one
    /// both name is refused.
    #[test]
    fn driver_devices_are_added_to_the_cdi_ones() {
        let mut spec = serde_json::json!({"linux": {"netDevices": {"eth9": {"name": "cdi0"}}}});
        add_net_devices(&mut spec, &[device("veth1", "eth1")]).unwrap();
        assert_eq!(
            spec["linux"]["netDevices"],
            serde_json::json!({"eth9": {"name": "cdi0"}, "veth1": {"name": "eth1"}})
        );
        assert!(add_net_devices(&mut spec, &[device("eth9", "eth2")]).is_err());
        // a name in the container that a CDI device or another one has
        assert!(add_net_devices(&mut spec, &[device("veth2", "cdi0")]).is_err());
        assert!(add_net_devices(&mut spec, &[device("veth2", "eth1")]).is_err());
        // two of the drivers' own with a name twice, in the container or on the host
        let mut fresh = serde_json::json!({});
        let twice = [device("veth1", "eth1"), device("veth2", "eth1")];
        assert!(add_net_devices(&mut fresh, &twice).is_err());
        let twice = [device("veth1", "eth1"), device("veth1", "eth2")];
        assert!(add_net_devices(&mut fresh, &twice).is_err());
        assert_eq!(fresh, serde_json::json!({}));
        // and names that are not valid
        for bad in ["", "a b", "a/b", "1x", "0123456789abcdef"] {
            let mut fresh = serde_json::json!({});
            assert!(
                add_net_devices(&mut fresh, &[device("veth1", bad)]).is_err(),
                "{bad:?}"
            );
            assert!(
                add_net_devices(&mut fresh, &[device(bad, "eth1")]).is_err(),
                "{bad:?}"
            );
            assert_eq!(fresh, serde_json::json!({}));
        }

        let mut bare = serde_json::json!({});
        add_net_devices(&mut bare, &[device("veth1", "eth1")]).unwrap();
        assert_eq!(bare["linux"]["netDevices"]["veth1"]["name"], "eth1");
        let mut untouched = serde_json::json!({});
        add_net_devices(&mut untouched, &[]).unwrap();
        assert_eq!(untouched, serde_json::json!({}));
    }
}

/// The networks a container is set up on: its list of networks, else its
/// network mode.  Nothing asked for stays unset: the default network is the
/// engine's to pick (pasta rootless, the default bridge as root), never a
/// bridge named here.
fn networks_to_set_up(config: &ContainerConfig) -> Vec<NetworkMode> {
    if !config.networks.is_empty() {
        config
            .networks
            .iter()
            .map(|n| NetworkMode::parse(n))
            .collect()
    } else {
        vec![config.network_mode.clone()]
    }
}

#[cfg(test)]
mod default_network_tests {
    use super::*;

    #[test]
    fn nothing_asked_for_stays_the_default_network() {
        let config = ContainerConfig::default();
        assert_eq!(networks_to_set_up(&config), vec![NetworkMode::Unset]);
    }

    #[test]
    fn a_bridge_asked_for_stays_a_bridge() {
        let mut config = ContainerConfig {
            network_mode: NetworkMode::Bridge(None),
            ..Default::default()
        };
        assert_eq!(networks_to_set_up(&config), vec![NetworkMode::Bridge(None)]);
        config.networks = vec!["pasta".into()];
        assert_eq!(networks_to_set_up(&config), vec![NetworkMode::Pasta(None)]);
    }
}

#[cfg(test)]
mod level_retry_tests {
    use super::*;
    use std::cell::Cell;

    fn taken() -> ContainerError {
        ContainerError::Database(velarx_types::DbError::LevelTaken("s0:c1,c2".into()))
    }

    /// A taken level is picked again, each failed attempt undone, until one
    /// is recorded.
    #[tokio::test]
    async fn a_taken_level_is_picked_again() {
        let (ran, undone) = (Cell::new(0), Cell::new(0));
        let result = retry_on_level_taken(|| async {
            ran.set(ran.get() + 1);
            if ran.get() <= 2 {
                undone.set(undone.get() + 1);
                return Err(taken());
            }
            Ok("id")
        })
        .await;
        assert_eq!(result.unwrap(), "id");
        assert_eq!((ran.get(), undone.get()), (3, 2));
    }

    /// When every attempt loses its level the create fails and says so.
    #[tokio::test]
    async fn the_attempts_run_out() {
        let ran = Cell::new(0);
        let result: ContainerResult<()> = retry_on_level_taken(|| async {
            ran.set(ran.get() + 1);
            Err(taken())
        })
        .await;
        assert_eq!(ran.get(), LEVEL_ATTEMPTS);
        let err = result.unwrap_err();
        assert!(matches!(err, ContainerError::LevelsTaken(LEVEL_ATTEMPTS)));
        assert!(err
            .to_string()
            .starts_with("cannot pick a free SELinux level"));
    }

    /// Any other error ends the create at once.
    #[tokio::test]
    async fn another_error_is_not_retried() {
        let ran = Cell::new(0);
        let result: ContainerResult<()> = retry_on_level_taken(|| async {
            ran.set(ran.get() + 1);
            Err(ContainerError::InvalidArgument("no".into()))
        })
        .await;
        assert_eq!(ran.get(), 1);
        assert!(matches!(result, Err(ContainerError::InvalidArgument(_))));
    }
}
