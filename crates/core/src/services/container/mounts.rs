// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::services::artifact::{Artifact, ArtifactError, ArtifactStore};
use crate::services::{keeps_link, mount_arg, mount_fields, MountType, VolumeResult};

pub(super) fn bundle_file_mount(
    bundle_path: &Path,
    name: &str,
    content: &[u8],
    dest: &str,
    ro: bool,
) -> ContainerResult<MountConfig> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = bundle_path.join(name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    f.write_all(content)?;
    let mut options = vec!["rbind".to_string(), "rprivate".to_string()];
    if ro {
        options.push("ro".to_string());
    }
    Ok(MountConfig {
        source: path.to_string_lossy().into_owned(),
        target: dest.to_string(),
        mount_type: Some("bind".to_string()),
        options,
        engine: true,
        ..Default::default()
    })
}

/// [`bundle_file_mount`] of a file that is the donor's: the file of the
/// container whose network namespace this one joins (a pod's infra
/// container) is linked into the bundle, so that a change of it in place
/// (the engine's, or the container's) is seen by both, and it stays when the
/// donor's bundle goes.  `None` when it cannot be linked (another file
/// system): the caller copies it.
pub(super) fn linked_file_mount(
    bundle_path: &Path,
    name: &str,
    donor: &Path,
    dest: &str,
) -> Option<MountConfig> {
    let path = bundle_path.join(name);
    let _ = fs::remove_file(&path);
    fs::hard_link(donor, &path).ok()?;
    Some(MountConfig {
        source: path.to_string_lossy().into_owned(),
        target: dest.to_string(),
        mount_type: Some("bind".to_string()),
        options: vec!["rbind".to_string(), "rprivate".to_string()],
        engine: true,
        ..Default::default()
    })
}

/// The idmapped mounts: the OCI mount has `uidMappings` and `gidMappings`,
/// which the typed spec does not know.
pub(super) fn apply_mount_idmaps(spec: &mut serde_json::Value, mounts: &[MountConfig]) {
    let Some(list) = spec.get_mut("mounts").and_then(|m| m.as_array_mut()) else {
        return;
    };
    let map = |maps: &[IdMapping]| {
        serde_json::Value::Array(
            maps.iter()
                .map(|m| {
                    serde_json::json!({
                        "containerID": m.container_id,
                        "hostID": m.host_id,
                        "size": m.size,
                    })
                })
                .collect(),
        )
    };
    for m in mounts.iter().filter(|m| !m.uid_mappings.is_empty()) {
        let found = list
            .iter_mut()
            .rev()
            .find(|o| o.get("destination").and_then(|d| d.as_str()) == Some(m.target.as_str()));
        if let Some(o) = found {
            o["uidMappings"] = map(&m.uid_mappings);
            o["gidMappings"] = map(&m.gid_mappings);
        }
    }
}

/// What two mounts on one destination must share to be one: everything,
/// but the options of a named volume (`-v V:/x -v V:/x:ro` is one mount).
pub(super) fn same_mount(
    m: &crate::container::MountConfig,
) -> serde_json::Result<serde_json::Value> {
    let mut same = serde_json::to_value(m)?;
    if m.volume.is_some() {
        if let Some(o) = same.as_object_mut() {
            o.remove("options");
        }
    }
    Ok(same)
}

/// The host paths a pattern names, sorted (a component at a time, as Go's
/// `filepath.Glob` that podman uses: a `*` matches a name that starts with a
/// dot too); those of a relative pattern from the current directory.
fn glob_paths(pattern: &str) -> std::io::Result<Vec<String>> {
    let mut found = vec![if pattern.starts_with('/') {
        "/".to_string()
    } else {
        String::new()
    }];
    for component in pattern.split('/').filter(|c| !c.is_empty()) {
        let mut next = Vec::new();
        for base in &found {
            if !velarx_wire::parse::has_glob(component) {
                let path = format!("{base}{component}");
                if Path::new(&path).symlink_metadata().is_ok() {
                    next.push(format!("{path}/"));
                }
                continue;
            }
            let dir = if base.is_empty() { "." } else { base.as_str() };
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries {
                let name = entry?.file_name().to_string_lossy().into_owned();
                if velarx_wire::parse::fnmatch(component, &name) {
                    next.push(format!("{base}{name}/"));
                }
            }
        }
        found = next;
    }
    let mut paths = Vec::new();
    for p in found {
        let p = p.trim_end_matches('/');
        if !p.is_empty() {
            paths.push(std::path::absolute(p)?.display().to_string());
        }
    }
    paths.sort();
    Ok(paths)
}

/// The mount of a volume of the image config at `target` (a clean path):
/// an anonymous volume, or a tmpfs.  The path comes from an image nobody
/// vouched for and is a path whatever characters it has, never the text of
/// `-v` or `--mount`.
fn image_volume_spec(target: &str, tmpfs: bool) -> VolumeResult<MountSpec> {
    let kind = if tmpfs {
        MountType::Tmpfs
    } else {
        MountType::Volume
    };
    MountSpec::at(kind, target)
}

/// The `--mount type=bind` arguments of a `--mount type=glob`: one for each
/// path the source pattern names, mounted at the destination (the path itself
/// without one) under its own name, with the other options; `None` for a
/// mount of another type.
fn expand_glob_mount(arg: &str) -> ContainerResult<Option<Vec<String>>> {
    let fields = mount_fields(arg)?;
    let parts: Vec<&str> = fields.iter().map(String::as_str).collect();
    if !parts.contains(&"type=glob") {
        return Ok(None);
    }
    let (mut source, mut target) = (None, None);
    let mut options = Vec::new();
    for part in parts {
        match part.split_once('=') {
            Some(("type", _)) => {}
            Some(("source" | "src", v)) if source.is_none() => source = Some(v),
            Some(("target" | "dst" | "dest" | "destination", v)) if target.is_none() => {
                target = Some(v)
            }
            _ => options.push(part),
        }
    }
    let source = source.unwrap_or_default();
    let matches = if source.is_empty() {
        Vec::new()
    } else {
        glob_paths(source)?
    };
    if matches.is_empty() {
        return Err(ContainerError::InvalidArgument(format!(
            "no file paths matching glob {source:?}"
        )));
    }
    Ok(Some(
        matches
            .iter()
            .map(|path| {
                let dest = match target {
                    None => path.clone(),
                    Some(t) => {
                        let name = path.rsplit('/').next().unwrap_or(path);
                        format!("{}/{name}", t.trim_end_matches('/'))
                    }
                };
                let mut fields = vec![
                    "type=bind".to_string(),
                    format!("source={path}"),
                    format!("target={dest}"),
                ];
                fields.extend(options.iter().map(|o| o.to_string()));
                mount_arg(&fields)
            })
            .collect(),
    ))
}

/// The root a sub path of a bind is looked up in: the directory itself, as the
/// host has it; when it is inside a volume, the data directory of the volume
/// and the path to it (the whole path is looked up in the volume, so no link
/// in it leads out).
pub(super) fn host_subpath(m: &mut MountConfig, roots: &[PathBuf]) -> ContainerResult<()> {
    let io_err = |e: String| ContainerError::Io(std::io::Error::other(e));
    match velarx_base::volroot::locate(roots, Path::new(&m.source), true)? {
        Some((root, via)) => {
            m.subpath_root = Some(root.to_string_lossy().into_owned());
            m.subpath_via = Some(via);
        }
        None => {
            let root = fs::canonicalize(&m.source)
                .map_err(|e| io_err(format!("the source {}: {e}", m.source)))?;
            m.subpath_root = Some(root.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

/// Refuse the mount options of crun that the OCI runtime at `runtime` does
/// not have.  Another runtime ignores them and follows the link they are
/// about: at the pin of a link of a volume, one with a text a container
/// chose, to anywhere on the host.
fn check_link_options(spec: &serde_json::Value, runtime: &Path) -> ContainerResult<()> {
    let asked = spec["mounts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["options"].as_array())
        .flatten()
        .find_map(|o| match o.as_str()? {
            "copy-symlink" => Some("no-dereference"),
            "src-nofollow" => Some("src-nofollow"),
            "dest-nofollow" => Some("dest-nofollow"),
            _ => None,
        });
    match asked {
        Some(option) if !crate::container::has_crun_options(runtime) => {
            Err(ContainerError::InvalidArgument(format!(
                "the mount option {option} needs crun or krun: the OCI runtime {} would \
                 ignore it and follow the link",
                runtime.display()
            )))
        }
        _ => Ok(()),
    }
}

/// The binds of `spec` whose source is inside a volume of `roots`: the
/// source of each becomes a directory of `bundle/pin` that the monitor mounts
/// from what it looks up in the volume (`pinned` says how).
pub(super) fn pin_mounts(
    spec: &mut serde_json::Value,
    pinned: &mut Vec<crate::monitor::config::SubpathVolume>,
    bundle: &Path,
    roots: &[PathBuf],
) -> ContainerResult<()> {
    let Some(mounts) = spec.get_mut("mounts").and_then(|m| m.as_array_mut()) else {
        return Ok(());
    };
    for m in mounts {
        let has = |o: &str| {
            m["options"]
                .as_array()
                .is_some_and(|l| l.iter().any(|x| x == o))
        };
        let is_bind = m["type"] == "bind" || has("bind") || has("rbind");
        let Some(source) = m["source"]
            .as_str()
            .filter(|s| is_bind && s.starts_with('/'))
        else {
            continue;
        };
        let no_follow = has("copy-symlink") || has("src-nofollow");
        let Some((volume, subpath)) =
            velarx_base::volroot::locate(roots, Path::new(source), !no_follow)?
        else {
            continue;
        };
        let target = bundle.join("pin").join(pinned.len().to_string());
        fs::create_dir_all(&target)?;
        m["source"] = serde_json::json!(target);
        pinned.push(crate::monitor::config::SubpathVolume {
            volume,
            subpath,
            target,
            no_follow,
        });
    }
    Ok(())
}

/// The blob `source` of the artifact `name` linked as `linked`, or copied
/// when the bundle is on another file system.
fn link_blob(source: &Path, linked: &Path, name: &str) -> ContainerResult<()> {
    match std::fs::hard_link(source, linked) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            velarx_storage::copy_path(source, linked)
                .map(|_| ())
                .map_err(|e| link_failed(source, name, &e))
        }
        Err(e) => Err(link_failed(source, name, &e)),
    }
}

fn link_failed(source: &Path, name: &str, e: &std::io::Error) -> ContainerError {
    if e.kind() == std::io::ErrorKind::NotFound {
        return ContainerError::InvalidArgument(format!(
            "artifact {name} was removed while the container was being created"
        ));
    }
    ContainerError::InvalidArgument(format!(
        "cannot link the file {} of artifact {name}: {e}",
        source.display()
    ))
}

/// What the files of a mount `src` get: whether they are the engine's own
/// (the engine's directories may be relabelled), and their label.  The files
/// of the bundle and the secrets get the container's own label, except the
/// links of an artifact's files in `bundle/artifacts`, which are the blobs of
/// the store themselves: the shared label, or none.
fn source_label(
    src: &Path,
    bundle: &Path,
    secrets: &Path,
    relabel: Option<&str>,
    label: &str,
) -> (bool, Option<String>) {
    let artifact = src.starts_with(bundle.join("artifacts"));
    let private = !artifact && (src.starts_with(bundle) || src.starts_with(secrets));
    (private || artifact, mount_label(private, relabel, label))
}

/// The label a mount's files get: the container's own for the files of its
/// bundle and secrets, else the shared one for `z`, its own for `Z`, none.
fn mount_label(own: bool, relabel: Option<&str>, label: &str) -> Option<String> {
    match (relabel, own) {
        (_, true) | (Some("Z"), _) => Some(label.to_string()),
        (Some("z"), _) => crate::container::selinux::shared_label(label),
        _ => None,
    }
}

impl ContainerService {
    /// The mounts of a new container: those already worked out, `-v`,
    /// `--mount`, `--tmpfs`, and the volumes of the image that nothing else
    /// mounts.  Named volumes are created as needed (`new_volumes` collects
    /// them, to be removed if the container is not created; an anonymous
    /// one says it was made for `container_id`).
    pub(super) async fn gather_mounts(
        &self,
        req: &CreateContainerRequest,
        container_id: &str,
        image_volumes: &HashMap<String, serde_json::Value>,
        artifact_volumes: &[Option<Artifact>],
        new_volumes: &mut Vec<String>,
    ) -> ContainerResult<Vec<MountConfig>> {
        // (the API resolved these before the lock of the volumes was taken:
        // a volume renamed or removed since is not found)
        for name in req.mounts.iter().filter_map(|m| m.volume.as_ref()) {
            self.volume_service.whole(name).await?;
        }
        let mut mounts = req.mounts.clone();
        let mut specs = Vec::new();
        for v in &req.volumes {
            specs.push(MountSpec::parse_volume_arg(v)?);
        }
        let mut mount_targets = Vec::new();
        for m in &req.mount {
            // (the artifacts are mounted once the image is known: `artifact_mounts`)
            if crate::services::artifact::parse_artifact_mount(m)
                .map_err(|e| ContainerError::InvalidArgument(e.to_string()))?
                .is_some()
            {
                continue;
            }
            let args = expand_glob_mount(m)?.unwrap_or_else(|| vec![m.clone()]);
            for m in &args {
                let spec = MountSpec::parse_mount_arg(m)?;
                // (podman merges only -v: two --mount on one destination are
                // refused, whatever their options)
                let target = crate::services::clean_target(&spec.target)?;
                if mount_targets.contains(&target) {
                    return Err(ContainerError::InvalidArgument(format!(
                        "{target}: duplicate mount destination"
                    )));
                }
                mount_targets.push(target);
                specs.push(spec);
            }
        }
        for m in &req.bind_mounts {
            let spec = MountSpec::bind(&m.source, &m.target, &m.options, None)?;
            if m.create_absent {
                make_bind_source(Path::new(&m.source), &spec.options.extra)?;
            }
            specs.push(spec);
        }
        for m in &req.volume_mounts {
            specs.push(MountSpec::volume(&m.name, &m.target, &m.options)?);
        }
        for (m, artifact) in req.image_mounts.iter().zip(artifact_volumes) {
            let spec = MountSpec::image(&m.image, &m.target, m.subpath.as_deref())?;
            // (as a `--mount`: one destination, one mount)
            if mount_targets.contains(&spec.target) {
                return Err(ContainerError::InvalidArgument(format!(
                    "{}: duplicate mount destination",
                    spec.target
                )));
            }
            mount_targets.push(spec.target.clone());
            // (the files of an artifact are bound once the image is known)
            if artifact.is_none() {
                specs.push(spec);
            }
        }
        for t in &req.tmpfs {
            specs.push(MountSpec::parse_tmpfs_arg(t)?);
        }
        for spec in specs {
            let (cfg, created) = self
                .volume_service
                .resolve_mount_new(spec, Some(container_id))
                .await?;
            if let (true, Some(name)) = (created, &cfg.volume) {
                new_volumes.push(name.clone());
            }
            mounts.push(cfg);
        }

        let mode = match req.image_volume.as_str() {
            "" | "bind" => "bind",
            m @ ("tmpfs" | "ignore" | "mkdir") => m,
            m => {
                return Err(ContainerError::Volume(VolumeError::Parse(format!(
                    "invalid image volume mode `{m}`: bind, tmpfs, ignore or mkdir"
                ))))
            }
        };
        let mut wanted: Vec<&String> = image_volumes.keys().collect();
        wanted.sort();
        for path in wanted {
            let target = crate::services::clean_target(path)?;
            if matches!(mode, "ignore" | "mkdir") || mounts.iter().any(|m| m.target == target) {
                continue;
            }
            let spec = image_volume_spec(&target, mode == "tmpfs")?;
            let (cfg, created) = self
                .volume_service
                .resolve_mount_new(spec, Some(container_id))
                .await?;
            if let (true, Some(name)) = (created, &cfg.volume) {
                new_volumes.push(name.clone());
            }
            mounts.push(cfg);
        }

        // The volumes made for the container take its file type
        // (`label=filetype:TYPE`), as podman labels them: those it made
        // (or the API made for it) that no container used yet.
        let mut so = req.security_opt.clone();
        for o in &req.security_opts {
            // (one that is not valid is refused with the others, later)
            let _ = so.apply(o);
        }
        if let Some(ft) = so
            .selinux_filetype
            .as_deref()
            .filter(|_| crate::container::selinux::enabled())
        {
            let file = crate::container::selinux::Contexts::host().file.as_ref();
            let label = file.map(|f| f.with_type(ft).at("s0"));
            for name in mounts.iter().filter_map(|m| m.volume.as_ref()) {
                let v = self.volume_service.get(name).await?;
                let fresh = new_volumes.contains(name)
                    || (v.state.needs_copy_up
                        && !v.state.copied_up
                        && self.volume_service.users(name).await?.is_empty());
                if let Some(label) = label.as_ref().filter(|_| fresh) {
                    crate::container::selinux::relabel_path(&v.mountpoint, label, &[])?;
                }
            }
        }

        // (as podman: the same mount twice on a destination is one, a named
        // volume twice is one whatever its options, the first ones; two
        // sources, or a bind or tmpfs with other options, are refused)
        let mut seen: HashMap<String, serde_json::Value> = HashMap::new();
        let mut kept = Vec::with_capacity(mounts.len());
        for m in mounts {
            let same = same_mount(&m)?;
            match seen.get(&m.target) {
                Some(first) if *first == same => continue,
                Some(_) => {
                    return Err(ContainerError::InvalidArgument(format!(
                        "{}: duplicate mount destination",
                        m.target
                    )))
                }
                None => {
                    seen.insert(m.target.clone(), same);
                }
            }
            kept.push(m);
        }
        let mut mounts = kept;
        let judging = if mounts.iter().any(|m| m.image.is_some()) {
            self.signature_judging(&req.security_opt, &req.security_opts)?
        } else {
            SignatureJudging::Policy
        };
        for m in &mut mounts {
            if let Some(i) = m.image.as_mut() {
                // (a lazy pull in progress is finished first: the image
                // mounted is the whole image, served with the digests of
                // the store)
                let (image, tags) = match self.image_service.get_with_tags(&i.image).await {
                    Err(velarx_types::ImageError::Pulling(_)) => {
                        self.image_service.complete_image(&i.image).await?;
                        self.image_service.get_with_tags(&i.image).await
                    }
                    found => found,
                }
                .map_err(|_| ContainerError::ImageNotFound(i.image.clone()))?;
                // an image mounted is judged as the image of the container
                self.image_service
                    .verify_stored(&i.image, &image, &tags, judging)
                    .await?;
                i.digest = super::create::pinned_digest(&i.image).map(|d| d.to_string());
                i.image = image.id;
            }
        }
        Ok(mounts)
    }

    /// The image volume mode `mkdir`: the `volumes` of the image that nothing
    /// is mounted on are directories of the root file system.  One the image
    /// lacks is made in the writable layer (of a read-only container too),
    /// and belongs to the user of the container, as with CRI-O.
    pub(super) fn make_image_volumes(
        &self,
        config: &ContainerConfig,
        layers: &[LayerRecord],
        volumes: &HashMap<String, serde_json::Value>,
    ) -> ContainerResult<()> {
        let mut targets = Vec::new();
        for path in volumes.keys() {
            let target = crate::services::clean_target(path)?;
            if !config.mounts.iter().any(|m| m.target == target) {
                targets.push(target);
            }
        }
        if targets.is_empty() {
            return Ok(());
        }
        targets.sort();
        let tree = self.image_view(layers)?;
        let digests: Vec<String> = layers.iter().map(|l| l.key.to_string()).collect();
        let translate = self.translation(&config.uid_mappings, &config.gid_mappings);
        let objects = self.image_service.objects();
        let view = velarx_graph::writable::stopped_view(
            &**self.storage(),
            &self.writable(&config.id),
            super::super::imagecopy::TreeSource {
                tree: &*tree,
                layers: &digests,
                objects: &objects,
                verity: self.image_service.verity(),
                fetcher: None,
                translate: &translate,
            },
        )
        .map_err(|e| ContainerError::Io(e.into_io()))?;
        let (uid, gid) = config
            .process_user
            .as_ref()
            .map_or((0, 0), |u| (u.uid, u.gid));
        let owner = (translate.uid_of(uid), translate.gid_of(gid));
        for target in targets {
            view.make_dirs(&target, owner.0, owner.1).map_err(|e| {
                ContainerError::Io(std::io::Error::new(
                    e.kind(),
                    format!("the volume {target:?} of the image: {e}"),
                ))
            })?;
        }
        Ok(())
    }

    /// What the mounts need from the root file system once it is mounted:
    /// the first use of the volumes (copy-up, owner), `U`, idmapped mounts,
    /// image mounts and sub paths.
    pub(super) async fn prepare_mounts(
        &self,
        config: &mut ContainerConfig,
        bundle: &Path,
        layers: &[LayerRecord],
    ) -> ContainerResult<()> {
        use crate::services::volcopy;
        use velarx_base::idmap;
        if config.mounts.is_empty() {
            return Ok(());
        }
        let io_err = |m: String| ContainerError::Io(std::io::Error::other(m));
        // The root file system is mounted by the monitor when the container
        // starts: the volumes read the image from the images of its layers.
        let mut merged: Option<Arc<dyn velarx_fuse::view::ImageTree>> = None;
        let layer_digests: Vec<String> = layers.iter().map(|l| l.key.to_string()).collect();
        let translate = self.translation(&config.uid_mappings, &config.gid_mappings);
        // The user matters to the volumes that get an owner and to `U`.
        let (uid, gid) = config
            .process_user
            .as_ref()
            .map_or((0, 0), |u| (u.uid, u.gid));
        let own_ns = !config.uid_mappings.is_empty();
        // The ids the process has outside of the user namespace.
        let host_of = |maps: &[IdMapping], id: u32, what: &str| -> ContainerResult<u32> {
            if !own_ns {
                return Ok(id);
            }
            idmap::to_parent(maps, id).ok_or_else(|| {
                io_err(format!(
                    "the {what} {id} of the user is not mapped in the user namespace"
                ))
            })
        };
        let (host_uid, host_gid) = (
            host_of(&config.uid_mappings, uid, "uid")?,
            host_of(&config.gid_mappings, gid, "gid")?,
        );

        // (a place inside a volume is the volume's to look up: a container
        // that has it changes the links in it at any time)
        let roots = self.volume_service.volume_roots().await?;
        let inside = |p: &str, follow: bool| -> ContainerResult<Option<(PathBuf, String)>> {
            Ok(velarx_base::volroot::locate(&roots, Path::new(p), follow)?)
        };

        let mut image_index = 0;
        // the image mounts the driver hands over as mount descriptors
        let mut mount_fds = 0usize;
        let mut overlay_index = 0;
        let mut subpath_index = 0;
        // (read before the mounts are borrowed)
        let enforced = self.digests_enforced(config);
        let label = crate::services::lifecycle::mount_label(config);
        {
            for m in config.mounts.iter_mut() {
                if let Some(velarx_wire::request::Owner { uid: u, gid: g }) = m.secret_owner {
                    // only a file the engine wrote for this container
                    let file = PathBuf::from(&m.source);
                    let ours = file.parent() == Some(self.secrets_dir_of(&config.id).as_path());
                    if !ours {
                        return Err(io_err(format!(
                            "{} is not a secret of the container",
                            m.source
                        )));
                    }
                    let (hu, hg) = (
                        host_of(&config.uid_mappings, u, "uid")?,
                        host_of(&config.gid_mappings, g, "gid")?,
                    );
                    rustix::fs::chownat(
                        rustix::fs::CWD,
                        &file,
                        Some(rustix::fs::Uid::from_raw(hu)),
                        Some(rustix::fs::Gid::from_raw(hg)),
                        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                    )
                    .map_err(|e| io_err(format!("the owner of the secret {}: {e}", m.target)))?;
                    continue;
                }
                if let Some(mut ov) = m.overlay.take() {
                    // The monitor mounts the overlay at `bundle/ovol/N` when
                    // the container starts: that is the source of the mount.
                    let mut lower = PathBuf::from(&m.source);
                    // (a lower layer that is a sub path of the source is
                    // looked up beneath it by the monitor, as one in a
                    // volume is)
                    let below = match m.subpath {
                        None => None,
                        Some(_) => {
                            host_subpath(m, &roots)?;
                            let at = m.subpath_root.take().zip(m.subpath_in_root());
                            (m.subpath, m.subpath_via) = (None, None);
                            at.map(|(root, path)| velarx_wire::request::InVolume { root, path })
                        }
                    };
                    let is_dir = match &below {
                        Some(at) => {
                            lower = Path::new(&at.root).join(&at.path);
                            volcopy::open_dir_in_root(
                                volcopy::open_dir(Path::new(&at.root))?.as_fd(),
                                &at.path,
                            )?
                            .is_some()
                        }
                        None => lower.is_dir(),
                    };
                    if !is_dir {
                        return Err(io_err(format!(
                            "the lower directory {} of the overlay volume is not a directory",
                            lower.display()
                        )));
                    }
                    ov.owner = Some(velarx_wire::request::Owner {
                        uid: host_of(&config.uid_mappings, 0, "uid")?,
                        gid: host_of(&config.gid_mappings, 0, "gid")?,
                    });
                    ov.lower = Some(lower.to_string_lossy().into_owned());
                    // (a place inside a volume is looked up in it by the monitor,
                    // the lower, the upper and the work directory alike)
                    let to = |p: &str| -> ContainerResult<Option<velarx_wire::request::InVolume>> {
                        Ok(
                            inside(p, true)?.map(|(r, path)| velarx_wire::request::InVolume {
                                root: r.to_string_lossy().into_owned(),
                                path,
                            }),
                        )
                    };
                    ov.lower_in = match below {
                        Some(at) => Some(at),
                        None => to(&m.source)?,
                    };
                    ov.upper_in = ov.upperdir.as_deref().map(to).transpose()?.flatten();
                    ov.work_in = ov.workdir.as_deref().map(to).transpose()?.flatten();
                    let merged = bundle.join("ovol").join(overlay_index.to_string());
                    fs::create_dir_all(&merged)?;
                    m.source = merged.to_string_lossy().into_owned();
                    m.overlay = Some(ov);
                    overlay_index += 1;
                    continue;
                }
                if m.subpath.is_some()
                    && m.volume.is_none()
                    && m.mount_type.as_deref() != Some("bind")
                {
                    return Err(io_err(format!(
                        "the mount at {} has a subpath but no volume",
                        m.target
                    )));
                }
                if let Some(opt) = m.idmap.clone() {
                    if !own_ns {
                        return Err(io_err(format!(
                            "the idmap option of {} needs a user namespace (--userns or --uidmap)",
                            m.target
                        )));
                    }
                    let (u, g) =
                        idmap::parse_mount_idmap(&opt, &config.uid_mappings, &config.gid_mappings)
                            .map_err(|e| io_err(e.to_string()))?;
                    idmap::validate(&u).map_err(|e| io_err(e.to_string()))?;
                    idmap::validate(&g).map_err(|e| io_err(e.to_string()))?;
                    (m.uid_mappings, m.gid_mappings) = (u, g);
                }
                let idmapped = m.idmap.is_some();
                // the owner as the volume stores it
                let (set_uid, set_gid) = if idmapped {
                    (uid, gid)
                } else {
                    (host_uid, host_gid)
                };

                if let Some(image) = m.image.clone() {
                    if image.rw {
                        return Err(io_err(
                            "read-write image mounts are not supported yet".into(),
                        ));
                    }
                    let record = self
                        .image_service
                        .get(&image.image)
                        .await
                        .map_err(|_| ContainerError::ImageNotFound(image.image.clone()))?;
                    let layers = self.image_layers(&record).await?;
                    if let (Some(why), Some(d)) = (enforced, &image.digest) {
                        self.image_service
                            .verify_pinned(
                                &format!("--mount type=image,source=@{d}"),
                                &d.parse::<velarx_types::digest::Digest>().map_err(|e| {
                                    ContainerError::InvalidArgument(format!(
                                        "{d}: not a digest: {e}"
                                    ))
                                })?,
                                why,
                                &record,
                                &layers,
                            )
                            .await?;
                    }
                    // (as for the image of the container: refused now, and
                    // again at every start)
                    let accepted = if enforced.is_some() {
                        Some(
                            self.image_service
                                .create_digests(
                                    &record,
                                    &layers,
                                    config.security_opt.verity_enforce,
                                )
                                .map_err(|e| {
                                    let source = match &image.digest {
                                        Some(digest) => format!("@{digest}"),
                                        None => record.id[..record.id.len().min(12)].to_string(),
                                    };
                                    ContainerError::InvalidArgument(format!(
                                        "--mount type=image,source={source}: {e}"
                                    ))
                                })?,
                        )
                    } else {
                        None
                    };
                    // with the mapping of the container (idmapped)
                    let mapping = own_ns
                        .then(|| self.translation(&config.uid_mappings, &config.gid_mappings));
                    // (how the owners are shown: the driver refuses owners
                    // outside it at the create already, as at each start)
                    let translate = self.translation(&config.uid_mappings, &config.gid_mappings);
                    // what the driver cannot do is refused before anything is
                    // made (a driver without image mounts, a user namespace
                    // it cannot show the ids of)
                    self.image_service
                        .check_container_request(own_ns, true)
                        .map_err(|e| {
                            ContainerError::InvalidArgument(format!("--mount type=image: {e}"))
                        })?;
                    let container = crate::storage_driver::Writable::new(&config.id, bundle);
                    let mount = velarx_graph::MountRequest {
                        container: &container,
                        purpose: velarx_graph::Purpose::Volume {
                            index: image_index as u32,
                        },
                        image: &record,
                        layers: &layers,
                        mapping: mapping.as_ref(),
                        translate: Some(&translate),
                        idmap_mount: crate::services::lifecycle::root_fd::may_idmap_mounts(own_ns),
                        label: label.as_deref(),
                        verity: match &accepted {
                            Some(accepted) => velarx_graph::VerityAsk::Enforce { accepted },
                            None => velarx_graph::VerityAsk::Off,
                        },
                        volatile: false,
                    };
                    // what the driver keeps for this container's mount, and
                    // the plan as the monitor reads it: no descriptor is made
                    // here, the start asks for them and numbers them
                    let planned = self.image_service.image_volume_create(&mount).await?;
                    crate::services::lifecycle::root_fd::require_volume_label(
                        self.storage().name(),
                        &planned,
                        label.as_deref(),
                    )?;
                    crate::services::lifecycle::root_fd::count_volume_fd(
                        self.storage().name(),
                        &planned,
                        &mut mount_fds,
                    )?;
                    let cm = crate::services::lifecycle::root_fd::plan_of(
                        &planned.plan,
                        planned.idmap,
                        None,
                        false,
                    );
                    m.source = self
                        .prepare_image_mount(image_index, &image, &layers, bundle)?
                        .to_string_lossy()
                        .to_string();
                    velarx_fuse::plan::write(
                        &bundle.join("imagevol"),
                        &format!("{image_index}."),
                        &cm,
                    )?;
                    image_index += 1;
                    continue;
                }

                if let Some(name) = m.volume.clone() {
                    let vol = self.volume_service.get(&name).await?;
                    let subpath = m.subpath.clone();
                    let nocopy =
                        m.nocopy || vol.options.keys().any(|k| k.eq_ignore_ascii_case("nocopy"));
                    let (undo_u, undo_g) = (m.uid_mappings.clone(), m.gid_mappings.clone());
                    let (mountpoint, target, state, chown_u) = (
                        vol.mountpoint.clone(),
                        m.target.clone(),
                        vol.state.clone(),
                        m.chown,
                    );
                    // (a container made from a directory reads that one)
                    let rootfs_path = config.rootfs.as_ref().map(|d| d.path.clone());
                    let tree = match (&rootfs_path, &merged) {
                        (Some(_), _) => None,
                        (None, Some(t)) => Some(t.clone()),
                        (None, None) => {
                            let t = self.image_view(layers)?;
                            merged = Some(t.clone());
                            Some(t)
                        }
                    };
                    let layer_digests = layer_digests.clone();
                    let (objects, verity, fetcher, translate) = (
                        self.image_service.objects(),
                        self.image_service.verity(),
                        self.image_service.clone(),
                        translate.clone(),
                    );
                    let sub = subpath.clone();
                    let (chown_uid, chown_gid) = (host_uid, host_gid);
                    let new_state = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
                        let vol_fd = volcopy::open_dir(&mountpoint)?;
                        // a sub path is looked up inside the volume: the
                        // copy-up and the owner go to that directory (the
                        // monitor looks it up again when it mounts it)
                        let vol_fd = match &sub {
                            None => vol_fd,
                            Some(sub) => match volcopy::open_dir_in_root(vol_fd.as_fd(), sub)? {
                                Some(dir) => dir,
                                // a file: nothing to copy into it
                                None => {
                                    let other = |m: String| std::io::Error::other(m);
                                    volcopy::open_path_in_root(vol_fd.as_fd(), sub)?
                                        .ok_or_else(|| other(format!("the volume has no {sub}")))?;
                                    if chown_u {
                                        return Err(other(format!(
                                            "the U option needs a directory: {sub} of the \
                                             volume is not one"
                                        )));
                                    }
                                    return Ok(state);
                                }
                            },
                        };
                        // U: the directory that is mounted, through the
                        // descriptor that was looked up inside the volume
                        if chown_u && sub.is_some() {
                            volcopy::chown_tree(&vol_fd, chown_uid, chown_gid)?;
                        }
                        let (root_fd, tree_source, fd_source);
                        let source: &dyn volcopy::ImageSource = match (&rootfs_path, &tree) {
                            (Some(path), _) => {
                                root_fd = volcopy::open_dir(path)?;
                                fd_source = volcopy::FdSource(root_fd.as_fd());
                                &fd_source
                            }
                            (None, Some(tree)) => {
                                tree_source = crate::services::imagecopy::TreeSource {
                                    tree: &**tree,
                                    layers: &layer_digests,
                                    objects: &objects,
                                    verity,
                                    fetcher: Some(&*fetcher),
                                    translate: &translate,
                                };
                                &tree_source
                            }
                            (None, None) => unreachable!("an image has a tree"),
                        };
                        volcopy::first_use(
                            &volcopy::FirstUse {
                                source,
                                volume: vol_fd.as_fd(),
                                target: &target,
                                copy_up: !nocopy,
                                owner: Some((set_uid, set_gid)),
                                follow_image: !chown_u,
                                undo: (!undo_u.is_empty()).then_some((&undo_u[..], &undo_g[..])),
                            },
                            state,
                        )
                    })
                    .await
                    .map_err(|e| io_err(e.to_string()))??;
                    // the state is the volume's, not of a directory of it
                    if new_state != vol.state && subpath.is_none() {
                        self.volume_service.set_state(&name, &new_state).await?;
                    }
                    if subpath.is_some() {
                        m.subpath_root = Some(vol.mountpoint.to_string_lossy().into_owned());
                    }
                } else if m.subpath.is_some() {
                    // a host directory: its sub path is looked up inside it
                    // as in a volume; when it is inside a volume, the whole
                    // path is looked up in the volume (no link in it is
                    // followed out of it)
                    host_subpath(m, &roots)?;
                }
                if m.subpath_root.is_some() {
                    // the monitor mounts the directory or file at
                    // `bundle/subvol/N`, the source of the mount
                    let at = bundle.join("subvol").join(subpath_index.to_string());
                    fs::create_dir_all(&at)?;
                    m.source = at.to_string_lossy().into_owned();
                    subpath_index += 1;
                }

                // (a sub path of a volume was given its owner above)
                if m.chown && m.subpath.is_none() {
                    match m.mount_type.as_deref() {
                        Some("tmpfs") => {
                            m.options.push(format!("uid={uid}"));
                            m.options.push(format!("gid={gid}"));
                        }
                        _ => {
                            let follow = !keeps_link(&m.options);
                            let placed = match m.volume {
                                None => inside(&m.source, follow)?,
                                Some(_) => None,
                            };
                            if let Some((root, rel)) = placed {
                                // through the descriptor looked up in the volume
                                tokio::task::spawn_blocking(move || {
                                    volcopy::chown_in_root(
                                        &root, &rel, host_uid, host_gid, false, follow,
                                    )
                                })
                                .await
                                .map_err(|e| io_err(e.to_string()))??;
                            } else {
                                let source = PathBuf::from(&m.source);
                                if m.volume.is_none() && !volcopy::chown_allowed(&source) {
                                    return Err(io_err(format!(
                                        "the U option is refused for {}: it is a system directory",
                                        source.display()
                                    )));
                                }
                                tokio::task::spawn_blocking(move || {
                                    volcopy::chown_path(&source, host_uid, host_gid)
                                })
                                .await
                                .map_err(|e| io_err(e.to_string()))??;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// The sources of the mounts of the final specification that are inside
    /// a volume: a container that has the volume can put a link in the place
    /// of a component of the path between the check of the engine and the
    /// mount of the runtime, and the bind would come from outside of the
    /// volume.  The source is looked up inside the volume when the container
    /// starts, and the bundle has a mount of what was found at
    /// `bundle/pin/N`, which the specification names instead (podman does as
    /// much for the sub path of a volume).  Binds of the user, of CDI and of
    /// the plugins of NRI are all in `spec`, and so are the options about
    /// links, refused here for a runtime without them.
    pub(super) async fn pin_spec_mounts(
        &self,
        config: &mut ContainerConfig,
        spec: &mut serde_json::Value,
        bundle: &Path,
    ) -> ContainerResult<()> {
        let runtime = config
            .runtime
            .as_deref()
            .unwrap_or(self.runtime.runtime_path());
        check_link_options(spec, runtime)?;
        let roots = self.volume_service.volume_roots().await?;
        pin_mounts(spec, &mut config.pinned_sources, bundle, &roots)
    }

    /// `U` at every start but the first (podman's ChangeHostPathOwnership):
    /// what was given back to someone else since is recursively given to the
    /// user again, when the directory (or file) mounted has another owner.
    pub(crate) async fn chown_mounts_again(&self, config: &ContainerConfig) -> ContainerResult<()> {
        use crate::services::volcopy;
        let io_err = |m: String| ContainerError::Io(std::io::Error::other(m));
        let todo: Vec<_> = config
            .mounts
            .iter()
            .filter(|m| m.chown && m.mount_type.as_deref() != Some("tmpfs"))
            .collect();
        if todo.is_empty() {
            return Ok(());
        }
        let (uid, gid) = config
            .process_user
            .as_ref()
            .map_or((0, 0), |u| (u.uid, u.gid));
        let host = |maps: &[IdMapping], id: u32| -> ContainerResult<u32> {
            if config.uid_mappings.is_empty() {
                return Ok(id);
            }
            velarx_base::idmap::to_parent(maps, id).ok_or_else(|| {
                io_err(format!(
                    "the id {id} of the user is not mapped in the user namespace"
                ))
            })
        };
        let (host_uid, host_gid) = (
            host(&config.uid_mappings, uid)?,
            host(&config.gid_mappings, gid)?,
        );
        let roots = self.volume_service.volume_roots().await?;
        for m in todo {
            let (source, root, sub) = (
                PathBuf::from(&m.source),
                m.subpath_root.clone().map(PathBuf::from),
                m.subpath_in_root(),
            );
            // a bind of a place inside a volume: through the volume
            let follow = !keeps_link(&m.options);
            let placed = match (&root, m.volume.is_none()) {
                (None, true) => velarx_base::volroot::locate(&roots, &source, follow)?,
                _ => None,
            };
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                use std::os::unix::fs::MetadataExt;
                if let Some((root, rel)) = placed {
                    // (a source that is gone is the runtime's to report; a
                    // look that leaves the volume is refused)
                    let done =
                        volcopy::chown_in_root(&root, &rel, host_uid, host_gid, true, follow);
                    return match done {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        r => r,
                    };
                }
                // a sub path is looked up inside the volume again
                if let (Some(root), Some(sub)) = (root, sub) {
                    let vol = volcopy::open_dir(&root)?;
                    let Some(dir) = volcopy::open_dir_in_root(vol.as_fd(), &sub)? else {
                        return Ok(());
                    };
                    let st = rustix::fs::fstat(&dir)?;
                    if (st.st_uid, st.st_gid) != (host_uid, host_gid) {
                        volcopy::chown_tree(&dir, host_uid, host_gid)?;
                    }
                    return Ok(());
                }
                // (a source that is gone is the runtime's to report)
                let Ok(st) = std::fs::symlink_metadata(&source) else {
                    return Ok(());
                };
                if (st.uid(), st.gid()) != (host_uid, host_gid) {
                    volcopy::chown_path(&source, host_uid, host_gid)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| io_err(e.to_string()))??;
        }
        Ok(())
    }

    /// An image to mount in a container: the monitor mounts the images of its
    /// layers (with the ids of the container) and binds it where the OCI
    /// mount expects it, `bundle/imagevol/N`.
    pub(super) fn prepare_image_mount(
        &self,
        index: usize,
        image: &crate::container::ImageMountConfig,
        layers: &[LayerRecord],
        bundle: &Path,
    ) -> ContainerResult<PathBuf> {
        let io_err = |m: String| ContainerError::Io(std::io::Error::other(m));
        if let Some(sub) = &image.subpath {
            // The monitor resolves it inside the image again; this tells the
            // user now.
            let tree = self.image_view(layers)?;
            let is_dir = tree
                .resolve(sub.trim_start_matches('/'))
                .and_then(|n| tree.node(n))
                .is_some_and(|n| n.entry.entry_type == velarx_storage::TocEntryType::Dir);
            if !is_dir {
                return Err(io_err(format!("the image has no directory {sub}")));
            }
        }
        let dir = bundle.join("imagevol");
        fs::create_dir_all(dir.join(index.to_string()))?;
        Ok(dir.join(index.to_string()))
    }

    pub(super) async fn layers_of(
        &self,
        image: &velarx_db::ImageRecord,
    ) -> ContainerResult<Vec<LayerRecord>> {
        // (an image being pulled has its layers in the staging area, those
        // the store has already in the store)
        let layers = if image.is_lazy {
            self.image_service.staged_layers(&image.id).await?
        } else {
            self.db.get_image_layers(&image.id).await?
        };
        Ok(layers)
    }

    /// What each image mount of `mounts` names when it is an artifact: the
    /// artifacts of the store that no image has the name of (a pull of the
    /// kubelet, which does not say which it wants, made it).
    pub(super) async fn artifact_volumes(
        &self,
        mounts: &[ImageMountRequest],
    ) -> ContainerResult<Vec<Option<Artifact>>> {
        let mut not_images = Vec::new();
        for m in mounts {
            if self.image_service.get(&m.image).await.is_err() {
                not_images.push(m.image.clone());
            }
        }
        let wanted: Vec<String> = mounts.iter().map(|m| m.image.clone()).collect();
        let dir = self.root_dir.join("artifacts");
        tokio::task::spawn_blocking(move || {
            // (the store is made only for a name that is no image)
            if not_images.is_empty() {
                return Ok(vec![None; wanted.len()]);
            }
            let store = ArtifactStore::open(&dir)
                .map_err(|e| ContainerError::InvalidArgument(e.to_string()))?;
            Ok(wanted
                .iter()
                .map(|w| {
                    if not_images.contains(w) {
                        store.get_manifest(w).ok()
                    } else {
                        None
                    }
                })
                .collect())
        })
        .await
        .map_err(|e| ContainerError::InvalidArgument(e.to_string()))?
    }

    /// The mounts of the `--mount type=artifact` of `args`: each file of an
    /// artifact of the store bound read-only (it is the blob of the store,
    /// named by its digest), where podman puts it: on `dst` if it is a file
    /// of the image or is not in it (one file), else in the directory.
    /// An image volume of an artifact is the directory of its files.
    pub(super) async fn artifact_mounts(
        &self,
        args: &[String],
        volumes: &[(&ImageMountRequest, &Artifact)],
        layers: &[LayerRecord],
        bundle: &Path,
    ) -> ContainerResult<Vec<MountConfig>> {
        use crate::services::artifact::{mount_targets, parse_artifact_mount};
        let invalid = |e: ArtifactError| ContainerError::InvalidArgument(e.to_string());
        let mut specs = Vec::new();
        for a in args {
            if let Some(spec) = parse_artifact_mount(a).map_err(invalid)? {
                specs.push(spec);
            }
        }
        if specs.is_empty() && volumes.is_empty() {
            return Ok(Vec::new());
        }
        let tree = self.image_view(layers)?;
        let volumes: Vec<(ImageMountRequest, Artifact)> = volumes
            .iter()
            .map(|(m, a)| ((*m).clone(), (*a).clone()))
            .collect();
        let (store_dir, dir) = (self.root_dir.join("artifacts"), bundle.join("artifacts"));
        tokio::task::spawn_blocking(move || {
            let store = ArtifactStore::open(&store_dir).map_err(invalid)?;
            // The blobs are linked in the bundle, which the container can
            // reach (the store is the user's, it may not be); a copy on
            // another file system.
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .mode(0o755)
                    .recursive(true)
                    .create(&dir)?;
            }
            let dest_is_dir = |dest: &str| {
                tree.resolve_following(dest).and_then(|n| {
                    tree.node(n)
                        .map(|n| matches!(n.entry.entry_type, velarx_storage::TocEntryType::Dir))
                })
            };
            // (what each file is of: nothing for a `--mount type=artifact`)
            let mut placed = Vec::new();
            for spec in specs {
                let artifact = store.get(&spec.source).map_err(invalid)?;
                let blobs = store
                    .blob_paths(&artifact, &spec.filter())
                    .map_err(invalid)?;
                for (source, target) in
                    mount_targets(&spec, &blobs, dest_is_dir(&spec.dest)).map_err(invalid)?
                {
                    placed.push((
                        source,
                        target,
                        None,
                        Some("z".to_string()),
                        artifact.name.clone(),
                    ));
                }
            }
            for (m, artifact) in &volumes {
                let target = crate::services::clean_target(&m.target)?;
                if dest_is_dir(&target) == Some(false) {
                    return Err(ContainerError::InvalidArgument(format!(
                        "{target}: an artifact is mounted on a directory, not on a file"
                    )));
                }
                let blobs = store
                    .volume_blobs(artifact, m.subpath.as_deref().unwrap_or_default())
                    .map_err(invalid)?;
                let volume = ArtifactVolume {
                    image: artifact.digest.hex(),
                    target: target.clone(),
                    subpath: m.subpath.clone(),
                };
                for b in blobs {
                    placed.push((
                        b.path,
                        format!("{}/{}", target.trim_end_matches('/'), b.name),
                        Some(volume.clone()),
                        (!m.keep_labels).then(|| "z".to_string()),
                        artifact.name.clone(),
                    ));
                }
            }
            let mut out = Vec::new();
            for (n, (source, target, artifact_volume, relabel, name)) in
                placed.into_iter().enumerate()
            {
                let linked = dir.join(n.to_string());
                link_blob(&source, &linked, &name)?;
                out.push(MountConfig {
                    source: linked.to_string_lossy().into_owned(),
                    target,
                    mount_type: Some("bind".to_string()),
                    // read-only: the source is the blob of the store
                    options: vec!["bind".into(), "ro".into()],
                    artifact_volume,
                    // (the files are read-only and are the blobs of the
                    // store, which the other containers read too: the shared
                    // label, never a container's own, whatever the kubelet
                    // asks for its other volumes)
                    relabel,
                    ..Default::default()
                });
            }
            Ok(out)
        })
        .await
        .map_err(|e| ContainerError::InvalidArgument(e.to_string()))?
    }

    /// Relabel what the container mounts: the files of its bundle and its
    /// secrets with its own label, the `:z` sources with the shared one, the
    /// `:Z` ones with its own.
    async fn volume_roots_for_relabel(&self) -> ContainerResult<Vec<PathBuf>> {
        Ok(self.volume_service.volume_roots().await?)
    }

    /// With `again`, at a start: only the `:z` and `:Z` sources, and of
    /// those only what does not have the label (what is there may not be
    /// what was there when the container was made).
    pub(crate) async fn relabel_mounts(
        &self,
        config: &ContainerConfig,
        bundle_path: &Path,
        again: bool,
    ) -> ContainerResult<()> {
        use crate::container::selinux;
        let Some(s) = config.selinux.as_ref().filter(|_| selinux::enabled()) else {
            return Ok(());
        };
        if again && config.mounts.iter().all(|m| m.relabel.is_none()) {
            return Ok(());
        }
        let (_, Some(label)) = selinux::labels(s, config.privileged, selinux::Contexts::host())
        else {
            return Ok(());
        };
        let roots = self.volume_roots_for_relabel().await?;
        let engine = [self.state_dir.clone(), self.root_dir.clone()];
        let secrets = self.secrets_dir();
        let fail = |src: &str, e: std::io::Error| {
            ContainerError::InvalidArgument(format!("cannot relabel {src}: {e}"))
        };
        for m in &config.mounts {
            // (the source of a sub path is where the monitor mounts it: what
            // is mounted there is looked up in its root)
            let sub = m.subpath_root.as_deref().zip(m.subpath_in_root());
            let sub = sub.map(|(root, rel)| {
                let root = PathBuf::from(root);
                let path = root.join(rel.trim_start_matches('/'));
                (root, path)
            });
            let src = sub
                .as_ref()
                .map_or(Path::new(&m.source), |(_, path)| path.as_path());
            // (the links of the files of an artifact are the blobs of the
            // store themselves: they get the shared label, or none)
            let (own, label_of_mount) =
                source_label(src, bundle_path, &secrets, m.relabel.as_deref(), &label);
            let Some(l) = label_of_mount else {
                continue;
            };
            if again && (own || m.relabel.is_none()) {
                continue;
            }
            // a named volume is in the directory of the engine
            let forbidden: &[std::path::PathBuf] = if own || m.volume.is_some() {
                &[]
            } else {
                &engine
            };
            // (a link that is mounted or copied gets the label, never what
            // it leads to)
            let follow = !keeps_link(&m.options);
            // (a bind of a place inside a volume is looked up in it)
            let placed = match &sub {
                Some((root, _)) => {
                    velarx_base::volroot::locate(std::slice::from_ref(root), src, follow)
                }
                None if !own && m.volume.is_none() => {
                    velarx_base::volroot::locate(&roots, src, follow)
                }
                None => Ok(None),
            }
            .map_err(|e| fail(&m.source, e))?;
            match placed {
                Some((root, rel)) => {
                    selinux::relabel_in_root(&root, &rel, &l, forbidden, follow, again)
                }
                None => selinux::relabel_source(src, &l, forbidden, follow, again),
            }
            .map_err(|e| fail(&m.source, e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod glob_tests {
    use super::*;

    #[test]
    fn a_glob_mount_is_a_bind_mount_of_each_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display().to_string();
        for f in ["v1a", "v1b", "v2", ".v1hidden"] {
            fs::write(dir.path().join(f), "").unwrap();
        }
        let found = glob_paths(&format!("{root}/v1*")).unwrap();
        assert_eq!(found, [format!("{root}/v1a"), format!("{root}/v1b")]);
        assert!(glob_paths(&format!("{root}/v3*")).unwrap().is_empty());
        assert_eq!(
            glob_paths(&format!("{root}/.v?hidden")).unwrap(),
            [format!("{root}/.v1hidden")]
        );
        // (as Go's: a star matches a dot)
        assert_eq!(glob_paths(&format!("{root}/*")).unwrap().len(), 4);

        let mounts = expand_glob_mount(&format!("type=glob,src={root}/v1*,ro"))
            .unwrap()
            .unwrap();
        assert_eq!(
            mounts,
            [
                format!("type=bind,source={root}/v1a,target={root}/v1a,ro"),
                format!("type=bind,source={root}/v1b,target={root}/v1b,ro"),
            ]
        );
        let under = expand_glob_mount(&format!("type=glob,source={root}/v2,destination=/d/"))
            .unwrap()
            .unwrap();
        assert_eq!(under, [format!("type=bind,source={root}/v2,target=/d/v2")]);
        assert!(expand_glob_mount("type=bind,src=/a,dst=/b")
            .unwrap()
            .is_none());
        let none = expand_glob_mount(&format!("type=glob,src={root}/zz*")).unwrap_err();
        assert!(
            none.to_string().contains("no file paths matching glob"),
            "{none}"
        );
        let none = expand_glob_mount("type=glob,dst=/d").unwrap_err();
        assert_eq!(none.to_string(), "no file paths matching glob \"\"");
    }
}

#[cfg(test)]
mod image_volume_tests {
    use super::*;

    /// A volume of the image config is a path: `/:/host` is an anonymous
    /// volume at that path, not a bind mount of the root of the host, and a
    /// `,` or a `"` makes no option and no other field.
    #[test]
    fn a_volume_of_an_image_is_a_path_whatever_it_holds() {
        for tmpfs in [false, true] {
            for path in [
                "/:/host",
                "/a:/b:ro",
                "/a,suid,dev,exec,size=1g",
                "/a,target=/etc",
                "/a\"b",
                "/a\",b",
                "/a b/é",
            ] {
                let spec = image_volume_spec(path, tmpfs).unwrap();
                assert_eq!(spec.target, path, "{path} {tmpfs}");
                assert_eq!(spec.source, None, "{path} {tmpfs}");
                let kind = if tmpfs {
                    MountType::Tmpfs
                } else {
                    MountType::Volume
                };
                assert_eq!(spec.mount_type, kind, "{path}");
                assert!(!spec.options.read_only, "{path}");
                assert!(
                    spec.options.extra.is_empty() && spec.options.tmpfs.is_empty(),
                    "{path}"
                );
            }
        }
    }

    /// What a key of an image becomes, as `gather_mounts` makes it: the
    /// key cleaned, then the mount resolved.  A key is refused, or it is a
    /// volume of the engine (or a tmpfs) at that path with the options of
    /// any image volume: never a host path, another type or an option.
    #[tokio::test]
    async fn no_key_of_an_image_makes_a_host_mount_or_an_option() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_in_memory().await.unwrap();
        let volumes_dir = dir.path().join("volumes");
        let svc = VolumeService::new(db, volumes_dir.clone()).unwrap();
        let made = |key: &str, tmpfs: bool| {
            let svc = &svc;
            let key = key.to_string();
            async move {
                let target = crate::services::clean_target(&key).ok()?;
                let spec = image_volume_spec(&target, tmpfs).unwrap();
                let (cfg, _) = svc.resolve_mount_new(spec, Some("c")).await.unwrap();
                Some((target, cfg))
            }
        };
        let long = format!("/{}", "a/".repeat(3000));
        let refused = [
            "",
            "relative",
            "a:/b",
            "type=bind,src=/,dst=/h",
            "//",
            "/..",
            "/./",
            "\"",
            "\0",
            "/a\0b",
        ];
        let taken = [
            "/:/host",
            "/a,suid,dev,exec,size=1g",
            "/a,O,upperdir=/u,workdir=/w",
            "/a:/b:Z,U,idmap",
            "/type=bind,src=/,dst=/h",
            "/a/../b",
            "/../../etc",
            "/\"",
            "/proc",
            "/sys",
            "/etc/passwd",
            long.as_str(),
        ];
        for tmpfs in [false, true] {
            let (_, plain) = made("/plain", tmpfs).await.unwrap();
            for key in refused {
                assert!(made(key, tmpfs).await.is_none(), "{key:?}");
            }
            for key in taken {
                let (target, cfg) = made(key, tmpfs).await.unwrap();
                assert_eq!(cfg.target, target, "{key:?}");
                assert!(!target.contains("/../") && !target.ends_with("/.."));
                assert_eq!(cfg.mount_type, plain.mount_type, "{key:?}");
                assert_eq!(cfg.options, plain.options, "{key:?}");
                assert!(
                    !cfg.chown
                        && !cfg.nocopy
                        && cfg.relabel.is_none()
                        && cfg.idmap.is_none()
                        && cfg.subpath.is_none()
                        && cfg.image.is_none(),
                    "{key:?}"
                );
                if tmpfs {
                    assert_eq!(cfg.source, plain.source, "{key:?}");
                    assert_eq!(cfg.volume, None, "{key:?}");
                } else {
                    // (an anonymous volume of its own, in the engine's dir)
                    let name = cfg.volume.clone().unwrap();
                    assert!(name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()));
                    assert!(
                        Path::new(&cfg.source).starts_with(volumes_dir.join(&name)),
                        "{key:?} {}",
                        cfg.source
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod glob_name_tests {
    use super::*;

    /// The argument of a glob mount is read as that of any `--mount`: a
    /// quoted field holds a `,`.
    #[test]
    fn the_source_of_a_glob_mount_may_hold_a_comma() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display().to_string();
        fs::write(dir.path().join("a,b1"), "").unwrap();
        let mounts = expand_glob_mount(&format!(r#"type=glob,"src={root}/a,b*",ro"#))
            .unwrap()
            .unwrap();
        assert_eq!(mounts.len(), 1);
        let spec = MountSpec::parse_mount_arg(&mounts[0]).unwrap();
        assert_eq!(spec.source.unwrap(), format!("{root}/a,b1"));
        assert!(spec.options.read_only);
    }

    /// A file name is a name: a `,` or a `"` in it makes no option of the
    /// bind mounts the glob is expanded to.
    #[test]
    fn a_comma_in_a_file_name_makes_no_option() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display().to_string();
        let names = ["a,rw", "b,target=etc", "c\"d"];
        for f in names {
            fs::write(dir.path().join(f), "").unwrap();
        }
        let mounts = expand_glob_mount(&format!("type=glob,src={root}/*"))
            .unwrap()
            .unwrap();
        assert_eq!(mounts.len(), names.len());
        for arg in &mounts {
            let spec = MountSpec::parse_mount_arg(arg).unwrap();
            let name = spec.source.as_deref().unwrap().strip_prefix(&root).unwrap();
            assert!(names.contains(&name.trim_start_matches('/')), "{arg}");
            assert_eq!(spec.target, spec.source.clone().unwrap(), "{arg}");
            assert!(
                !spec.options.read_only && spec.options.extra.is_empty(),
                "{arg}"
            );
        }
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;
    use serde_json::json;

    /// A volume `v` laid out as the engine does, and a bundle.
    fn laid() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(d.path()).unwrap();
        let data = base.join("volumes/v/_data");
        fs::create_dir_all(data.join("a")).unwrap();
        fs::create_dir_all(base.join("bundle")).unwrap();
        (d, data, base)
    }

    fn pin(
        spec: &mut serde_json::Value,
        base: &Path,
    ) -> ContainerResult<Vec<crate::monitor::config::SubpathVolume>> {
        let mut pinned = Vec::new();
        pin_mounts(spec, &mut pinned, &base.join("bundle"), &[])?;
        Ok(pinned)
    }

    #[test]
    fn the_link_options_are_refused_for_a_runtime_without_them() {
        use velarx_base::testing::{write_runtime, CRUN_FEATURES, RUNC_FEATURES};
        let d = tempfile::tempdir().unwrap();
        let (crun, other) = (d.path().join("crun"), d.path().join("other"));
        write_runtime(&crun, Some(CRUN_FEATURES));
        write_runtime(&other, Some(RUNC_FEATURES));
        for (option, named) in [
            ("src-nofollow", "src-nofollow"),
            ("dest-nofollow", "dest-nofollow"),
            ("copy-symlink", "no-dereference"),
        ] {
            let spec = json!({"mounts": [
                {"destination": "/a", "options": ["rbind"]},
                {"destination": "/b", "options": ["rbind", option]},
            ]});
            check_link_options(&spec, &crun).unwrap();
            let e = check_link_options(&spec, &other).unwrap_err().to_string();
            assert!(
                e.contains(named) && e.contains(other.to_str().unwrap()),
                "{e}"
            );
        }
        let plain = json!({"mounts": [{"destination": "/a", "options": ["rbind"]}]});
        check_link_options(&plain, &other).unwrap();
    }

    #[test]
    fn the_binds_of_a_volume_are_looked_up_in_it_whoever_added_them() {
        let (_d, data, base) = laid();
        // (a bind of the user, one of CDI with the option, one of a plugin
        // with the type, a tmpfs, a path of the host and the volume itself)
        let mut spec = json!({"mounts": [
            {"destination": "/1", "type": "bind", "source": data.join("a/x"), "options": ["rbind"]},
            {"destination": "/2", "type": "none", "source": data.join("a"), "options": ["rbind", "ro"]},
            {"destination": "/3", "type": "bind", "source": data.join("l"), "options": ["rbind", "copy-symlink"]},
            {"destination": "/4", "type": "tmpfs", "source": "tmpfs", "options": []},
            {"destination": "/5", "type": "bind", "source": base.join("elsewhere"), "options": ["rbind"]},
            {"destination": "/6", "type": "bind", "source": data, "options": ["rbind"]},
            {"destination": "/7", "type": "bind", "source": base.join("volumes/v/../v/_data/b"), "options": ["rbind"]},
            {"destination": "/8", "type": "bind", "source": data.join("l"), "options": ["rbind", "src-nofollow"]},
            {"destination": "/9", "type": "bind", "source": data.join("l"), "options": ["rbind", "dest-nofollow"]},
        ]});
        let pinned = pin(&mut spec, &base).unwrap();
        let sources: Vec<_> = spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["source"].as_str().unwrap().to_string())
            .collect();
        let pin_at = |n: usize| base.join("bundle/pin").join(n.to_string());
        assert_eq!(sources[0], pin_at(0).to_str().unwrap());
        assert_eq!(sources[1], pin_at(1).to_str().unwrap());
        assert_eq!(sources[2], pin_at(2).to_str().unwrap());
        assert_eq!(sources[3], "tmpfs");
        assert_eq!(sources[4], base.join("elsewhere").to_str().unwrap());
        assert_eq!(sources[5], data.to_str().unwrap());
        assert_eq!(sources[6], pin_at(3).to_str().unwrap());
        let got: Vec<_> = pinned
            .iter()
            .map(|p| (p.subpath.as_str(), p.no_follow, p.volume == data))
            .collect();
        assert_eq!(
            got,
            [
                ("a/x", false, true),
                ("a", false, true),
                ("l", true, true),
                ("b", false, true),
                ("l", true, true),
                ("l", false, true)
            ]
        );
        assert!(pin_at(0).is_dir());
    }

    #[test]
    fn a_bind_that_leaves_the_volume_is_refused() {
        let (_d, data, base) = laid();
        let mut spec = json!({"mounts": [
            {"destination": "/1", "type": "bind", "source": data.join("a/../../x"), "options": ["rbind"]},
        ]});
        let e = pin(&mut spec, &base).unwrap_err().to_string();
        assert!(e.contains("leaves the volume"), "{e}");
    }

    #[test]
    fn a_bind_reached_through_a_link_of_the_operator_is_pinned() {
        let (_d, data, base) = laid();
        std::os::unix::fs::symlink(&data, base.join("alias")).unwrap();
        let mut spec = json!({"mounts": [
            {"destination": "/1", "type": "bind", "source": base.join("alias/a"), "options": ["rbind"]},
        ]});
        let pinned = pin(&mut spec, &base).unwrap();
        assert_eq!(
            (pinned[0].volume.clone(), pinned[0].subpath.as_str()),
            (data, "a")
        );
    }

    #[test]
    fn a_hostpath_inside_a_volume_has_its_sub_path_looked_up_with_it() {
        let m = velarx_wire::request::MountConfig {
            subpath: Some("y".into()),
            subpath_root: Some("/v/_data".into()),
            subpath_via: Some("x".into()),
            ..Default::default()
        };
        assert_eq!(m.subpath_in_root().as_deref(), Some("x/y"));
        let m = velarx_wire::request::MountConfig {
            subpath: Some("y".into()),
            ..Default::default()
        };
        assert_eq!(m.subpath_in_root().as_deref(), Some("y"));
    }

    #[test]
    fn the_sub_path_of_a_hostpath_inside_a_volume_is_looked_up_from_the_volume() {
        let (_d, data, base) = laid();
        // a link another container put in the volume, to a host directory
        let host = base.join("host");
        fs::create_dir_all(host.join("y")).unwrap();
        std::os::unix::fs::symlink(&host, data.join("x")).unwrap();
        let bind = |source: PathBuf| velarx_wire::request::MountConfig {
            source: source.to_string_lossy().into_owned(),
            subpath: Some("y".into()),
            ..Default::default()
        };
        let mut m = bind(data.join("x"));
        host_subpath(&mut m, &[]).unwrap();
        // (not the canonical path of the link: the host's directory)
        assert_eq!(m.subpath_root.as_deref(), data.to_str());
        assert_eq!(m.subpath_via.as_deref(), Some("x"));
        assert_eq!(m.subpath_in_root().as_deref(), Some("x/y"));
        // a host directory is its own root, followed as the host has it
        let mut m = bind(base.join("host"));
        host_subpath(&mut m, &[]).unwrap();
        assert_eq!(m.subpath_root.as_deref(), host.to_str());
        assert_eq!(m.subpath_via, None);
    }

    /// `prepare_mounts` cannot be run without the whole engine, so the call
    /// site is read: the sub path of a bind is placed by `host_subpath` (a
    /// look in the volume), and nothing there canonicalizes a source, which
    /// would follow a link another container put in a volume.
    #[test]
    fn prepare_mounts_places_the_sub_path_of_a_bind_with_host_subpath() {
        let src = include_str!("mounts.rs");
        let from = src.find("pub(super) async fn prepare_mounts").unwrap();
        let to = src.find("pub(crate) async fn chown_mounts_again").unwrap();
        let body = &src[from..to];
        assert!(body.contains("host_subpath(m, &roots)?;"));
        assert!(!body.contains("canonicalize"));
    }
}

#[cfg(test)]
mod label_tests {
    use super::{link_blob, mount_label, source_label};
    use std::path::Path;

    const OWN: &str = "system_u:object_r:container_file_t:s0:c100,c200";

    #[test]
    fn the_label_of_a_mount_depends_on_whose_files_they_are() {
        // the container's own files, and :Z, get its label
        assert_eq!(mount_label(true, None, OWN).as_deref(), Some(OWN));
        assert_eq!(mount_label(true, Some("z"), OWN).as_deref(), Some(OWN));
        assert_eq!(mount_label(false, Some("Z"), OWN).as_deref(), Some(OWN));
        // :z the label every container may read
        assert_eq!(
            mount_label(false, Some("z"), OWN).as_deref(),
            Some("system_u:object_r:container_file_t:s0")
        );
        // nothing asked: left as they are
        assert_eq!(mount_label(false, None, OWN), None);
    }

    #[test]
    fn the_links_of_an_artifacts_files_are_never_given_the_label_of_a_container() {
        let (bundle, secrets) = (Path::new("/state/bundles/c1"), Path::new("/state/secrets"));
        let of = |src: &str, relabel| source_label(Path::new(src), bundle, secrets, relabel, OWN);
        let shared = Some("system_u:object_r:container_file_t:s0".to_string());
        // a link of a file of an artifact: the engine's, the shared label
        assert_eq!(
            of("/state/bundles/c1/artifacts/0", Some("z")),
            (true, shared)
        );
        // (and none when nothing asks)
        assert_eq!(of("/state/bundles/c1/artifacts/0", None), (true, None));
        // the other files of the bundle and the secrets: the container's own
        assert_eq!(
            of("/state/bundles/c1/hosts", None),
            (true, Some(OWN.into()))
        );
        assert_eq!(of("/state/secrets/s", None), (true, Some(OWN.into())));
        // what is not the engine's: as the mount asks
        assert_eq!(of("/srv/data", Some("Z")), (false, Some(OWN.into())));
        assert_eq!(of("/srv/data", None), (false, None));
    }

    #[test]
    fn a_blob_is_linked_and_a_link_that_fails_names_the_blob_and_the_artifact() {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let blob = dir.path().join("blob");
        std::fs::write(&blob, "x").unwrap();
        link_blob(&blob, &dir.path().join("l0"), "localhost/t/a").unwrap();
        assert_eq!(std::fs::read(dir.path().join("l0")).unwrap(), b"x");
        // (a link that exists: a failure that is not a copy's to mend)
        let e = link_blob(&blob, &dir.path().join("l0"), "localhost/t/a").unwrap_err();
        let text = e.to_string();
        assert!(
            text.contains("blob") && text.contains("artifact localhost/t/a"),
            "{text}"
        );
        // (the artifact removed since the container was asked for)
        let e = link_blob(
            &dir.path().join("gone"),
            &dir.path().join("l1"),
            "localhost/t/a",
        )
        .unwrap_err();
        assert!(
            e.to_string().contains(
                "artifact localhost/t/a was removed while the container was being created"
            ),
            "{e}"
        );
        // (another file system: a copy)
        let shm = tempfile::tempdir_in("/dev/shm").unwrap();
        link_blob(&blob, &shm.path().join("l2"), "localhost/t/a").unwrap();
        assert_eq!(std::fs::read(shm.path().join("l2")).unwrap(), b"x");
    }
}
/// [`make_absent_source`] for a mount with these options: a link that is
/// mounted or copied is there, wherever it leads.
fn make_bind_source(source: &Path, options: &[String]) -> ContainerResult<()> {
    if keeps_link(options) && source.is_symlink() {
        return Ok(());
    }
    make_absent_source(source)
}

/// Make `source`, the host path of a bind mount that is not there, as a
/// directory (mode 0755, the engine's user as owner).  It must be an
/// absolute path with no `.` and no `..`; a directory below a link that
/// leads nowhere is not made (what the mount would reach is not what the
/// path says), and a path that is there, whatever it is, is left as it is.
fn make_absent_source(source: &Path) -> ContainerResult<()> {
    use std::os::unix::fs::DirBuilderExt;
    let invalid = |why: String| ContainerError::InvalidArgument(why);
    if !source.is_absolute()
        || source.components().any(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(invalid(format!(
            "the source {} of a mount to make is not an absolute path with no . and no ..",
            source.display()
        )));
    }
    let mut at = PathBuf::new();
    let mut absent = false;
    for part in source.components() {
        at.push(part);
        if absent {
            fs::DirBuilder::new().mode(0o755).create(&at)?;
            continue;
        }
        match fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() && fs::metadata(&at).is_err() => {
                return Err(invalid(format!(
                    "the source {} of a mount to make is below a link that leads nowhere: {}",
                    source.display(),
                    at.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                absent = true;
                fs::DirBuilder::new().mode(0o755).create(&at)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod absent_source_tests {
    use super::*;

    #[test]
    fn a_dangling_link_that_is_mounted_is_not_a_source_to_make() {
        let d = tempfile::tempdir().unwrap();
        let link = d.path().join("l");
        std::os::unix::fs::symlink("nowhere", &link).unwrap();
        for o in ["src-nofollow", "copy-symlink"] {
            make_bind_source(&link, &[o.to_string()]).unwrap();
            assert!(!d.path().join("nowhere").exists(), "{o}");
        }
        // followed, it is what it leads to that is missing
        let _ = make_bind_source(&link, &[]);
        assert!(link.is_symlink());
        let absent = d.path().join("new");
        make_bind_source(&absent, &["src-nofollow".into()]).unwrap();
        assert!(absent.is_dir());
    }

    #[test]
    fn an_absent_source_is_made_as_a_directory_of_a_plain_path() {
        let dir = tempfile::tempdir().unwrap();
        let made = dir.path().join("a/b/c");
        make_absent_source(&made).unwrap();
        assert!(made.is_dir());
        // there already: as it is, a file too
        make_absent_source(&made).unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, "x").unwrap();
        make_absent_source(&file).unwrap();
        assert!(file.is_file());
        // a link that leads somewhere is no obstacle, one that leads
        // nowhere is, whether it is the path or a parent of it
        std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("good")).unwrap();
        make_absent_source(&dir.path().join("good/new")).unwrap();
        assert!(dir.path().join("a/new").is_dir());
        std::os::unix::fs::symlink("/no/such/place", dir.path().join("dangling")).unwrap();
        for path in [dir.path().join("dangling"), dir.path().join("dangling/x")] {
            let e = make_absent_source(&path).unwrap_err();
            assert!(e.to_string().contains("leads nowhere"), "{e}");
        }
        assert!(!Path::new("/no/such/place").exists());
        // a path that is not plain
        for bad in ["relative/dir", "/a/../b", "/a/./b"] {
            assert!(make_absent_source(Path::new(bad)).is_err(), "{bad}");
        }
        let mode = std::fs::metadata(&made).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
            0o755
        );
    }
}
